// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if DECODER
using System;
using System.Collections.Generic;
using System.Threading;

namespace Iced.Intel.BlockScan {
	/// <summary>
	/// Bounded, resumable control-flow block scanner over a list of non-contiguous <see cref="CodeRegion"/>s.
	/// <para>
	/// The scanner never accumulates the block list: blocks are produced one at a time through
	/// <see cref="TryGetNextBlock"/>/<see cref="Drain"/>. The only scanner-owned working storage is a
	/// leader bitmap of one bit per code byte of the current scan span (1 MiB for an 8 MiB region),
	/// plus O(1) decode/block state.
	/// </para>
	/// <para>
	/// Cancellation is honored at block boundaries. When a scan is canceled, <see cref="Checkpoint"/>
	/// identifies the first byte of the next not-yet-emitted block; constructing a new session with that
	/// checkpoint and draining it yields exactly the suffix of an uninterrupted scan, with identical,
	/// stable block boundaries.
	/// </para>
	/// </summary>
	public sealed class BlockScanSession : IDisposable {
		readonly IReadOnlyList<CodeRegion> regions;
		readonly BlockScanOptions options;
		readonly List<RegionBlockStats> regionStats = new List<RegionBlockStats>();

		int regionIndex;
		int resumeOffset;
		int resumeBlockOrdinal;
		bool completed;
		long peakAuxiliaryBytes;
		RegionState? active;

		/// <summary>
		/// Creates a scanner session.
		/// </summary>
		/// <param name="regions">Non-contiguous code regions in scan order.</param>
		/// <param name="options">Scan options (canonical defaults when <see langword="null"/>).</param>
		/// <param name="checkpoint">Optional resume checkpoint; <see langword="null"/> scans from <see cref="BlockScanCheckpoint.Start"/>.</param>
		public BlockScanSession(IReadOnlyList<CodeRegion> regions, BlockScanOptions? options = null, BlockScanCheckpoint? checkpoint = null) {
			this.regions = regions ?? throw new ArgumentNullException(nameof(regions));
			this.options = options ?? BlockScanOptions.Default;
			if (this.options.AuxiliaryCapacityLimitBytes < 0)
				throw new ArgumentOutOfRangeException(nameof(options));

			if (checkpoint is BlockScanCheckpoint cp) {
				if (cp.RegionIndex == int.MaxValue) {
					completed = true;
					regionIndex = regions.Count;
					resumeOffset = 0;
					resumeBlockOrdinal = 0;
				}
				else {
					if (cp.RegionIndex < 0 || cp.RegionIndex > regions.Count)
						throw new ArgumentOutOfRangeException(nameof(checkpoint), "Checkpoint region index is outside the region list");
					if (cp.RegionIndex < regions.Count && (uint)cp.Offset > (uint)regions[cp.RegionIndex].Length)
						throw new ArgumentOutOfRangeException(nameof(checkpoint), "Checkpoint offset is outside the region");
					regionIndex = cp.RegionIndex;
					resumeOffset = cp.Offset;
					resumeBlockOrdinal = cp.BlockOrdinal;
				}
			}
			else {
				regionIndex = 0;
				resumeOffset = 0;
				resumeBlockOrdinal = 0;
			}
		}

		/// <summary>Current resume position (first byte and ordinal of the next block).</summary>
		public BlockScanCheckpoint Checkpoint =>
			completed ? new BlockScanCheckpoint(regions.Count, 0, 0)
			          : new BlockScanCheckpoint(regionIndex, resumeOffset, resumeBlockOrdinal);

		/// <summary><see langword="true"/> when every region has been fully scanned.</summary>
		public bool IsCompleted => completed;

		/// <summary>Peak scanner-owned auxiliary capacity in bytes observed so far (leader bitmap capacity).</summary>
		public long AuxiliaryCapacityBytes => peakAuxiliaryBytes;

		/// <summary>Per-region statistics for regions processed by this session (in completion order).</summary>
		public IReadOnlyList<RegionBlockStats> RegionStats => regionStats;

		/// <summary>Managed resources only; provided for <c>using</c> semantics and future disposal.</summary>
		public void Dispose() {
			active = null;
		}

		/// <summary>
		/// Gets the next complete block.
		/// </summary>
		/// <returns><see langword="true"/> and <paramref name="block"/> filled with the next block; <see langword="false"/> at end of input.</returns>
		/// <exception cref="OperationCanceledException">The token was canceled at a block boundary.</exception>
		/// <exception cref="BlockScanCapacityException">The bounded auxiliary capacity was exceeded.</exception>
		public bool TryGetNextBlock(CancellationToken cancellationToken, out ControlFlowBlock block) {
			cancellationToken.ThrowIfCancellationRequested();
			if (completed) {
				block = default;
				return false;
			}

			while (active is null) {
				if (regionIndex >= regions.Count) {
					completed = true;
					resumeOffset = 0;
					resumeBlockOrdinal = 0;
					block = default;
					return false;
				}

				var region = regions[regionIndex];
				if (resumeOffset >= region.Length) {
					// Empty region, or a checkpoint positioned exactly at a region end.
					if (resumeOffset == 0 && region.Length == 0)
						regionStats.Add(new RegionBlockStats { RegionIndex = regionIndex, Length = 0 });
					regionIndex++;
					resumeOffset = 0;
					resumeBlockOrdinal = 0;
					continue;
				}

				active = EnterRegion(regionIndex, resumeOffset, resumeBlockOrdinal, cancellationToken);
			}

			var state = active;
			while (true) {
				cancellationToken.ThrowIfCancellationRequested();
				state.Decoder.Decode(out var ins);
				if (ins.Length == 0) {
					state.EofReached = true;
					if (state.HasBlock) {
						var finished = FinalizeBlock(state);
						FinishRegion(state);
						block = finished;
						return true;
					}
					FinishRegion(state);
					active = null;
					continue;
				}

				int start = (int)(ins.IP - state.Region.BaseAddress);
				int end = start + ins.Length;
				state.InstructionCount++;

				bool truncatedTail = ins.IsInvalid && state.Decoder.LastError == DecoderError.NoMoreBytes;
				if (truncatedTail) {
					// Region-level tail accounting is independent of which block the instruction lands in.
					state.Stats.HasTruncatedTail = true;
					state.Stats.TruncatedTailBytes = ins.Length;
				}

				bool atLeader = state.HasBlock && GetBit(state.Leaders, start - state.SpanStart);
				if (atLeader) {
					// The new instruction is a leader: close the previous block at the previous instruction's end.
					var finished = FinalizeBlock(state);

					// The decoded leader instruction starts the next block; the truncated flag (if any)
					// belongs to that new block, not the one just finalized.
					ResetAccumulator(state, start);
					AddInstruction(state, ins, start, end);
					if (truncatedTail)
						state.Truncated = true;
					state.LastEnd = end;
					resumeOffset = state.BlockStart;
					resumeBlockOrdinal = state.BlockOrdinal;

					block = finished;
					return true;
				}

				if (!state.HasBlock)
					ResetAccumulator(state, start);
				AddInstruction(state, ins, start, end);
				if (truncatedTail)
					state.Truncated = true;
				state.LastEnd = end;
			}
		}

		/// <summary>
		/// Drains all remaining blocks, invoking <paramref name="onBlock"/> for each complete block in order.
		/// Cancellation is observed at block boundaries; on <see cref="OperationCanceledException"/> the
		/// session <see cref="Checkpoint"/> is the position to resume from.
		/// </summary>
		public void Drain(Action<ControlFlowBlock> onBlock, CancellationToken cancellationToken = default) {
			if (onBlock is null)
				throw new ArgumentNullException(nameof(onBlock));
			while (TryGetNextBlock(cancellationToken, out var block))
				onBlock(block);
		}

		/// <summary>Drains the session into a <see cref="BlockScanReport"/> (convenient for small fixed samples).</summary>
		public BlockScanReport ScanAll(CancellationToken cancellationToken = default) {
			var report = new BlockScanReport();
			Drain(block => {
				report.Blocks.Add(block);
				report.TotalInstructionCount += block.InstructionCount;
			}, cancellationToken);
			foreach (var stats in regionStats)
				report.Regions.Add(stats);
			report.Checkpoint = Checkpoint;
			report.Completed = completed;
			report.AuxiliaryCapacityBytes = peakAuxiliaryBytes;
			return report;
		}

		RegionState EnterRegion(int regionIndex, int startOffset, int startBlockOrdinal, CancellationToken cancellationToken) {
			var region = regions[regionIndex];
			int spanLength = region.Length - startOffset;
			int bitmapBytes = (spanLength + 7) / 8;
			if ((long)bitmapBytes > options.AuxiliaryCapacityLimitBytes)
				throw new BlockScanCapacityException(bitmapBytes, options.AuxiliaryCapacityLimitBytes);
			if ((long)bitmapBytes > peakAuxiliaryBytes)
				peakAuxiliaryBytes = bitmapBytes;

			var leaders = new byte[bitmapBytes];
			SetBit(leaders, 0); // The span start is always a block leader (region start or resume boundary).

			// Pass 1: discover all leaders with the bounded bitmap (one bit per code byte).
			// This pass uses its own reader/decoder and is discarded afterwards; pass 2 gets a fresh one.
			{
				var leaderReader = new ByteArrayCodeReader(region.Data, startOffset, spanLength);
				var leaderDecoder = Decoder.Create(options.EffectiveBitness(region), leaderReader, region.BaseAddress + (ulong)startOffset, options.DecoderOptions);
				while (true) {
					cancellationToken.ThrowIfCancellationRequested();
					leaderDecoder.Decode(out var ins);
					if (ins.Length == 0)
						break;

					int start = (int)(ins.IP - region.BaseAddress);
					int end = start + ins.Length;
					var flow = ins.FlowControl;

					if (options.SplitAtBranchTargets && IsDirectBranchFlow(flow)) {
						TryRecordLeaderTarget(leaders, region, startOffset, regionIndex, ins, flow);
					}
					else if (options.SplitAtCallTargets && (flow == FlowControl.Call)) {
						MarkTargetIfInSpan(leaders, region, startOffset, regionIndex, ins.NearBranchTarget);
					}

					if (options.IsTerminator(flow) && end < region.Length)
						SetBit(leaders, end - startOffset); // Fall-through successor is a leader.
				}
			}

			// Resume recovery: when continuing at an arbitrary boundary inside a region, the branch
			// instructions in the already-scanned prefix may target a leader inside this suffix
			// (e.g. a forward branch crossing the cancel point). The prefix bitmap from the original
			// session is not available (and resume may be a new process), so re-decode only the
			// prefix to recover those incoming target bits. Memory stays bounded: no prefix bitmap
			// and no block cache are retained.
			if (startOffset > 0)
				RecoverPrefixTargets(leaders, region, regionIndex, startOffset, cancellationToken);

			// Pass 2: sequential emission with a fresh decoder over the same span.
			var reader = new ByteArrayCodeReader(region.Data, startOffset, spanLength);
			var decoder = Decoder.Create(options.EffectiveBitness(region), reader, region.BaseAddress + (ulong)startOffset, options.DecoderOptions);

			var state = new RegionState {
				Region = region,
				RegionIndex = regionIndex,
				SpanStart = startOffset,
				SpanLength = spanLength,
				Leaders = leaders,
				Reader = reader,
				Decoder = decoder,
				BlockOrdinal = startBlockOrdinal,
				Stats = new RegionBlockStats { RegionIndex = regionIndex, Length = region.Length, LeaderBitmapBytes = bitmapBytes },
			};
			return state;
		}

		void TryRecordLeaderTarget(byte[] leaders, CodeRegion region, int startOffset, int regionIndex, in Instruction ins, FlowControl flow) {
			if (flow == FlowControl.ConditionalBranch || flow == FlowControl.UnconditionalBranch || flow == FlowControl.XbeginXabortXend) {
				ulong target = ins.NearBranchTarget;
				MarkTargetIfInSpan(leaders, region, startOffset, regionIndex, target);
			}
			else if (flow == FlowControl.IndirectBranch) {
				// No static target; nothing to mark.
			}
		}

		void MarkTargetIfInSpan(byte[] leaders, CodeRegion region, int startOffset, int regionIndex, ulong targetAddress) {
			int mappedRegion = MapRegionIndex(targetAddress);
			if (mappedRegion != regionIndex)
				return;
			int offset = region.TryGetOffset(targetAddress);
			if (offset >= startOffset && offset < region.Length)
				SetBit(leaders, offset - startOffset);
		}

		// Re-decodes the already-scanned prefix [0, startOffset) and adds branch targets that land
		// inside the resume suffix [startOffset, region.Length) to the suffix leader bitmap.
		void RecoverPrefixTargets(byte[] leaders, CodeRegion region, int regionIndex, int startOffset, CancellationToken cancellationToken) {
			var prefixReader = new ByteArrayCodeReader(region.Data, 0, startOffset);
			var prefixDecoder = Decoder.Create(options.EffectiveBitness(region), prefixReader, region.BaseAddress, options.DecoderOptions);
			while (true) {
				cancellationToken.ThrowIfCancellationRequested();
				prefixDecoder.Decode(out var ins);
				if (ins.Length == 0)
					break;
				var flow = ins.FlowControl;
				if (options.SplitAtBranchTargets && IsDirectBranchFlow(flow))
					MarkTargetIfInSpan(leaders, region, startOffset, regionIndex, ins.NearBranchTarget);
				else if (options.SplitAtCallTargets && flow == FlowControl.Call)
					MarkTargetIfInSpan(leaders, region, startOffset, regionIndex, ins.NearBranchTarget);
			}
		}

		int MapRegionIndex(ulong address) {
			for (int i = 0; i < regions.Count; i++) {
				if (regions[i].TryGetOffset(address) >= 0)
					return i;
			}
			return -1;
		}

		static bool IsDirectBranchFlow(FlowControl flow) =>
			flow == FlowControl.ConditionalBranch ||
			flow == FlowControl.UnconditionalBranch ||
			flow == FlowControl.XbeginXabortXend;

		static void ResetAccumulator(RegionState state, int blockStart) {
			state.HasBlock = true;
			state.BlockStart = blockStart;
			state.BlockCount = 0;
			state.Terminator = BlockTerminatorKind.None;
			state.Branch = default;
			state.HasBranch = false;
			state.Truncated = false;
			state.LastEnd = blockStart;
		}

		void AddInstruction(RegionState state, in Instruction ins, int start, int end) {
			state.BlockCount++;
			var kind = MapTerminator(ins.FlowControl, options);
			if (kind != BlockTerminatorKind.None) {
				state.Terminator = kind;
				RecordBranchEndpoint(state, ins, ins.FlowControl, start);
			}
		}

		static BlockTerminatorKind MapTerminator(FlowControl flow, BlockScanOptions options) {
			switch (flow) {
			case FlowControl.ConditionalBranch:
				return BlockTerminatorKind.ConditionalBranch;
			case FlowControl.UnconditionalBranch:
				return BlockTerminatorKind.UnconditionalBranch;
			case FlowControl.IndirectBranch:
				return BlockTerminatorKind.IndirectBranch;
			case FlowControl.Return:
				return BlockTerminatorKind.Return;
			case FlowControl.XbeginXabortXend:
				return BlockTerminatorKind.ConditionalBranch;
			case FlowControl.Interrupt:
				return options.TerminateOnInterrupt ? BlockTerminatorKind.Interrupt : BlockTerminatorKind.None;
			case FlowControl.Exception:
				return options.TerminateOnInvalid ? BlockTerminatorKind.Exception : BlockTerminatorKind.None;
			default:
				return BlockTerminatorKind.None; // Next, Call, IndirectCall
			}
		}

		void RecordBranchEndpoint(RegionState state, in Instruction ins, FlowControl flow, int instructionStart) {
			switch (flow) {
			case FlowControl.ConditionalBranch:
			case FlowControl.UnconditionalBranch:
			case FlowControl.XbeginXabortXend: {
				var op0 = ins.Op0Kind;
#if MVEX
				if (ins.OpCount == 2 && (flow == FlowControl.ConditionalBranch))
					op0 = ins.Op1Kind;
#endif
				if (op0 == OpKind.NearBranch16 || op0 == OpKind.NearBranch32 || op0 == OpKind.NearBranch64) {
					ulong target = ins.NearBranchTarget;
					int ri = MapRegionIndex(target);
					int off = ri >= 0 ? regions[ri].TryGetOffset(target) : -1;
					state.Branch = new BlockBranchTarget(BlockBranchKind.NearDirect, target, ri, off);
					state.HasBranch = true;
				}
				else if (op0 == OpKind.FarBranch16 || op0 == OpKind.FarBranch32) {
					ushort selector = ins.FarBranchSelector;
					ulong offset = op0 == OpKind.FarBranch16 ? ins.FarBranch16 : ins.FarBranch32;
					state.Branch = new BlockBranchTarget(BlockBranchKind.FarDirect, offset, -1, -1, selector);
					state.HasBranch = true;
				}
				break;
			}
			case FlowControl.IndirectBranch:
				state.Branch = new BlockBranchTarget(BlockBranchKind.Indirect, 0, -1, -1);
				state.HasBranch = true;
				break;
			}
		}

		ControlFlowBlock FinalizeBlock(RegionState state) {
			var block = new ControlFlowBlock(
				state.RegionIndex,
				state.BlockOrdinal,
				state.BlockStart,
				state.LastEnd,
				state.Region.BaseAddress + (ulong)state.BlockStart,
				state.Region.BaseAddress + (ulong)state.LastEnd,
				state.BlockCount,
				state.Terminator,
				state.Branch,
				state.HasBranch,
				state.Truncated);
			state.BlockOrdinal++;
			state.Stats.BlockCount++;
			return block;
		}

		void FinishRegion(RegionState state) {
			state.Stats.InstructionCount = state.InstructionCount;
			regionStats.Add(state.Stats);
			regionIndex = state.RegionIndex + 1;
			resumeOffset = 0;
			resumeBlockOrdinal = 0;
			active = null;
		}

		static void SetBit(byte[] bits, int bit) => bits[bit >> 3] |= (byte)(1 << (bit & 7));

		static bool GetBit(byte[] bits, int bit) => (bits[bit >> 3] & (1 << (bit & 7))) != 0;

		sealed class RegionState {
			public CodeRegion Region = null!;
			public int RegionIndex;
			public int SpanStart;
			public int SpanLength;
			public byte[] Leaders = new byte[0];
			public ByteArrayCodeReader Reader = null!;
			public Decoder Decoder = null!;
			public RegionBlockStats Stats = null!;

			public bool HasBlock;
			public int BlockStart;
			public int BlockCount;
			public BlockTerminatorKind Terminator;
			public BlockBranchTarget Branch;
			public bool HasBranch;
			public bool Truncated;
			public int LastEnd;
			public int BlockOrdinal;
			public int InstructionCount;
			public bool EofReached;
		}
	}

	/// <summary>
	/// Stateless facade over <see cref="BlockScanSession"/> for one-shot scans of small/fixed inputs.
	/// The streaming <see cref="BlockScanSession"/> API is the recommended entry point for large inputs
	/// and for cancel/resume workflows.
	/// </summary>
	public static class ControlFlowBlockScanner {
		/// <summary>
		/// Scans all regions from the beginning (or from <paramref name="checkpoint"/> when resuming) and
		/// returns every block plus per-region statistics.
		/// </summary>
		public static BlockScanReport ScanAll(
			IReadOnlyList<CodeRegion> regions,
			BlockScanOptions? options = null,
			BlockScanCheckpoint? checkpoint = null,
			CancellationToken cancellationToken = default) {
			using var session = new BlockScanSession(regions, options, checkpoint);
			return session.ScanAll(cancellationToken);
		}

		/// <summary>
		/// Streaming scan: invokes <paramref name="onBlock"/> for each complete block without retaining
		/// the block list. Cancellation throws <see cref="OperationCanceledException"/> at a boundary;
		/// the returned session (via <paramref name="session"/>) exposes the resume checkpoint.
		/// </summary>
		public static void Scan(
			IReadOnlyList<CodeRegion> regions,
			Action<ControlFlowBlock> onBlock,
			out BlockScanSession session,
			BlockScanOptions? options = null,
			BlockScanCheckpoint? checkpoint = null,
			CancellationToken cancellationToken = default) {
			session = new BlockScanSession(regions, options, checkpoint);
			session.Drain(onBlock, cancellationToken);
		}
	}
}
#endif
