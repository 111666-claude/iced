// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if DECODER
using System;

namespace Iced.Intel.BlockScan {
	/// <summary>
	/// One stable basic block of a code region. Blocks form a contiguous, non-overlapping partition of
	/// the decoded instruction stream of a region: the sum of their instruction sequences is exactly the
	/// result of decoding the whole region with <see cref="Decoder"/>.
	/// </summary>
	public readonly struct ControlFlowBlock : IEquatable<ControlFlowBlock> {
		/// <summary>Index of the region this block belongs to.</summary>
		public int RegionIndex { get; }

		/// <summary>Ordinal of the block within its region (0-based, stable for a given region contents/options).</summary>
		public int BlockIndex { get; }

		/// <summary>Region-relative byte offset of the block's first instruction (inclusive).</summary>
		public int StartOffset { get; }

		/// <summary>Region-relative byte offset one past the block's last instruction (exclusive).</summary>
		public int EndOffset { get; }

		/// <summary>IP of the block's first instruction.</summary>
		public ulong StartAddress { get; }

		/// <summary>IP one past the block's last instruction.</summary>
		public ulong EndAddress { get; }

		/// <summary>Number of decoded instructions in the block (including an invalid/truncated tail instruction).</summary>
		public int InstructionCount { get; }

		/// <summary>How the block ends.</summary>
		public BlockTerminatorKind Terminator { get; }

		/// <summary>Branch endpoint of the terminating instruction; valid when <see cref="HasBranch"/> is true.</summary>
		public BlockBranchTarget Branch { get; }

		/// <summary>Whether the terminating instruction carries a branch endpoint.</summary>
		public bool HasBranch { get; }

		/// <summary>
		/// <see langword="true"/> if the block contains the final truncated/invalid tail of the region
		/// (a partial instruction that consumed the remaining bytes).
		/// </summary>
		public bool TruncatedTail { get; }

		/// <summary>Creates a block record.</summary>
		public ControlFlowBlock(
			int regionIndex,
			int blockIndex,
			int startOffset,
			int endOffset,
			ulong startAddress,
			ulong endAddress,
			int instructionCount,
			BlockTerminatorKind terminator,
			BlockBranchTarget branch,
			bool hasBranch,
			bool truncatedTail) {
			RegionIndex = regionIndex;
			BlockIndex = blockIndex;
			StartOffset = startOffset;
			EndOffset = endOffset;
			StartAddress = startAddress;
			EndAddress = endAddress;
			InstructionCount = instructionCount;
			Terminator = terminator;
			Branch = branch;
			HasBranch = hasBranch;
			TruncatedTail = truncatedTail;
		}

		/// <summary>Number of bytes covered by the block (<see cref="EndOffset"/> - <see cref="StartOffset"/>).</summary>
		public int Length => EndOffset - StartOffset;

		/// <summary>
		/// Checkpoint to resume after this block: the next block starts exactly at <see cref="EndOffset"/>
		/// and has region ordinal <see cref="BlockIndex"/> + 1.
		/// </summary>
		public BlockScanCheckpoint NextCheckpoint => new BlockScanCheckpoint(RegionIndex, EndOffset, BlockIndex + 1);

		/// <summary>Equality (all fields).</summary>
		public bool Equals(ControlFlowBlock other) =>
			RegionIndex == other.RegionIndex &&
			BlockIndex == other.BlockIndex &&
			StartOffset == other.StartOffset &&
			EndOffset == other.EndOffset &&
			StartAddress == other.StartAddress &&
			EndAddress == other.EndAddress &&
			InstructionCount == other.InstructionCount &&
			Terminator == other.Terminator &&
			(!HasBranch ? !other.HasBranch : HasBranch && Branch.Equals(other.Branch)) &&
			TruncatedTail == other.TruncatedTail;

		/// <inheritdoc/>
		public override bool Equals(object? obj) => obj is ControlFlowBlock other && Equals(other);

		/// <inheritdoc/>
		public override int GetHashCode() {
			unchecked {
				int h = RegionIndex * 397;
				h = (h + BlockIndex) * 397;
				h = (h + StartOffset) * 397;
				h = (h + EndOffset) * 397;
				h = (h + InstructionCount) * 397;
				return h;
			}
		}

		/// <summary>Equality operator.</summary>
		public static bool operator ==(ControlFlowBlock left, ControlFlowBlock right) => left.Equals(right);

		/// <summary>Inequality operator.</summary>
		public static bool operator !=(ControlFlowBlock left, ControlFlowBlock right) => !left.Equals(right);

		/// <inheritdoc/>
		public override string ToString() =>
			"r" + RegionIndex + "#" + BlockIndex + " [" + StartOffset + ",0x" + StartOffset.ToString("X") + ".." + EndOffset +
			 ",0x" + EndOffset.ToString("X") + ") " + InstructionCount + " insn " + Terminator +
			(HasBranch ? " " + Branch.ToString() : "") + (TruncatedTail ? " TRUNC" : "");
	}

	/// <summary>Per-region scan statistics.</summary>
	public sealed class RegionBlockStats {
		/// <summary>Region index.</summary>
		public int RegionIndex { get; internal set; }

		/// <summary>Region length in bytes.</summary>
		public int Length { get; internal set; }

		/// <summary>Number of blocks emitted for the region.</summary>
		public int BlockCount { get; internal set; }

		/// <summary>Number of decoded instructions in the region.</summary>
		public int InstructionCount { get; internal set; }

		/// <summary>Whether the region had zero bytes.</summary>
		public bool IsEmpty => Length == 0;

		/// <summary>Whether the region ended with a truncated/invalid tail.</summary>
		public bool HasTruncatedTail { get; internal set; }

		/// <summary>Number of bytes consumed by the final truncated tail instruction (0 if none).</summary>
		public int TruncatedTailBytes { get; internal set; }

		/// <summary>Capacity of the leader bitmap used for the region, in bytes.</summary>
		public long LeaderBitmapBytes { get; internal set; }

		/// <inheritdoc/>
		public override string ToString() =>
			"r" + RegionIndex + " len=" + Length + " blocks=" + BlockCount + " insn=" + InstructionCount +
			(IsEmpty ? " EMPTY" : "") + (HasTruncatedTail ? " trunc=" + TruncatedTailBytes : "");
	}

	/// <summary>Result of a complete (or drained) scan: collected blocks plus per-region statistics.</summary>
	public sealed class BlockScanReport {
		/// <summary>All blocks in scan order (suffix only when a resume checkpoint was supplied).</summary>
		public System.Collections.Generic.List<ControlFlowBlock> Blocks { get; } = new System.Collections.Generic.List<ControlFlowBlock>();

		/// <summary>Per-region statistics in region order.</summary>
		public System.Collections.Generic.List<RegionBlockStats> Regions { get; } = new System.Collections.Generic.List<RegionBlockStats>();

		/// <summary>Checkpoint reached after the drain.</summary>
		public BlockScanCheckpoint Checkpoint { get; internal set; }

		/// <summary>Whether every supplied region was fully scanned.</summary>
		public bool Completed { get; internal set; }

		/// <summary>Peak scanner-owned auxiliary capacity in bytes (leader bitmap + bounded state).</summary>
		public long AuxiliaryCapacityBytes { get; internal set; }

		/// <summary>Total decoded instruction count across emitted blocks.</summary>
		public int TotalInstructionCount { get; internal set; }
	}
}
#endif
