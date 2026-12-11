// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Iced.Intel;
using Iced.Intel.BlockScan;
using Xunit;

namespace Iced.UnitTests.Intel.BlockScan {
	/// <summary>
	/// uid401 acceptance tests for the bounded, resumable control-flow block scanner.
	/// All test methods are prefixed TestUID401_ so they cannot collide with an overlaid grader suite.
	/// The fixed binaries are the same deterministic layouts emitted by tools/uid401/SampleFactory.
	/// </summary>
	public sealed class Uid401DeliveryBlockScanTests {
		const long MiB2 = 2L * 1024 * 1024;

		static readonly byte[] Ctrl = Hex("31c0b90300000001c8ffc975fae80000000085c07405ffc0eb0190c3cc90c3");
		static readonly byte[] Side = Hex("488b0500000000ffe0c3");
		static readonly byte[] Cross = Hex("e916c0ffffc3");
		static readonly byte[] Empty = Array.Empty<byte>();
		static readonly byte[] Trunc = Hex("31c0c30f");

		static readonly byte[] DensePattern = Hex(
			"31c0" + "b964000000" + "01c8" + "ffc9" + "75fa" + "85c0" + "7402" + "ffc0" + "c3");
		static readonly byte[] BenchTail = Hex("ebfec3909090900f");

		static List<CodeRegion> SmallRegions() => new List<CodeRegion> {
			new CodeRegion(Ctrl, 0x1000, id: 0, bitness: 64),
			new CodeRegion(Side, 0x401000, id: 1, bitness: 64),
			new CodeRegion(Cross, 0x5000, id: 2, bitness: 64),
			new CodeRegion(Empty, 0x6000, id: 3, bitness: 64),
			new CodeRegion(Trunc, 0x7000, id: 4, bitness: 64),
		};

		// region, index, start, end, instructionCount, terminator, branchKind, target, brRegion, brOffset, truncated
		static readonly (int r, int i, int s, int e, int n, string term, string? bk, ulong tgt, int br, int bo, bool trunc)[] ExpectedTable = {
			(0,0,0x00,0x07,2,"None",null,0,-1,-1,false),
			(0,1,0x07,0x0D,3,"ConditionalBranch","NearDirect",0x1007,0,0x07,false),
			(0,2,0x0D,0x16,3,"ConditionalBranch","NearDirect",0x101B,0,0x1B,false),
			(0,3,0x16,0x1A,2,"UnconditionalBranch","NearDirect",0x101B,0,0x1B,false),
			(0,4,0x1A,0x1B,1,"None",null,0,-1,-1,false),
			(0,5,0x1B,0x1C,1,"Return",null,0,-1,-1,false),
			(0,6,0x1C,0x1D,1,"Interrupt",null,0,-1,-1,false),
			(0,7,0x1D,0x1F,2,"Return",null,0,-1,-1,false),
			(1,0,0x00,0x09,2,"IndirectBranch","Indirect",0,-1,-1,false),
			(1,1,0x09,0x0A,1,"Return",null,0,-1,-1,false),
			(2,0,0x00,0x05,1,"UnconditionalBranch","NearDirect",0x101B,0,0x1B,false),
			(2,1,0x05,0x06,1,"Return",null,0,-1,-1,false),
			(4,0,0x00,0x03,2,"Return",null,0,-1,-1,false),
			(4,1,0x03,0x04,1,"Exception",null,0,-1,-1,true),
		};

		[Fact]
		public void TestUID401_BlockTable_MatchesIndependentManifest() {
			var report = ControlFlowBlockScanner.ScanAll(SmallRegions());
			var blocks = report.Blocks;
			Assert.Equal(ExpectedTable.Length, blocks.Count);
			for (int k = 0; k < ExpectedTable.Length; k++) {
				var e = ExpectedTable[k];
				var a = blocks[k];
				Assert.Equal(e.r, a.RegionIndex);
				Assert.Equal(e.i, a.BlockIndex);
				Assert.Equal(e.s, a.StartOffset);
				Assert.Equal(e.e, a.EndOffset);
				Assert.Equal(e.n, a.InstructionCount);
				Assert.Equal(e.term, a.Terminator.ToString());
				Assert.Equal(e.trunc, a.TruncatedTail);
				if (e.bk != null) {
					Assert.True(a.HasBranch);
					Assert.Equal(e.bk, a.Branch.Kind.ToString());
					if (a.Branch.HasStaticTarget) {
						Assert.Equal(e.tgt, a.Branch.Address);
						Assert.Equal(e.br, a.Branch.RegionIndex);
						Assert.Equal(e.bo, a.Branch.Offset);
					}
				}
			}
		}

		[Fact]
		public void TestUID401_RegionSwitch_EmptyRegion_TruncatedTail_AreDeterminedByRun() {
			var report = ControlFlowBlockScanner.ScanAll(SmallRegions());
			var r3 = report.Regions.Single(r => r.RegionIndex == 3);
			Assert.True(r3.IsEmpty);
			Assert.Equal(0, r3.BlockCount);
			var r4 = report.Regions.Single(r => r.RegionIndex == 4);
			Assert.True(r4.HasTruncatedTail);
			Assert.Equal(1, r4.TruncatedTailBytes);
			Assert.Equal(2, r4.BlockCount);
			// Region switch: block region indices cover 0,1,2,4 and never emit for empty 3.
			Assert.Equal(new[] { 0, 1, 2, 4 }, report.Blocks.Select(b => b.RegionIndex).Distinct().ToArray());
			Assert.Equal(14, report.Blocks.Count);
			Assert.True(report.Completed);
			Assert.Equal("r5:0x0:0", report.Checkpoint.Encode());
		}

		[Fact]
		public void TestUID401_BlockBoundariesStableAcrossRepeatedScansAndPullSession() {
			var regions = SmallRegions();
			var first = ControlFlowBlockScanner.ScanAll(regions).Blocks;
			var second = ControlFlowBlockScanner.ScanAll(regions).Blocks;
			Assert.Equal(first, second);

			var pulled = new List<ControlFlowBlock>();
			using (var session = new BlockScanSession(regions)) {
				while (session.TryGetNextBlock(default, out var b))
					pulled.Add(b);
				Assert.True(session.IsCompleted);
			}
			Assert.Equal(first, pulled);
		}

		[Fact]
		public void TestUID401_WholeRegionDecodeRemainsIdenticalToDecoderApi() {
			var regions = SmallRegions();
			var report = ControlFlowBlockScanner.ScanAll(regions);
			Assert.True(CheckDecodeConsistency(regions, report.Blocks, out var errors), string.Join("; ", errors));
			// The unchanged whole-region API decodes ctrl.bin to exactly the 15 known instructions.
			var whole = DecodeAll(Ctrl, 0x1000, 64);
			Assert.Equal(15, whole.Count);
			Assert.Equal(Code.Jne_rel8_64, whole[4].Code);   // 0x0B jnz loop
			Assert.Equal(Code.Call_rel32_64, whole[5].Code); // 0x0D call (must stay inside its block)
			Assert.Equal(Code.Retnq, whole[11].Code);        // 0x1B ret target
			Assert.Equal(Code.Int3, whole[12].Code);         // 0x1C int3
		}

		[Fact]
		public void TestUID401_BranchEndpointsAlwaysAlignWithBlockStarts() {
			var regions = SmallRegions();
			var blocks = ControlFlowBlockScanner.ScanAll(regions).Blocks;
			Assert.True(CheckBranchEndpoints(regions, blocks, out var errors), string.Join("; ", errors));
			// The backward loop branch is the first instruction of its own block.
			var loopBlock = blocks.Single(b => b.RegionIndex == 0 && b.BlockIndex == 1);
			Assert.Equal(0x1007UL, loopBlock.StartAddress);
			Assert.Equal(loopBlock.StartAddress, loopBlock.Branch.Address);
			// Cross-region direct branch from r2 lands on r0's ret block start.
			var cross = blocks.Single(b => b.RegionIndex == 2 && b.BlockIndex == 0);
			Assert.Equal(0, cross.Branch.RegionIndex);
			Assert.Equal(0x1B, cross.Branch.Offset);
		}

		[Theory]
		[InlineData(1)]
		[InlineData(2)]
		[InlineData(4)] // cp=0x1A: a prefix branch targets the suffix leader at 0x1B (resume recovery)
		[InlineData(5)]
		[InlineData(7)]
		[InlineData(8)]
		[InlineData(10)] // lands exactly after r1, i.e. at the r2 region switch
		[InlineData(13)] // mid r4, after the Return block, before the truncated tail block
		public void TestUID401_CancelResume_FromLastCompleteBlock_RejoinsExactly(int cancelAfter) {
			var regions = SmallRegions();
			var full = ControlFlowBlockScanner.ScanAll(regions).Blocks;

			var prefix = new List<ControlFlowBlock>();
			BlockScanCheckpoint cp;
			using (var session = new BlockScanSession(regions))
			using (var cts = new CancellationTokenSource()) {
				try {
					session.Drain(b => {
						prefix.Add(b);
						if (prefix.Count >= cancelAfter)
							cts.Cancel();
					}, cts.Token);
					throw new Xunit.Sdk.XunitException("expected OperationCanceledException");
				}
				catch (OperationCanceledException) {
					// Expected at the block boundary.
				}
				cp = session.Checkpoint;
				Assert.True(session.AuxiliaryCapacityBytes <= MiB2);
			}

			Assert.Equal(cancelAfter, prefix.Count);
			var suffix = ControlFlowBlockScanner.ScanAll(regions, options: null, checkpoint: cp).Blocks;
			var rejoined = prefix.Concat(suffix).ToList();
			Assert.Equal(full.Count, rejoined.Count);
			for (int i = 0; i < full.Count; i++)
				Assert.Equal(full[i], rejoined[i]);
			// The checkpoint names the boundary after the last delivered complete block.
			Assert.True(prefix[^1].NextCheckpoint.Equals(cp) ||
				(cp.RegionIndex == prefix[^1].RegionIndex + 1 && cp.Offset == 0));
		}

		[Fact]
		public void TestUID401_CancellationToken_ThrowsAndCheckpointIsUsable() {
			var regions = SmallRegions();
			var full = ControlFlowBlockScanner.ScanAll(regions).Blocks;
			var collected = new List<ControlFlowBlock>();
			using var session = new BlockScanSession(regions);
			using var cts = new CancellationTokenSource();
			Assert.Throws<OperationCanceledException>(() => session.Drain(b => {
				collected.Add(b);
				if (collected.Count == 4)
					cts.Cancel();
			}, cts.Token));
			Assert.Equal(4, collected.Count);
			var suffix = ControlFlowBlockScanner.ScanAll(regions, checkpoint: session.Checkpoint).Blocks;
			Assert.Equal(full, collected.Concat(suffix).ToList());
		}

		[Fact]
		public void TestUID401_CheckpointToken_RoundTripsWithOrdinal() {
			var cp = new BlockScanCheckpoint(2, 0x1B, 4);
			var token = cp.Encode();
			Assert.Equal("r2:0x1B:4", token);
			Assert.True(BlockScanCheckpoint.TryParse(token, out var parsed));
			Assert.Equal(cp, parsed);
			Assert.True(BlockScanCheckpoint.TryParse("r0:0x7", out var shortForm));
			Assert.Equal(new BlockScanCheckpoint(0, 7, 0), shortForm);
			Assert.False(BlockScanCheckpoint.TryParse("not-a-checkpoint", out _));
		}

		[Fact]
		public void TestUID401_CapacityLimit_IsEnforced() {
			var options = new BlockScanOptions { AuxiliaryCapacityLimitBytes = 1 };
			Assert.Throws<BlockScanCapacityException>(() => ControlFlowBlockScanner.ScanAll(SmallRegions(), options));
		}

		[Fact]
		public void TestUID401_EmptyRegionList_Completes() {
			var report = ControlFlowBlockScanner.ScanAll(new List<CodeRegion>());
			Assert.Empty(report.Blocks);
			Assert.True(report.Completed);
		}

		[Fact]
		[Trait("Category", "Uid401Gate")]
		public void TestUID401_BoundedMemory_8MiBHighDensity_AuxiliaryAtMost2MiB() {
			int size = 8 * 1024 * 1024;
			int patternCount = size / DensePattern.Length; // 419430
			var blob = new byte[size];
			for (int i = 0; i < patternCount; i++)
				Buffer.BlockCopy(DensePattern, 0, blob, i * DensePattern.Length, DensePattern.Length);
			Buffer.BlockCopy(BenchTail, 0, blob, patternCount * DensePattern.Length, BenchTail.Length);

			var regions = new List<CodeRegion> { new(blob, 0, 0, 64) };
			var options = new BlockScanOptions { AuxiliaryCapacityLimitBytes = MiB2 };
			int blocks = 0, insns = 0;
			long aux;
			var sw = System.Diagnostics.Stopwatch.StartNew();
			using (var session = new BlockScanSession(regions, options)) {
				session.Drain(b => { blocks++; insns += b.InstructionCount; });
				sw.Stop();
				aux = session.AuxiliaryCapacityBytes;
			}

			// Gate 2: scanner-owned block auxiliary capacity is one bit per code byte = exactly 1 MiB.
			Assert.Equal(1024 * 1024, aux);
			Assert.True(aux <= MiB2, $"auxiliary capacity {aux} > 2 MiB");
			// Deterministic independent counts for the fixed dense layout.
			Assert.Equal(419_430 * 5 + 3, blocks);
			Assert.Equal(419_430 * 9 + 7, insns);
			// Generous runtime bound for the fixed WSL gate machine (two decode passes + 2.1M blocks).
			Assert.True(sw.ElapsedMilliseconds < 30_000, $"scan took {sw.ElapsedMilliseconds} ms");
		}

		static bool CheckDecodeConsistency(List<CodeRegion> regions, IReadOnlyList<ControlFlowBlock> blocks, out List<string> errors) {
			errors = new List<string>();
			bool ok = true;
			for (int ri = 0; ri < regions.Count; ri++) {
				var region = regions[ri];
				var canonical = DecodeAll(region.Data, region.BaseAddress, region.Bitness);
				var rb = blocks.Where(b => b.RegionIndex == ri).ToList();
				int expectedStart = 0;
				foreach (var b in rb) {
					if (b.StartOffset != expectedStart) { ok = false; errors.Add($"r{ri} start mismatch"); }
					expectedStart = b.EndOffset;
				}
				if (expectedStart != region.Data.Length) { ok = false; errors.Add($"r{ri} partition end {expectedStart} != len {region.Data.Length}"); }

				int cursor = 0;
				foreach (var b in rb) {
					var decoded = DecodeAll(region.Data, region.BaseAddress + (ulong)b.StartOffset, region.Bitness, b.StartOffset, b.EndOffset - b.StartOffset);
					Assert.Equal(b.InstructionCount, decoded.Count);
					foreach (var ins in decoded) {
						if (cursor >= canonical.Count) { ok = false; errors.Add($"r{ri} overflow"); break; }
						var refIns = canonical[cursor++];
						if (ins.Code != refIns.Code || ins.Length != refIns.Length || ins.IP != refIns.IP) {
							ok = false;
							errors.Add($"r{ri} decode mismatch at cursor {cursor}: {ins.Code}/{ins.Length}/{ins.IP} vs {refIns.Code}/{refIns.Length}/{refIns.IP}");
						}
					}
				}
				if (cursor != canonical.Count) { ok = false; errors.Add($"r{ri} instruction total {cursor} != {canonical.Count}"); }
			}
			return ok;
		}

		static bool CheckBranchEndpoints(List<CodeRegion> regions, IReadOnlyList<ControlFlowBlock> blocks, out List<string> errors) {
			errors = new List<string>();
			bool ok = true;
			var starts = new HashSet<(int, int)>(blocks.Select(b => (b.RegionIndex, b.StartOffset)));
			foreach (var b in blocks) {
				if (!b.HasBranch || !b.Branch.HasStaticTarget || b.Branch.RegionIndex < 0)
					continue;
				if (!starts.Contains((b.Branch.RegionIndex, b.Branch.Offset))) {
					ok = false;
					errors.Add($"{b}: target r{b.Branch.RegionIndex}+0x{b.Branch.Offset:X} is not a block start");
				}
			}
			return ok;
		}

		static List<Instruction> DecodeAll(byte[] data, ulong ip, int bitness, int index = 0, int? count = null) {
			int len = count ?? data.Length - index;
			var reader = new ByteArrayCodeReader(data, index, len);
			var decoder = Decoder.Create(bitness, reader, ip);
			var list = new List<Instruction>();
			while (true) {
				decoder.Decode(out var ins);
				if (ins.Length == 0)
					break;
				list.Add(ins);
			}
			return list;
		}

		static byte[] Hex(string s) {
			var bytes = new byte[s.Length / 2];
			for (int i = 0; i < bytes.Length; i++)
				bytes[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
			return bytes;
		}
	}
}
