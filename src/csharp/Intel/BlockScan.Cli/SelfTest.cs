// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Iced.Intel.BlockScan;

namespace BlockScan.Cli {
	/// <summary>
	/// Standalone acceptance scenarios (no xUnit dependency): the fixed small binary matrix with the
	/// hand-derived block manifest, cancel/resume rejoining at several boundaries, whole-decode
	/// consistency, branch-endpoint alignment, and the 8 MiB bounded-memory gate.
	/// </summary>
	internal static class SelfTest {
		public static int Run() {
			var failures = new List<string>();
			int checks = 0;

			var samples = SampleFactory.CreateSmallSamples();
			var regions = samples.Select(s => new CodeRegion(s.Data, s.BaseAddress, id: 0, bitness: 64)).ToList();
			// Preserve ordinal region indices (the factory list order is the manifest order).
			for (int i = 0; i < regions.Count; i++)
				regions[i] = new CodeRegion(samples[i].Data, samples[i].BaseAddress, id: i, bitness: 64);

			var options = new BlockScanOptions { AuxiliaryCapacityLimitBytes = ScanRunner.AuxiliaryLimitBytes };
			var report = ControlFlowBlockScanner.ScanAll(regions, options);
			var blocks = report.Blocks;

			// Exact canonical block table derived from the fixed layouts.
			var expected = new (int region, int index, int start, int end, int insn, string term, string? branchKind, ulong target, int brRegion, int brOff, bool trunc)[] {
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
				// region 3 is empty: no blocks
				(4,0,0x00,0x03,2,"Return",null,0,-1,-1,false),
				(4,1,0x03,0x04,1,"Exception",null,0,-1,-1,true),
			};

			Check("total block count", blocks.Count == expected.Length,
				$"expected {expected.Length}, actual {blocks.Count}", failures, ref checks);

			for (int i = 0; i < Math.Min(blocks.Count, expected.Length); i++) {
				var a = blocks[i];
				var e = expected[i];
				bool ok = a.RegionIndex == e.region && a.BlockIndex == e.index && a.StartOffset == e.start && a.EndOffset == e.end &&
					a.InstructionCount == e.insn && a.Terminator.ToString() == e.term && a.TruncatedTail == e.trunc;
				string detail = $"actual={a}";
				Check($"block[{i}] table", ok, $"expected r{e.region}#{e.index} [{e.start:X},{e.end:X}) {e.insn} {e.term} trunc={e.trunc}; {detail}", failures, ref checks);

				if (e.branchKind != null) {
					bool bOk = a.HasBranch && a.Branch.Kind.ToString() == e.branchKind &&
						(!a.Branch.HasStaticTarget || (a.Branch.Address == e.target && a.Branch.RegionIndex == e.brRegion && a.Branch.Offset == e.brOff));
					Check($"block[{i}] branch", bOk, $"expected {e.branchKind} target=0x{e.target:X} r{e.brRegion}+0x{e.brOff:X}; actual={a.Branch}", failures, ref checks);
				}
			}

			Check("empty region stat", report.Regions.Any(r => r.RegionIndex == 3 && r.IsEmpty && r.BlockCount == 0),
				"empty region missing", failures, ref checks);
			Check("truncated stat", report.Regions.Any(r => r.RegionIndex == 4 && r.HasTruncatedTail && r.TruncatedTailBytes == 1),
				"truncation stat missing", failures, ref checks);
			Check("aux bitmap bounded for samples", report.AuxiliaryCapacityBytes <= ScanRunner.AuxiliaryLimitBytes,
				$"aux={report.AuxiliaryCapacityBytes}", failures, ref checks);

			// Whole-region decode compatibility + contiguous partition + branch endpoint alignment.
			bool decOk = ScanRunner.CheckDecodeConsistency(regions, blocks, out var decErrors);
			Check("whole-decode consistency", decOk, string.Join(" | ", decErrors.Take(5)), failures, ref checks);
			bool brOk = ScanRunner.CheckBranchEndpoints(regions, blocks, out var brErrors);
			Check("branch endpoints aligned", brOk, string.Join(" | ", brErrors.Take(5)), failures, ref checks);

			// Cancel/resume at several boundaries, including one where a prefix branch targets a
			// leader inside the suffix (cancel after block 4 -> resume at 0x1A, target leader 0x1B).
			int[] cancelPoints = { 1, 2, 4, 7, 8, 10, 13 };
			foreach (var n in cancelPoints) {
				var cr = ScanRunner.RunCancelResumeCheck(regions, options, n);
				Check($"cancel/resume after {n} blocks", cr.Consistent,
					(string.IsNullOrEmpty(cr.Checkpoint) ? "" : "cp=" + cr.Checkpoint + " ") + string.Join(" | ", cr.Mismatches.Take(3)),
					failures, ref checks);
			}

			// Cancellation via a real CancellationToken must surface OCE and a resumable checkpoint.
			{
				var collected = new List<ControlFlowBlock>();
				using var session = new BlockScanSession(regions, options);
				using var cts = new CancellationTokenSource();
				try {
					session.Drain(b => {
						collected.Add(b);
						if (collected.Count == 5)
							cts.Cancel();
					}, cts.Token);
					Check("token cancellation throws", false, "no OCE", failures, ref checks);
				}
				catch (OperationCanceledException) {
					Check("token cancellation throws", true, "", failures, ref checks);
				}
				var cp = session.Checkpoint;
				var suffix = ControlFlowBlockScanner.ScanAll(regions, options, cp);
				var rejoined = collected.Concat(suffix.Blocks).ToList();
				Check("token resume rejoins exactly", rejoined.Count == blocks.Count && rejoined.Zip(blocks).All(p => p.First.Equals(p.Second)),
					$"rejoined={rejoined.Count} full={blocks.Count} cp={cp}", failures, ref checks);
			}

			// Empty-only input.
			{
				var emptyOnly = new List<CodeRegion> { new(Array.Empty<byte>(), 0x1000, 0, 64) };
				var er = ControlFlowBlockScanner.ScanAll(emptyOnly, options);
				Check("empty-only scan yields no blocks and completes", er.Blocks.Count == 0 && er.Completed,
					$"blocks={er.Blocks.Count} completed={er.Completed}", failures, ref checks);
				var cs = new BlockScanSession(emptyOnly, options);
				Check("empty-only session reports completed", !cs.TryGetNextBlock(default, out _) && cs.IsCompleted,
					"session not completed", failures, ref checks);
			}

			// 8 MiB high-density bounded gate.
			var bench = ScanRunner.RunBench(SampleFactory.BenchSize);
			Check("8MiB aux capacity <= 2MiB", bench.AuxiliaryGatePass,
				$"aux={bench.AuxiliaryCapacityBytes} limit={bench.AuxiliaryLimitBytes}", failures, ref checks);
			Check("8MiB deterministic counts", bench.CountsMatchExpected,
				$"blocks={bench.BlockCount} (expected {bench.ExpectedBlockCount}), insn={bench.InstructionCount} (expected {SampleFactory.ExpectedBenchInstructions}), aux={bench.AuxiliaryCapacityBytes}, {bench.ElapsedMilliseconds:F1}ms",
				failures, ref checks);

			Console.WriteLine($"UID401 self-test: {checks} checks, {failures.Count} failures");
			foreach (var f in failures)
				Console.WriteLine("FAIL: " + f);
			if (failures.Count == 0)
				Console.WriteLine("ALL UID401 SELF-TEST CHECKS PASSED");
			return failures.Count == 0 ? 0 : 1;
		}

		static void Check(string name, bool ok, string detail, List<string> failures, ref int checks) {
			checks++;
			if (!ok)
				failures.Add(name + " -- " + detail);
			else
				Console.WriteLine("ok: " + name);
		}
	}
}
