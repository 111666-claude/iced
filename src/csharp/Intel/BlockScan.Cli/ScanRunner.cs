// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using Iced.Intel;
using Iced.Intel.BlockScan;

namespace BlockScan.Cli {
	internal static class ScanRunner {
		public const long AuxiliaryLimitBytes = 2L * 1024 * 1024;

		public static List<CodeRegion> LoadRegions(InputManifest manifest, string manifestPath) {
			string? dir = Path.GetDirectoryName(Path.GetFullPath(manifestPath));
			var regions = new List<CodeRegion>(manifest.Regions.Count);
			for (int i = 0; i < manifest.Regions.Count; i++) {
				var r = manifest.Regions[i];
				byte[] data;
				if (!string.IsNullOrEmpty(r.File)) {
					string path = Path.IsPathRooted(r.File) ? r.File : Path.Combine(dir ?? ".", r.File);
					data = File.ReadAllBytes(path);
				}
				else if (!string.IsNullOrEmpty(r.Hex)) {
					data = HexToBytes(r.Hex);
				}
				else if (!string.IsNullOrEmpty(r.Base64)) {
					data = Convert.FromBase64String(r.Base64);
				}
				else {
					data = Array.Empty<byte>();
				}
				ulong baseAddress = ParseAddress(r.BaseAddress);
				int bitness = r.Bitness ?? manifest.Bitness ?? 64;
				int id = r.Id != 0 || i == 0 ? r.Id : i;
				// Region index is the ordinal in the manifest; Id is preserved as supplied metadata.
				regions.Add(new CodeRegion(data, baseAddress, id: i, bitness));
			}
			return regions;
		}

		public static ulong ParseAddress(JsonElement? element) {
			if (element is not JsonElement e)
				return 0;
			switch (e.ValueKind) {
			case JsonValueKind.Number:
				return e.GetUInt64();
			case JsonValueKind.String: {
				var s = e.GetString();
				if (string.IsNullOrWhiteSpace(s))
					return 0;
				s = s.Trim();
				if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
					return ulong.Parse(s.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
				return ulong.Parse(s, NumberStyles.Integer, CultureInfo.InvariantCulture);
			}
			default:
				return 0;
			}
		}

		public static byte[] HexToBytes(string hex) {
			hex = hex.Replace(" ", "").Replace("\n", "").Replace("\r", "").Replace("\t", "").Replace("0x", "");
			if (hex.Length % 2 != 0)
				throw new FormatException("Hex string has odd length");
			var bytes = new byte[hex.Length / 2];
			for (int i = 0; i < bytes.Length; i++)
				bytes[i] = byte.Parse(hex.AsSpan(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
			return bytes;
		}

		public static ScanOutput RunScanCommand(InputManifest manifest, string manifestPath, string? resumeOverride, int? cancelOverride, bool cancelResumeCheck) {
			var regions = LoadRegions(manifest, manifestPath);
			var options = new BlockScanOptions { AuxiliaryCapacityLimitBytes = AuxiliaryLimitBytes };

			string? resumeText = resumeOverride ?? manifest.Resume;
			BlockScanCheckpoint? resume = null;
			if (!string.IsNullOrEmpty(resumeText)) {
				if (!BlockScanCheckpoint.TryParse(resumeText, out var cp))
					throw new InvalidDataException("Invalid resume checkpoint: " + resumeText);
				resume = cp;
			}
			int? cancelAfter = cancelOverride ?? manifest.CancelAfterBlocks;

			var output = new ScanOutput {
				RegionCount = regions.Count,
				AuxiliaryLimitBytes = AuxiliaryLimitBytes,
			};

			List<ControlFlowBlock> blocks;
			List<RegionBlockStats> stats;
			BlockScanCheckpoint checkpoint;
			long aux;
			string status = "completed";

			if (cancelResumeCheck) {
				var check = RunCancelResumeCheck(regions, options, cancelAfter ?? 0);
				output.ResumeConsistent = check.Consistent;
				if (!check.Consistent)
					output.Mismatches.AddRange(check.Mismatches);
				// Report the full scan as the canonical output of the check command.
				var full = ControlFlowBlockScanner.ScanAll(regions, options);
				blocks = full.Blocks;
				stats = full.Regions;
				checkpoint = full.Checkpoint;
				aux = full.AuxiliaryCapacityBytes;
				output.DecodeConsistent = CheckDecodeConsistency(regions, blocks, out var decodeErrors);
				output.BranchEndpointsConsistent = CheckBranchEndpoints(regions, blocks, out var branchErrors);
				output.Mismatches.AddRange(decodeErrors);
				output.Mismatches.AddRange(branchErrors);
			}
			else if (cancelAfter is int n && n > 0 && resume is null) {
				(blocks, stats, checkpoint, aux, status) = RunCanceledPrefix(regions, options, n);
				output.Status = status;
			}
			else {
				var report = ControlFlowBlockScanner.ScanAll(regions, options, resume);
				blocks = report.Blocks;
				stats = report.Regions;
				checkpoint = report.Checkpoint;
				aux = report.AuxiliaryCapacityBytes;
				if (resume.HasValue)
					output.Status = "resumed";
			}

			output.BlockCount = blocks.Count;
			output.InstructionCount = blocks.Sum(b => b.InstructionCount);
			output.AuxiliaryCapacityBytes = aux;
			output.AuxiliaryGatePass = aux <= AuxiliaryLimitBytes;
			output.Completed = status == "completed" || status == "resumed";
			output.Checkpoint = checkpoint.Encode();
			MapRegions(output, regions, stats);
			foreach (var b in blocks)
				output.Blocks.Add(MapBlock(b));

			if (cancelResumeCheck && output.Mismatches.Count > 0)
				output.Status = "mismatch";
			return output;
		}

		static (List<ControlFlowBlock> blocks, List<RegionBlockStats> stats, BlockScanCheckpoint cp, long aux, string status)
			RunCanceledPrefix(List<CodeRegion> regions, BlockScanOptions options, int cancelAfter) {
			var blocks = new List<ControlFlowBlock>();
			using var session = new BlockScanSession(regions, options);
			using var cts = new CancellationTokenSource();
			try {
				session.Drain(b => {
					blocks.Add(b);
					if (blocks.Count >= cancelAfter)
						cts.Cancel();
				}, cts.Token);
			}
			catch (OperationCanceledException) {
				// Expected: canceled exactly at a block boundary.
			}
			return (blocks, session.RegionStats.ToList(), session.Checkpoint, session.AuxiliaryCapacityBytes, "canceled");
		}

		public static CancelResumeResult RunCancelResumeCheck(List<CodeRegion> regions, BlockScanOptions options, int requestedCancel) {
			var mismatches = new List<string>();
			var full = ControlFlowBlockScanner.ScanAll(regions, options);
			int total = full.Blocks.Count;
			if (total == 0)
				return new CancelResumeResult(true, mismatches, 0, 0);

			int cancelAt = requestedCancel > 0 ? Math.Min(requestedCancel, total - 1) : Math.Max(1, total / 2);
			cancelAt = Math.Clamp(cancelAt, 1, Math.Max(1, total - 1));

			var prefix = new List<ControlFlowBlock>();
			BlockScanCheckpoint cp;
			long auxPrefix;
			using (var session = new BlockScanSession(regions, options))
			using (var cts = new CancellationTokenSource()) {
				try {
					session.Drain(b => {
						prefix.Add(b);
						if (prefix.Count >= cancelAt)
							cts.Cancel();
					}, cts.Token);
				}
				catch (OperationCanceledException) {
				}
				cp = session.Checkpoint;
				auxPrefix = session.AuxiliaryCapacityBytes;
			}

			var suffixReport = ControlFlowBlockScanner.ScanAll(regions, options, cp);
			var rejoined = new List<ControlFlowBlock>(prefix.Count + suffixReport.Blocks.Count);
			rejoined.AddRange(prefix);
			rejoined.AddRange(suffixReport.Blocks);

			bool consistent = rejoined.Count == total;
			if (consistent) {
				for (int i = 0; i < total; i++) {
					if (!rejoined[i].Equals(full.Blocks[i])) {
						consistent = false;
						mismatches.Add($"cancel/resume divergence at block {i}: rejoined={rejoined[i]} full={full.Blocks[i]}");
						break;
					}
				}
			}
			else {
				mismatches.Add($"cancel/resume count mismatch: rejoined={rejoined.Count} full={total} prefix={prefix.Count} suffix={suffixReport.Blocks.Count} cp={cp}");
			}

			// The checkpoint must equal the boundary after the last delivered prefix block.
			if (prefix.Count > 0) {
				var expectedCp = prefix[prefix.Count - 1].NextCheckpoint;
				if (!cp.Equals(expectedCp) && !(cp.RegionIndex == expectedCp.RegionIndex + 1 && cp.Offset == 0)) {
					// Advancing to the next region is also a valid checkpoint representation.
					bool regionAdvance = cp.RegionIndex == expectedCp.RegionIndex && cp.Offset == expectedCp.Offset;
					if (!regionAdvance) {
						consistent = false;
						mismatches.Add($"checkpoint {cp} does not match last prefix block boundary {expectedCp}");
					}
				}
			}

			return new CancelResumeResult(consistent, mismatches, prefix.Count, suffixReport.Blocks.Count) {
				Checkpoint = cp.Encode(),
				AuxiliaryCapacityBytes = Math.Max(auxPrefix, full.AuxiliaryCapacityBytes),
			};
		}

		public static ScanOutput VerifyExpected(InputManifest manifest, string manifestPath, ExpectedManifest expected) {
			var regions = LoadRegions(manifest, manifestPath);
			var options = new BlockScanOptions { AuxiliaryCapacityLimitBytes = AuxiliaryLimitBytes };
			var report = ControlFlowBlockScanner.ScanAll(regions, options);
			var output = new ScanOutput {
				RegionCount = regions.Count,
				BlockCount = report.Blocks.Count,
				InstructionCount = report.TotalInstructionCount,
				AuxiliaryCapacityBytes = report.AuxiliaryCapacityBytes,
				AuxiliaryLimitBytes = AuxiliaryLimitBytes,
				AuxiliaryGatePass = report.AuxiliaryCapacityBytes <= AuxiliaryLimitBytes,
				Checkpoint = report.Checkpoint.Encode(),
				Status = "verified",
			};
			MapRegions(output, regions, report.Regions);
			foreach (var b in report.Blocks)
				output.Blocks.Add(MapBlock(b));

			var errors = new List<string>();
			CompareManifest(report.Blocks, expected, errors);
			output.DecodeConsistent = CheckDecodeConsistency(regions, report.Blocks, out var decodeErrors);
			output.BranchEndpointsConsistent = CheckBranchEndpoints(regions, report.Blocks, out var branchErrors);
			errors.AddRange(decodeErrors);
			errors.AddRange(branchErrors);
			output.Mismatches.AddRange(errors);
			if (errors.Count > 0)
				output.Status = "mismatch";
			output.ResumeConsistent = null;
			return output;
		}

		static void CompareManifest(IReadOnlyList<ControlFlowBlock> actual, ExpectedManifest expected, List<string> errors) {
			if (expected.Blocks.Count != actual.Count)
				errors.Add($"manifest block count: expected {expected.Blocks.Count}, actual {actual.Count}");
			int n = Math.Min(expected.Blocks.Count, actual.Count);
			for (int i = 0; i < n; i++) {
				var e = expected.Blocks[i];
				var a = actual[i];
				string where = $"block[{i}] r{e.Region}#{e.Index}";
				if (a.RegionIndex != e.Region)
					errors.Add($"{where}: region actual {a.RegionIndex}");
				if (a.BlockIndex != e.Index)
					errors.Add($"{where}: index actual {a.BlockIndex}");
				if (a.StartOffset != e.Start)
					errors.Add($"{where}: start expected 0x{e.Start:X} actual 0x{a.StartOffset:X}");
				if (a.EndOffset != e.End)
					errors.Add($"{where}: end expected 0x{e.End:X} actual 0x{a.EndOffset:X}");
				if (e.InstructionCount > 0 && a.InstructionCount != e.InstructionCount)
					errors.Add($"{where}: instructionCount expected {e.InstructionCount} actual {a.InstructionCount}");
				if (!string.IsNullOrEmpty(e.Terminator) && a.Terminator.ToString() != e.Terminator)
					errors.Add($"{where}: terminator expected {e.Terminator} actual {a.Terminator}");
				if (e.Truncated != a.TruncatedTail)
					errors.Add($"{where}: truncated expected {e.Truncated} actual {a.TruncatedTail}");
				if (!string.IsNullOrEmpty(e.BranchKind)) {
					string actualKind = a.HasBranch ? a.Branch.Kind.ToString() : "None";
					if (actualKind != e.BranchKind)
						errors.Add($"{where}: branchKind expected {e.BranchKind} actual {actualKind}");
				}
				if (e.BranchRegion is int er && a.HasBranch && a.Branch.RegionIndex != er)
					errors.Add($"{where}: branchRegion expected {er} actual {a.Branch.RegionIndex}");
				if (e.BranchOffset is int eo && a.HasBranch && a.Branch.Offset != eo)
					errors.Add($"{where}: branchOffset expected {eo} actual {a.Branch.Offset}");
				if (!string.IsNullOrEmpty(e.BranchTarget)) {
					string actualTarget = a.HasBranch && a.Branch.HasStaticTarget
						? "0x" + a.Branch.Address.ToString("X", CultureInfo.InvariantCulture)
						: null!;
					if (!string.Equals(actualTarget, e.BranchTarget, StringComparison.OrdinalIgnoreCase))
						errors.Add($"{where}: branchTarget expected {e.BranchTarget} actual {actualTarget}");
				}
			}
			foreach (var er in expected.Regions) {
				int actualCount = actual.Count(b => b.RegionIndex == er.Index);
				if (actualCount != er.BlockCount)
					errors.Add($"region[{er.Index}] block count: expected {er.BlockCount}, actual {actualCount}");
				int actualLength = actual.Where(b => b.RegionIndex == er.Index).Select(b => b.EndOffset).DefaultIfEmpty(0).Max();
				if (er.Length > 0 && actualLength != er.Length && actualCount > 0)
					errors.Add($"region[{er.Index}] end offset: expected {er.Length}, actual {actualLength}");
			}
		}

		public static bool CheckDecodeConsistency(List<CodeRegion> regions, IReadOnlyList<ControlFlowBlock> blocks, out List<string> errors) {
			errors = new List<string>();
			bool ok = true;
			foreach (var region in regions) {
				int ri = regions.IndexOf(region);
				// Canonical whole-region decode through the unchanged Decoder API.
				var canonical = new List<Instruction>();
				var dec = Decoder.Create(region.Bitness, region.Data, region.BaseAddress);
				foreach (var ins in dec) {
					if (ins.Length == 0)
						break;
					canonical.Add(ins);
				}

				var regionBlocks = blocks.Where(b => b.RegionIndex == ri).ToList();
				if (regionBlocks.Count == 0) {
					if (canonical.Count != 0 && region.Data.Length != 0) {
						ok = false;
						errors.Add($"r{ri}: no blocks but whole decode produced {canonical.Count} instructions");
					}
					continue;
				}

				// Contiguous stable partition checks.
				int expectedStart = 0;
				foreach (var b in regionBlocks) {
					if (b.StartOffset != expectedStart) {
						ok = false;
						errors.Add($"r{ri} block#{b.BlockIndex}: start 0x{b.StartOffset:X} != contiguous expected 0x{expectedStart:X}");
					}
					expectedStart = b.EndOffset;
				}
				if (expectedStart != region.Data.Length) {
					ok = false;
					errors.Add($"r{ri}: partition ends at 0x{expectedStart:X} but region length is 0x{region.Data.Length:X}");
				}

				// Re-decode every block range independently and compare with the whole-region stream.
				int cursor = 0;
				foreach (var b in regionBlocks) {
					int len = b.EndOffset - b.StartOffset;
					var blockDecoder = Decoder.Create(region.Bitness,
						new ByteArrayCodeReader(region.Data, b.StartOffset, len),
						region.BaseAddress + (ulong)b.StartOffset);
					int got = 0;
					while (true) {
						blockDecoder.Decode(out var ins);
						if (ins.Length == 0)
							break;
						if (cursor >= canonical.Count) {
							ok = false;
							errors.Add($"r{ri} {b}: more block instructions than whole decode");
							break;
						}
						var refIns = canonical[cursor++];
						if (!SameInstruction(ins, refIns)) {
							ok = false;
							errors.Add($"r{ri} {b} insn#{got}: block decode {ins.Code} len={ins.Length} ip=0x{ins.IP:X} != whole {refIns.Code} len={refIns.Length} ip=0x{refIns.IP:X}");
						}
						got++;
					}
					if (got != b.InstructionCount) {
						ok = false;
						errors.Add($"r{ri} {b}: block reports {b.InstructionCount} instructions but re-decode yielded {got}");
					}
				}
				if (cursor != canonical.Count) {
					ok = false;
					errors.Add($"r{ri}: block instructions total {cursor} != whole decode {canonical.Count}");
				}
			}
			return ok;
		}

		static bool SameInstruction(Instruction a, Instruction b) =>
			a.Code == b.Code && a.Length == b.Length && a.IP == b.IP && a.NextIP == b.NextIP;

		public static bool CheckBranchEndpoints(List<CodeRegion> regions, IReadOnlyList<ControlFlowBlock> blocks, out List<string> errors) {
			errors = new List<string>();
			bool ok = true;
			var byRegionStart = new Dictionary<(int, int), ControlFlowBlock>();
			foreach (var b in blocks)
				byRegionStart[(b.RegionIndex, b.StartOffset)] = b;

			foreach (var b in blocks) {
				if (!b.HasBranch || !b.Branch.HasStaticTarget)
					continue;
				var br = b.Branch;
				if (br.RegionIndex < 0)
					continue; // external target: no in-manifest block to align with
				if (!byRegionStart.TryGetValue((br.RegionIndex, br.Offset), out var targetBlock)) {
					ok = false;
					errors.Add($"{b}: branch target r{br.RegionIndex}+0x{br.Offset:X} (0x{br.Address:X}) is not a block start");
				}
				else if (targetBlock.StartAddress != br.Address) {
					ok = false;
					errors.Add($"{b}: target address mismatch block start 0x{targetBlock.StartAddress:X} vs 0x{br.Address:X}");
				}
			}
			return ok;
		}

		public static BenchOutput RunBench(int size) {
			var blob = SampleFactory.CreateBenchBlob(size);
			var regions = new List<CodeRegion> { new(blob, 0, id: 0, bitness: 64) };
			var options = new BlockScanOptions { AuxiliaryCapacityLimitBytes = AuxiliaryLimitBytes };

			long allocBefore = GC.GetTotalAllocatedBytes(true);
			var sw = Stopwatch.StartNew();
			int blockCount = 0;
			int instructionCount = 0;
			long aux;
			using (var session = new BlockScanSession(regions, options)) {
				session.Drain(b => {
					blockCount++;
					instructionCount += b.InstructionCount;
				});
				sw.Stop();
				aux = session.AuxiliaryCapacityBytes;
			}
			long allocAfter = GC.GetTotalAllocatedBytes(true);

			return new BenchOutput {
				Bytes = blob.Length,
				BlockCount = blockCount,
				InstructionCount = instructionCount,
				Regions = 1,
				AuxiliaryCapacityBytes = aux,
				AuxiliaryLimitBytes = AuxiliaryLimitBytes,
				AuxiliaryGatePass = aux <= AuxiliaryLimitBytes,
				ElapsedMilliseconds = sw.Elapsed.TotalMilliseconds,
				AllocatedBytes = allocAfter - allocBefore,
				PeakWorkingSetBytes = Environment.WorkingSet,
				ExpectedBlockCount = SampleFactory.ExpectedBenchBlocks,
				CountsMatchExpected = blockCount == SampleFactory.ExpectedBenchBlocks && instructionCount == SampleFactory.ExpectedBenchInstructions,
			};
		}

		static void MapRegions(ScanOutput output, IReadOnlyList<CodeRegion> regions, IReadOnlyList<RegionBlockStats> stats) {
			foreach (var s in stats) {
				var region = s.RegionIndex < regions.Count ? regions[s.RegionIndex] : null;
				output.Regions.Add(new RegionOutput {
					Id = region?.Id ?? s.RegionIndex,
					Index = s.RegionIndex,
					Length = s.Length,
					BlockCount = s.BlockCount,
					InstructionCount = s.InstructionCount,
					Empty = s.IsEmpty,
					TruncatedTail = s.HasTruncatedTail,
					TruncatedTailBytes = s.TruncatedTailBytes,
					LeaderBitmapBytes = s.LeaderBitmapBytes,
				});
			}
			// Ensure every input region is represented even if a resume skipped leading regions.
			var seen = new HashSet<int>(output.Regions.Select(r => r.Index));
			for (int i = 0; i < regions.Count; i++) {
				if (!seen.Contains(i)) {
					output.Regions.Add(new RegionOutput { Id = regions[i].Id, Index = i, Length = regions[i].Length, Empty = regions[i].Length == 0 });
				}
			}
			output.Regions.Sort((a, b) => a.Index.CompareTo(b.Index));
		}

		public static BlockOutput MapBlock(ControlFlowBlock b) => new() {
			Region = b.RegionIndex,
			Index = b.BlockIndex,
			Start = b.StartOffset,
			End = b.EndOffset,
			StartAddress = "0x" + b.StartAddress.ToString("X", CultureInfo.InvariantCulture),
			EndAddress = "0x" + b.EndAddress.ToString("X", CultureInfo.InvariantCulture),
			InstructionCount = b.InstructionCount,
			Terminator = b.Terminator.ToString(),
			HasBranch = b.HasBranch,
			BranchKind = b.HasBranch ? b.Branch.Kind.ToString() : null,
			BranchTarget = b.HasBranch && b.Branch.HasStaticTarget
				? "0x" + b.Branch.Address.ToString("X", CultureInfo.InvariantCulture)
				: (b.HasBranch ? b.Branch.Kind.ToString() : null),
			BranchRegion = b.HasBranch ? (b.Branch.RegionIndex >= 0 ? b.Branch.RegionIndex : null) : null,
			BranchOffset = b.HasBranch ? (b.Branch.Offset >= 0 ? b.Branch.Offset : null) : null,
			TruncatedTail = b.TruncatedTail,
			Checkpoint = b.NextCheckpoint.Encode(),
		};
	}

	internal sealed class CancelResumeResult {
		public bool Consistent { get; }
		public List<string> Mismatches { get; }
		public int PrefixBlocks { get; }
		public int SuffixBlocks { get; }
		public string? Checkpoint { get; init; }
		public long AuxiliaryCapacityBytes { get; init; }

		public CancelResumeResult(bool consistent, List<string> mismatches, int prefixBlocks, int suffixBlocks) {
			Consistent = consistent;
			Mismatches = mismatches;
			PrefixBlocks = prefixBlocks;
			SuffixBlocks = suffixBlocks;
		}
	}

	internal sealed class BenchOutput {
		public int Bytes { get; set; }
		public int BlockCount { get; set; }
		public int InstructionCount { get; set; }
		public int Regions { get; set; }
		public long AuxiliaryCapacityBytes { get; set; }
		public long AuxiliaryLimitBytes { get; set; }
		public bool AuxiliaryGatePass { get; set; }
		public double ElapsedMilliseconds { get; set; }
		public long AllocatedBytes { get; set; }
		public long PeakWorkingSetBytes { get; set; }
		public int ExpectedBlockCount { get; set; }
		public bool CountsMatchExpected { get; set; }
	}
}
