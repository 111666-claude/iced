// SPDX-License-Identifier: MIT
// Independent decoding manifest generator for uid401.
//
// This oracle is intentionally written as a straightforward reference implementation: it decodes each
// small region with the *published* Iced 1.21.0 NuGet package (independent of the in-repo scanner and its
// bounded engine), caches every instruction, derives the leader set with a HashSet<int>, and groups
// instructions into blocks. Its JSON manifest is the independent oracle the scanner is checked against.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using Iced.Intel;

namespace BlockScan.Oracle;

internal static class Oracle {
	public static int Main(string[] args) {
		string? manifestPath = null;
		string? outPath = null;
		for (int i = 0; i < args.Length; i++) {
			if (args[i] == "--manifest" && i + 1 < args.Length) manifestPath = args[++i];
			else if (args[i] == "--out" && i + 1 < args.Length) outPath = args[++i];
		}
		if (manifestPath is null || outPath is null) {
			Console.Error.WriteLine("usage: blockscan-oracle --manifest <input.manifest.json> --out <expected.manifest.json>");
			return 2;
		}

		var manifest = JsonSerializer.Deserialize<InputManifest>(File.ReadAllText(manifestPath),
			new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? throw new InvalidDataException("bad manifest");
		string dir = Path.GetDirectoryName(Path.GetFullPath(manifestPath))!;
		int defaultBitness = manifest.Bitness ?? 64;

		var regions = new List<ORegion>();
		foreach (var r in manifest.Regions) {
			byte[] data = LoadData(r, dir);
			ulong baseAddr = ParseAddress(r.BaseAddress);
			int bitness = r.Bitness ?? defaultBitness;
			regions.Add(new ORegion(r.Id, baseAddr, data, bitness));
		}

		var expected = new ExpectedManifest { Generator = "BlockScan.Oracle (iced NuGet 1.21.0, HashSet leader reference)" };

		for (int ri = 0; ri < regions.Count; ri++) {
			var region = regions[ri];
			var instructions = new List<OInsn>();
			var decoder = Decoder.Create(region.Bitness, region.Data, region.BaseAddress);
			while (true) {
				decoder.Decode(out var ins);
				if (ins.Length == 0) break;
				int start = (int)(ins.IP - region.BaseAddress);
				bool truncated = ins.IsInvalid && decoder.LastError == DecoderError.NoMoreBytes;
				instructions.Add(new OInsn(ins, start, start + ins.Length, truncated));
			}

			// Leader discovery over the full cached stream.
			var leaders = new HashSet<int> { 0 };
			foreach (var oi in instructions) {
				var flow = oi.Insn.FlowControl;
				if (IsDirectBranch(flow)) {
					ulong target = oi.Insn.NearBranchTarget;
					int mapped = MapRegion(regions, target);
					if (mapped == ri) {
						int off = (int)(target - regions[mapped].BaseAddress);
						if (off >= 0 && off <= region.Length) leaders.Add(off);
					}
				}
				if (IsTerminator(flow) && oi.End < region.Length)
					leaders.Add(oi.End);
			}

			// Group into blocks at leader starts.
			int blockOrdinal = 0;
			int idx = 0;
			while (idx < instructions.Count) {
				int blockStart = instructions[idx].Start;
				var members = new List<OInsn>();
				while (idx < instructions.Count) {
					var cur = instructions[idx];
					if (members.Count > 0 && leaders.Contains(cur.Start)) break;
					members.Add(cur);
					idx++;
				}
				var last = members[^1].Insn;
				var term = MapTerminator(last.FlowControl);
				string branchKind = "None";
				string? branchTarget = null;
				int? branchRegion = null;
				int? branchOffset = null;
				if (term is "ConditionalBranch" or "UnconditionalBranch" && IsNearDirect(last)) {
					branchKind = "NearDirect";
					ulong target = last.NearBranchTarget;
					branchTarget = "0x" + target.ToString("X", CultureInfo.InvariantCulture);
					int mr = MapRegion(regions, target);
					if (mr >= 0) {
						branchRegion = mr;
						branchOffset = (int)(target - regions[mr].BaseAddress);
					}
				}
				else if (last.FlowControl == FlowControl.IndirectBranch) {
					branchKind = "Indirect";
				}

				expected.Blocks.Add(new ExpectedBlock {
					Region = ri,
					Index = blockOrdinal++,
					Start = blockStart,
					End = members[^1].End,
					InstructionCount = members.Count,
					Terminator = term,
					BranchKind = branchKind,
					BranchTarget = branchTarget,
					BranchRegion = branchRegion,
					BranchOffset = branchOffset,
					Truncated = members.Any(m => m.Truncated),
				});
			}

			expected.Regions.Add(new ExpectedRegion {
				Index = ri,
				Length = region.Length,
				BlockCount = blockOrdinal,
			});
		}

		var json = JsonSerializer.Serialize(expected, new JsonSerializerOptions {
			WriteIndented = true,
			PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
			DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
		});
		File.WriteAllText(outPath, json);
		Console.WriteLine($"oracle wrote {expected.Blocks.Count} blocks across {regions.Count} regions -> {outPath}");
		return 0;
	}

	static bool IsDirectBranch(FlowControl f) =>
		f is FlowControl.ConditionalBranch or FlowControl.UnconditionalBranch or FlowControl.XbeginXabortXend;

	static bool IsTerminator(FlowControl f) =>
		f is FlowControl.ConditionalBranch or FlowControl.UnconditionalBranch or FlowControl.IndirectBranch or
			FlowControl.Return or FlowControl.Interrupt or FlowControl.Exception or FlowControl.XbeginXabortXend;

	static string MapTerminator(FlowControl f) => f switch {
		FlowControl.ConditionalBranch or FlowControl.XbeginXabortXend => "ConditionalBranch",
		FlowControl.UnconditionalBranch => "UnconditionalBranch",
		FlowControl.IndirectBranch => "IndirectBranch",
		FlowControl.Return => "Return",
		FlowControl.Interrupt => "Interrupt",
		FlowControl.Exception => "Exception",
		_ => "None",
	};

	static bool IsNearDirect(Instruction ins) =>
		ins.Op0Kind is OpKind.NearBranch16 or OpKind.NearBranch32 or OpKind.NearBranch64;

	static int MapRegion(List<ORegion> regions, ulong address) {
		for (int i = 0; i < regions.Count; i++) {
			var r = regions[i];
			if (address >= r.BaseAddress && address < r.BaseAddress + (ulong)r.Data.Length)
				return i;
		}
		return -1;
	}

	static byte[] LoadData(InputRegion r, string dir) {
		if (!string.IsNullOrEmpty(r.File)) {
			string path = Path.IsPathRooted(r.File) ? r.File : Path.Combine(dir, r.File);
			return File.ReadAllBytes(path);
		}
		if (!string.IsNullOrEmpty(r.Hex)) {
			var h = r.Hex.Replace(" ", "").Replace("\n", "").Replace("\r", "").Replace("\t", "").Replace("0x", "");
			var bytes = new byte[h.Length / 2];
			for (int i = 0; i < bytes.Length; i++)
				bytes[i] = byte.Parse(h.Substring(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
			return bytes;
		}
		if (!string.IsNullOrEmpty(r.Base64))
			return Convert.FromBase64String(r.Base64);
		return Array.Empty<byte>();
	}

	static ulong ParseAddress(JsonElement? e) {
		if (e is not JsonElement el) return 0;
		if (el.ValueKind == JsonValueKind.Number) return el.GetUInt64();
		var s = el.GetString();
		if (string.IsNullOrWhiteSpace(s)) return 0;
		s = s.Trim();
		return s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
			? ulong.Parse(s.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture)
			: ulong.Parse(s, NumberStyles.Integer, CultureInfo.InvariantCulture);
	}

	sealed record ORegion(int Id, ulong BaseAddress, byte[] Data, int Bitness) {
		public int Length => Data.Length;
	}

	sealed record OInsn(Instruction Insn, int Start, int End, bool Truncated);

	sealed class InputManifest {
		[JsonPropertyName("bitness")] public int? Bitness { get; set; }
		[JsonPropertyName("regions")] public List<InputRegion> Regions { get; set; } = new();
	}

	sealed class InputRegion {
		[JsonPropertyName("id")] public int Id { get; set; }
		[JsonPropertyName("baseAddress")] public JsonElement? BaseAddress { get; set; }
		[JsonPropertyName("file")] public string? File { get; set; }
		[JsonPropertyName("hex")] public string? Hex { get; set; }
		[JsonPropertyName("base64")] public string? Base64 { get; set; }
		[JsonPropertyName("bitness")] public int? Bitness { get; set; }
	}

	sealed class ExpectedManifest {
		[JsonPropertyName("generator")] public string? Generator { get; set; }
		[JsonPropertyName("blocks")] public List<ExpectedBlock> Blocks { get; set; } = new();
		[JsonPropertyName("regions")] public List<ExpectedRegion> Regions { get; set; } = new();
	}

	sealed class ExpectedBlock {
		[JsonPropertyName("region")] public int Region { get; set; }
		[JsonPropertyName("index")] public int Index { get; set; }
		[JsonPropertyName("start")] public int Start { get; set; }
		[JsonPropertyName("end")] public int End { get; set; }
		[JsonPropertyName("instructionCount")] public int InstructionCount { get; set; }
		[JsonPropertyName("terminator")] public string? Terminator { get; set; }
		[JsonPropertyName("branchKind")] public string? BranchKind { get; set; }
		[JsonPropertyName("branchTarget")] public string? BranchTarget { get; set; }
		[JsonPropertyName("branchRegion")] public int? BranchRegion { get; set; }
		[JsonPropertyName("branchOffset")] public int? BranchOffset { get; set; }
		[JsonPropertyName("truncated")] public bool Truncated { get; set; }
	}

	sealed class ExpectedRegion {
		[JsonPropertyName("index")] public int Index { get; set; }
		[JsonPropertyName("length")] public int Length { get; set; }
		[JsonPropertyName("blockCount")] public int BlockCount { get; set; }
	}
}
