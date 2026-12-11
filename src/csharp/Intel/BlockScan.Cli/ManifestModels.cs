// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BlockScan.Cli {
	internal sealed class InputManifest {
		[JsonPropertyName("bitness")] public int? Bitness { get; set; }
		[JsonPropertyName("regions")] public List<InputRegion> Regions { get; set; } = new();
		[JsonPropertyName("cancelAfterBlocks")] public int? CancelAfterBlocks { get; set; }
		[JsonPropertyName("resume")] public string? Resume { get; set; }
		[JsonPropertyName("cancelResumeCheck")] public bool? CancelResumeCheck { get; set; }
	}

	internal sealed class InputRegion {
		[JsonPropertyName("id")] public int Id { get; set; }
		[JsonPropertyName("baseAddress")] public JsonElement? BaseAddress { get; set; }
		[JsonPropertyName("file")] public string? File { get; set; }
		[JsonPropertyName("hex")] public string? Hex { get; set; }
		[JsonPropertyName("base64")] public string? Base64 { get; set; }
		[JsonPropertyName("bitness")] public int? Bitness { get; set; }
	}

	internal sealed class ScanOutput {
		[JsonPropertyName("status")] public string Status { get; set; } = "completed";
		[JsonPropertyName("checkpoint")] public string? Checkpoint { get; set; }
		[JsonPropertyName("completed")] public bool Completed { get; set; }
		[JsonPropertyName("regionCount")] public int RegionCount { get; set; }
		[JsonPropertyName("blockCount")] public int BlockCount { get; set; }
		[JsonPropertyName("instructionCount")] public int InstructionCount { get; set; }
		[JsonPropertyName("auxiliaryCapacityBytes")] public long AuxiliaryCapacityBytes { get; set; }
		[JsonPropertyName("auxiliaryLimitBytes")] public long AuxiliaryLimitBytes { get; set; }
		[JsonPropertyName("auxiliaryGatePass")] public bool AuxiliaryGatePass { get; set; }
		[JsonPropertyName("resumeConsistent")] public bool? ResumeConsistent { get; set; }
		[JsonPropertyName("decodeConsistent")] public bool? DecodeConsistent { get; set; }
		[JsonPropertyName("branchEndpointsConsistent")] public bool? BranchEndpointsConsistent { get; set; }
		[JsonPropertyName("regions")] public List<RegionOutput> Regions { get; set; } = new();
		[JsonPropertyName("blocks")] public List<BlockOutput> Blocks { get; set; } = new();
		[JsonPropertyName("mismatches")] public List<string> Mismatches { get; set; } = new();
		[JsonPropertyName("error")] public string? Error { get; set; }
	}

	internal sealed class RegionOutput {
		[JsonPropertyName("id")] public int Id { get; set; }
		[JsonPropertyName("index")] public int Index { get; set; }
		[JsonPropertyName("length")] public int Length { get; set; }
		[JsonPropertyName("blockCount")] public int BlockCount { get; set; }
		[JsonPropertyName("instructionCount")] public int InstructionCount { get; set; }
		[JsonPropertyName("empty")] public bool Empty { get; set; }
		[JsonPropertyName("truncatedTail")] public bool TruncatedTail { get; set; }
		[JsonPropertyName("truncatedTailBytes")] public int TruncatedTailBytes { get; set; }
		[JsonPropertyName("leaderBitmapBytes")] public long LeaderBitmapBytes { get; set; }
	}

	internal sealed class BlockOutput {
		[JsonPropertyName("region")] public int Region { get; set; }
		[JsonPropertyName("index")] public int Index { get; set; }
		[JsonPropertyName("start")] public int Start { get; set; }
		[JsonPropertyName("end")] public int End { get; set; }
		[JsonPropertyName("startAddress")] public string StartAddress { get; set; } = "";
		[JsonPropertyName("endAddress")] public string EndAddress { get; set; } = "";
		[JsonPropertyName("instructionCount")] public int InstructionCount { get; set; }
		[JsonPropertyName("terminator")] public string Terminator { get; set; } = "";
		[JsonPropertyName("hasBranch")] public bool HasBranch { get; set; }
		[JsonPropertyName("branchKind")] public string? BranchKind { get; set; }
		[JsonPropertyName("branchTarget")] public string? BranchTarget { get; set; }
		[JsonPropertyName("branchRegion")] public int? BranchRegion { get; set; }
		[JsonPropertyName("branchOffset")] public int? BranchOffset { get; set; }
		[JsonPropertyName("truncatedTail")] public bool TruncatedTail { get; set; }
		[JsonPropertyName("checkpoint")] public string Checkpoint { get; set; } = "";
	}

	/// <summary>Expected manifest produced by the independent oracle project.</summary>
	internal sealed class ExpectedManifest {
		[JsonPropertyName("generator")] public string? Generator { get; set; }
		[JsonPropertyName("blocks")] public List<ExpectedBlock> Blocks { get; set; } = new();
		[JsonPropertyName("regions")] public List<ExpectedRegion> Regions { get; set; } = new();
	}

	internal sealed class ExpectedBlock {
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

	internal sealed class ExpectedRegion {
		[JsonPropertyName("index")] public int Index { get; set; }
		[JsonPropertyName("length")] public int Length { get; set; }
		[JsonPropertyName("blockCount")] public int BlockCount { get; set; }
	}

	internal static class JsonIo {
		public static readonly JsonSerializerOptions Options = new() {
			WriteIndented = true,
			PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
			DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
		};

		public static T ReadFile<T>(string path) {
			var text = File.ReadAllText(path);
			return JsonSerializer.Deserialize<T>(text, new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
				?? throw new InvalidDataException("Manifest is empty: " + path);
		}

		public static void WriteJson(string path, object value) {
			var json = JsonSerializer.Serialize(value, Options);
			File.WriteAllText(path, json);
		}

		public static string ToJson(object value) => JsonSerializer.Serialize(value, Options);
	}
}
