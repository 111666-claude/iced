// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using BlockScan.Cli;

// blockscan: bounded, resumable control-flow block scanner acceptance CLI (uid401).
//
// Commands:
//   gen-samples --out-dir <dir>                 Write fixed small binaries + input.manifest.json
//   scan --manifest <m.json> [--out <o.json>]
//        [--cancel-after-blocks N] [--resume rK:0xOff] [--cancel-resume-check]
//   verify --manifest <m.json> --expected <e.json> [--out <o.json>]
//   bench [--bytes 8388608] [--out <o.json>] [--write-sample <f.bin>]
//   selftest                                     Built-in matrix + gates (exit 0/1)
//   help
internal static class Program {
	public static int Main(string[] args) {
		try {
			if (args.Length == 0 || args[0] is "help" or "--help" or "-h") {
				Console.WriteLine("usage: blockscan <gen-samples|scan|verify|bench|selftest|help> [options]");
				return 0;
			}
			string command = args[0];
			var opts = ParseArgs(args.Skip(1).ToArray());

			switch (command) {
			case "gen-samples": {
				string outDir = Require(opts, "out-dir");
				SampleFactory.WriteFixtures(outDir);
				Console.WriteLine(JsonIo.ToJson(new { written = outDir, samples = SampleFactory.CreateSmallSamples().Select(s => new { s.FileName, s.BaseAddress, length = s.Data.Length }) }));
				return 0;
			}
			case "selftest":
				return SelfTest.Run();
			case "scan": {
				string manifestPath = Require(opts, "manifest");
				var manifest = JsonIo.ReadFile<InputManifest>(manifestPath);
				int? cancel = opts.TryGetValue("cancel-after-blocks", out var c) && int.TryParse(c, out var cn) ? cn : null;
				string? resume = opts.TryGetValue("resume", out var rv) ? rv : null;
				bool crCheck = opts.ContainsKey("cancel-resume-check") || manifest.CancelResumeCheck == true;
				var output = ScanRunner.RunScanCommand(manifest, manifestPath, resume, cancel, crCheck);
				WriteResult(opts, output);
				return output.Status == "mismatch" || output.Status == "error" ? 1 : 0;
			}
			case "verify": {
				string manifestPath = Require(opts, "manifest");
				string expectedPath = Require(opts, "expected");
				var manifest = JsonIo.ReadFile<InputManifest>(manifestPath);
				var expected = JsonIo.ReadFile<ExpectedManifest>(expectedPath);
				var output = ScanRunner.VerifyExpected(manifest, manifestPath, expected);
				WriteResult(opts, output);
				return output.Mismatches.Count == 0 ? 0 : 1;
			}
			case "bench": {
				int size = opts.TryGetValue("bytes", out var bs) && int.TryParse(bs, out var bsn) ? bsn : SampleFactory.BenchSize;
				var bench = ScanRunner.RunBench(size);
				if (opts.TryGetValue("write-sample", out var ws))
					File.WriteAllBytes(ws, SampleFactory.CreateBenchBlob(size));
				if (opts.TryGetValue("out", out var outPath))
					JsonIo.WriteJson(outPath, bench);
				else
					Console.WriteLine(JsonIo.ToJson(bench));
				return bench.AuxiliaryGatePass && bench.CountsMatchExpected ? 0 : 1;
			}
			default:
				Console.Error.WriteLine("unknown command: " + command);
				return 2;
			}
		}
		catch (Exception ex) {
			var err = new ScanOutput { Status = "error", Error = ex.GetType().Name + ": " + ex.Message };
			try { Console.WriteLine(JsonIo.ToJson(err)); } catch { /* ignore */ }
			Console.Error.WriteLine(ex.ToString());
			return 2;
		}
	}

	static void WriteResult(Dictionary<string, string> opts, ScanOutput output) {
		if (opts.TryGetValue("out", out var outPath))
			JsonIo.WriteJson(outPath, output);
		else
			Console.WriteLine(JsonIo.ToJson(output));
	}

	static Dictionary<string, string> ParseArgs(string[] args) {
		var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
		for (int i = 0; i < args.Length; i++) {
			string a = args[i];
			if (!a.StartsWith("--", StringComparison.Ordinal))
				continue;
			string key = a.Substring(2);
			if (key.Length == 0)
				continue;
			if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal)) {
				d[key] = args[++i];
			}
			else {
				d[key] = "true"; // boolean flag
			}
		}
		return d;
	}

	static string Require(Dictionary<string, string> opts, string key) {
		if (!opts.TryGetValue(key, out var v) || string.IsNullOrEmpty(v) || v == "true")
			throw new ArgumentException("missing required option --" + key);
		return v;
	}
}
