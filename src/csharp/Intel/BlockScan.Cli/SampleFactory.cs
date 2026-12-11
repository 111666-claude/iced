// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace BlockScan.Cli {
	/// <summary>
	/// Builds the fixed small acceptance binaries and the deterministic 8 MiB high-density code blob.
	/// The small samples are hand-laid-out x86-64 code with known branch offsets; the generator is the
	/// single source of the checked-in fixtures under tools/uid401/samples.
	/// </summary>
	internal static class SampleFactory {
		public const int BenchSize = 8 * 1024 * 1024; // 8 MiB

		// Derived from the fixed layout: 419430 patterns x 5 blocks (9 instructions) plus a 3-block
		// / 7-instruction tail (self-jmp, ret, four nops, truncated 0F).
		public const int ExpectedBenchBlocks = 419_430 * 5 + 3;       // 2,097,153
		public const int ExpectedBenchInstructions = 419_430 * 9 + 7; // 3,774,877

		/// <summary>
		/// The dense 20-byte pattern repeated in the 8 MiB benchmark. Verified layout:
		/// 00: 31 C0                xor eax,eax
		/// 02: B9 64 00 00 00       mov ecx,100
		/// 07: 01 C8                add eax,ecx      (loop leader)
		/// 09: FF C9                dec ecx
		/// 0B: 75 FA                jnz 07           (rel8 -6)
		/// 0D: 85 C0                test eax,eax
		/// 0F: 74 02                jz 19            (rel8 +2 -> ret)
		/// 11: FF C0                inc eax
		/// 13: C3                   ret
		/// </summary>
		public static readonly byte[] DensePattern = {
			0x31, 0xC0,
			0xB9, 0x64, 0x00, 0x00, 0x00,
			0x01, 0xC8,
			0xFF, 0xC9,
			0x75, 0xFA,
			0x85, 0xC0,
			0x74, 0x02,
			0xFF, 0xC0,
			0xC3,
		};

		/// <summary>8-byte tail: self-jmp, ret, four nops, one truncated 0F prefix.</summary>
		public static readonly byte[] BenchTail = {
			0xEB, 0xFE, // jmp $-2 (self)
			0xC3,       // ret
			0x90, 0x90, 0x90, 0x90, // nops
			0x0F,       // truncated two-byte opcode prefix
		};

		/// <summary>Creates the deterministic exactly-8-MiB high-density sample.</summary>
		public static byte[] CreateBenchBlob(int size = BenchSize) {
			if (size != BenchSize)
				throw new ArgumentOutOfRangeException(nameof(size), "The acceptance benchmark uses the fixed 8 MiB size");
			int patternCount = size / DensePattern.Length; // 419430 -> 8,388,600 bytes
			int used = patternCount * DensePattern.Length;
			var data = new byte[size];
			for (int i = 0; i < patternCount; i++)
				Buffer.BlockCopy(DensePattern, 0, data, i * DensePattern.Length, DensePattern.Length);
			int tailRoom = size - used;
			if (tailRoom < BenchTail.Length)
				throw new InvalidOperationException("benchmark tail does not fit");
			Buffer.BlockCopy(BenchTail, 0, data, used, BenchTail.Length);
			return data;
		}

		/// <summary>
		/// Creates the five fixed small regions of the functional manifest.
		/// Returned list order is the canonical region index used by the manifest.
		/// </summary>
		public static IReadOnlyList<SampleRegion> CreateSmallSamples() {
			var list = new List<SampleRegion> {
				new SampleRegion("ctrl.bin", 0x1000, BuildCtrl()),
				new SampleRegion("side.bin", 0x401000, BuildSide()),
				new SampleRegion("cross.bin", 0x5000, BuildCross()),
				new SampleRegion("empty.bin", 0x6000, Array.Empty<byte>()),
				new SampleRegion("trunc.bin", 0x7000, BuildTrunc()),
			};
			return list;
		}

		/// <summary>Main control-flow matrix: loops, forward branches, jmp, call (no split), ret, int3.</summary>
		static byte[] BuildCtrl() {
			var b = new ByteBuilder();
			b.Emit(0x31, 0xC0);                         // 0x00 xor eax,eax
			b.Emit(0xB9, 0x03, 0x00, 0x00, 0x00);       // 0x02 mov ecx,3
			b.Label("loop");                            // 0x07
			b.Emit(0x01, 0xC8);                         // 0x07 add eax,ecx
			b.Emit(0xFF, 0xC9);                         // 0x09 dec ecx
			b.EmitRel8(0x75, "loop");                   // 0x0B jnz loop -> 0x07
			b.EmitRel32(0xE8, 0x00000000);              // 0x0D call $+5 (target = next instruction 0x12)
			b.Emit(0x85, 0xC0);                         // 0x12 test eax,eax
			b.EmitRel8(0x74, "ret1b");                  // 0x14 jz ret1b (patched to 0x1B)
			b.Emit(0xFF, 0xC0);                         // 0x16 inc eax
			b.EmitRel8(0xEB, "ret1b");                  // 0x18 jmp ret1b (patched to 0x1B)
			b.Emit(0x90);                               // 0x1A nop (fall-through of jmp)
			b.Label("ret1b");                           // 0x1B
			b.Emit(0xC3);                               // 0x1B ret
			b.Emit(0xCC);                               // 0x1C int3
			b.Emit(0x90);                               // 0x1D nop
			b.Emit(0xC3);                               // 0x1E ret
			return b.Build();
		}

		/// <summary>Indirect branch plus return in a high non-contiguous region.</summary>
		static byte[] BuildSide() {
			var b = new ByteBuilder();
			b.Emit(0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00); // 0x00 mov rax,[rip+0]
			b.Emit(0xFF, 0xE0);                         // 0x07 jmp rax (indirect)
			b.Emit(0xC3);                               // 0x09 ret
			return b.Build();
		}

		/// <summary>Direct jump whose target lives in region 0 (cross-region branch endpoint).</summary>
		static byte[] BuildCross() {
			var b = new ByteBuilder();
			// jmp near 0x101B (ctrl.bin ret1b at region offset 0x1B); base address is 0x5000.
			b.EmitRel32Target(0xE9, 0x101B, 0x5000);
			b.Emit(0xC3);                               // ret
			return b.Build();
		}

		/// <summary>Valid code followed by a one-byte truncated 0F prefix.</summary>
		static byte[] BuildTrunc() {
			var b = new ByteBuilder();
			b.Emit(0x31, 0xC0);                         // xor eax,eax
			b.Emit(0xC3);                               // ret
			b.Emit(0x0F);                               // truncated two-byte opcode
			return b.Build();
		}

		/// <summary>Writes the sample binaries and the input manifest next to each other.</summary>
		public static void WriteFixtures(string outDir) {
			Directory.CreateDirectory(outDir);
			var samples = CreateSmallSamples();
			var sb = new StringBuilder();
			sb.AppendLine("{");
			sb.AppendLine("  \"bitness\": 64,");
			sb.AppendLine("  \"regions\": [");
			for (int i = 0; i < samples.Count; i++) {
				var s = samples[i];
				File.WriteAllBytes(Path.Combine(outDir, s.FileName), s.Data);
				sb.AppendLine("    { \"id\": " + i + ", \"baseAddress\": \"0x" + s.BaseAddress.ToString("X") +
					"\", \"file\": \"" + s.FileName + "\" }" + (i + 1 < samples.Count ? "," : ""));
			}
			sb.AppendLine("  ]");
			sb.AppendLine("}");
			File.WriteAllText(Path.Combine(outDir, "input.manifest.json"), sb.ToString(), new UTF8Encoding(false));
		}

		public sealed record SampleRegion(string FileName, ulong BaseAddress, byte[] Data);

		/// <summary>Tiny label/patch byte builder used only to lay out the fixed fixtures.</summary>
		sealed class ByteBuilder {
			readonly List<byte> data = new List<byte>();
			readonly Dictionary<string, int> labels = new Dictionary<string, int>();
			readonly List<(int FieldPos, string Label, int Size)> fixups = new List<(int, string, int)>();

			public int Count => data.Count;

			public void Label(string name) => labels[name] = data.Count;

			public void Emit(params byte[] bytes) => data.AddRange(bytes);

			public void EmitRel8(byte opcode, string targetLabel) {
				data.Add(opcode);
				int fieldPos = data.Count; // position of the rel8 field
				data.Add(0);
				fixups.Add((fieldPos, targetLabel, 1));
			}

			public void EmitRel32(byte opcode, uint placeholder) {
				data.Add(opcode);
				int fieldPos = data.Count;
				data.AddRange(BitConverter.GetBytes(placeholder));
				fixups.Add((fieldPos, "<none>", 4));
			}

			public void EmitRel32Target(byte opcode, ulong targetAddress, ulong regionBase) {
				data.Add(opcode);
				int fieldPos = data.Count;
				long nextIp = (long)regionBase + fieldPos + 4;
				int rel = (int)((long)targetAddress - nextIp);
				data.AddRange(BitConverter.GetBytes(rel));
			}

			public byte[] Build() {
				var result = data.ToArray();
				foreach (var (fieldPos, label, size) in fixups) {
					if (label == "<none>")
						continue;
					int target = labels[label];
					if (size == 1) {
						int rel = target - (fieldPos + 1);
						if (rel < -128 || rel > 127)
							throw new InvalidOperationException("rel8 out of range for label " + label);
						result[fieldPos] = (byte)(sbyte)rel;
					}
					else {
						int rel = target - (fieldPos + 4);
						BitConverter.GetBytes(rel).CopyTo(result, fieldPos);
					}
				}
				return result;
			}
		}
	}
}
