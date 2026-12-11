#pragma warning disable xUnit2006 // Exact string equality is intended here, matching FormatterTestUtils.
// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present iced project and contributors

using System;
using System.Collections.Generic;
using Xunit;
using Iced.Intel;
using Decoder = Iced.Intel.Decoder;

namespace Iced.UnitTests.Intel.FormatterTests {
	/// <summary>
	/// Regression coverage for cross-format rendering stability: the same fixed
	/// high-density 64-bit sequence (memory operands, immediates of every width,
	/// branches/calls/loops, and illegal encodings) is rendered through both the
	/// Intel and Gas entry points. The tests lock the ordinary single-shot output
	/// to its exact golden text and prove that switching entries, reusing one
	/// formatter across thousands of instructions, and feeding illegal/empty
	/// input never leaves state that changes the next instruction.
	///
	/// The matching end-to-end check that actually re-parses the rendered text
	/// with GNU as + Iced lives in artifacts/acceptance (RoundTripAcceptance);
	/// this suite stays dependency-free and runs under the normal test project.
	/// </summary>
	public sealed class FormatterStateLifecycleTests {
		// Fixed 325-byte x86-64 sequence, origin IP 0. Canonical bytes:
		// artifacts/acceptance/fixture.hex.
		const string FixedHex = "488B84CB34120000C7042500104000EFBEADDE48894C240841B87856341248B8887766554433221148C7842400010000FFFFFFFF8B449E10488D15F5000000FFC1E2FC7415EB1690900F84DF0000000F85DD000000E8D900000083C00183EB04488B00488900488B4808488948084C8B80001000004C898000100000488D4020488D88002000004881C0000100004881C1FF00000081C00001000083C07F4180C0014183C02A4801D84829D84839D80FAFC1480FAFC141B90100000049B80102030405060708488B54241848895424184C8B5C24204C895C24208B80800000008980800000004883C2084883EA084181C3000001004981C300000100440FAFD14C0FAFF148634424308B442430488D942480000000488D8C2480FFFFFFC74424400100000048C7442448020000004883C01090C34831C0FFFF0F0F0000C4E17800000F0BD6";

		static readonly string[] ExpectedIntel = new string[] {
		"mov rax,[rbx+rcx*8+1234h]",
		"mov dword ptr [401000h],0DEADBEEFh",
		"mov [rsp+8],rcx",
		"mov r8d,12345678h",
		"mov rax,1122334455667788h",
		"mov qword ptr [rsp+100h],0FFFFFFFFFFFFFFFFh",
		"mov eax,[rsi+rbx*4+10h]",
		"lea rdx,[134h]",
		"inc ecx",
		"loop 000000000000003Fh",
		"je short 000000000000005Ah",
		"jmp short 000000000000005Dh",
		"nop",
		"nop",
		"je 000000000000012Eh",
		"jne 0000000000000132h",
		"call 0000000000000133h",
		"add eax,1",
		"sub ebx,4",
		"mov rax,[rax]",
		"mov [rax],rax",
		"mov rcx,[rax+8]",
		"mov [rax+8],rcx",
		"mov r8,[rax+1000h]",
		"mov [rax+1000h],r8",
		"lea rax,[rax+20h]",
		"lea rcx,[rax+2000h]",
		"add rax,100h",
		"add rcx,0FFh",
		"add eax,100h",
		"add eax,7Fh",
		"add r8b,1",
		"add r8d,2Ah",
		"add rax,rbx",
		"sub rax,rbx",
		"cmp rax,rbx",
		"imul eax,ecx",
		"imul rax,rcx",
		"mov r9d,1",
		"mov r8,807060504030201h",
		"mov rdx,[rsp+18h]",
		"mov [rsp+18h],rdx",
		"mov r11,[rsp+20h]",
		"mov [rsp+20h],r11",
		"mov eax,[rax+80h]",
		"mov [rax+80h],eax",
		"add rdx,8",
		"sub rdx,8",
		"add r11d,10000h",
		"add r11,10000h",
		"imul r10d,ecx",
		"imul r14,rcx",
		"movsxd rax,[rsp+30h]",
		"mov eax,[rsp+30h]",
		"lea rdx,[rsp+80h]",
		"lea rcx,[rsp-80h]",
		"mov dword ptr [rsp+40h],1",
		"mov qword ptr [rsp+48h],2",
		"add rax,10h",
		"nop",
		"ret",
		"xor rax,rax",
		"(bad)",
		"(bad)",
		"(bad)",
		"ud2",
		"(bad)",
		};

		static readonly string[] ExpectedGas = new string[] {
		"mov 0x1234(%rbx,%rcx,8),%rax",
		"movl $0xDEADBEEF,0x401000",
		"mov %rcx,8(%rsp)",
		"mov $0x12345678,%r8d",
		"movabs $0x1122334455667788,%rax",
		"movq $0xFFFFFFFFFFFFFFFF,0x100(%rsp)",
		"mov 0x10(%rsi,%rbx,4),%eax",
		"lea 0x134,%rdx",
		"inc %ecx",
		"loop 0x000000000000003F",
		"je 0x000000000000005A",
		"jmp 0x000000000000005D",
		"nop",
		"nop",
		"je 0x000000000000012E",
		"jne 0x0000000000000132",
		"call 0x0000000000000133",
		"add $1,%eax",
		"sub $4,%ebx",
		"mov (%rax),%rax",
		"mov %rax,(%rax)",
		"mov 8(%rax),%rcx",
		"mov %rcx,8(%rax)",
		"mov 0x1000(%rax),%r8",
		"mov %r8,0x1000(%rax)",
		"lea 0x20(%rax),%rax",
		"lea 0x2000(%rax),%rcx",
		"add $0x100,%rax",
		"add $0xFF,%rcx",
		"add $0x100,%eax",
		"add $0x7F,%eax",
		"add $1,%r8b",
		"add $0x2A,%r8d",
		"add %rbx,%rax",
		"sub %rbx,%rax",
		"cmp %rbx,%rax",
		"imul %ecx,%eax",
		"imul %rcx,%rax",
		"mov $1,%r9d",
		"movabs $0x807060504030201,%r8",
		"mov 0x18(%rsp),%rdx",
		"mov %rdx,0x18(%rsp)",
		"mov 0x20(%rsp),%r11",
		"mov %r11,0x20(%rsp)",
		"mov 0x80(%rax),%eax",
		"mov %eax,0x80(%rax)",
		"add $8,%rdx",
		"sub $8,%rdx",
		"add $0x10000,%r11d",
		"add $0x10000,%r11",
		"imul %ecx,%r10d",
		"imul %rcx,%r14",
		"movslq 0x30(%rsp),%rax",
		"mov 0x30(%rsp),%eax",
		"lea 0x80(%rsp),%rdx",
		"lea -0x80(%rsp),%rcx",
		"movl $1,0x40(%rsp)",
		"movq $2,0x48(%rsp)",
		"add $0x10,%rax",
		"nop",
		"ret",
		"xor %rax,%rax",
		"(bad)",
		"(bad)",
		"(bad)",
		"ud2",
		"(bad)",
		};

		static Instruction[] DecodeFixed(ulong ip = 0) {
			var bytes = Convert.FromHexString(FixedHex);
			var reader = new ByteArrayCodeReader(bytes);
			var decoder = Decoder.Create(64, reader, ip);
			var list = new List<Instruction>();
			while (reader.CanReadByte)
				list.Add(decoder.Decode());
			return list.ToArray();
		}

		static string[] RenderGolden(Formatter formatter, Instruction[] instructions) {
			var output = new StringOutput();
			var result = new string[instructions.Length];
			for (int i = 0; i < instructions.Length; i++) {
				formatter.Format(instructions[i], output);
				result[i] = output.ToStringAndReset();
			}
			return result;
		}

		[Fact]
		public void FixedSequence_ContainsMemoryImmediateBranchAndIllegalCategories() {
			var insns = DecodeFixed();
			Assert.Equal(67, insns.Length);

			int invalid = 0, memory = 0, flow = 0, immediate = 0;
			foreach (var ins in insns) {
				if (ins.IsInvalid) invalid++;
				if (ins.HasOpKind(OpKind.Memory)) memory++;
				if (ins.FlowControl != FlowControl.Next) flow++;
				if (ins.HasOpKind(OpKind.Immediate8) || ins.HasOpKind(OpKind.Immediate16) ||
					ins.HasOpKind(OpKind.Immediate32) || ins.HasOpKind(OpKind.Immediate64) ||
					ins.HasOpKind(OpKind.Immediate32to64)) immediate++;
			}
			Assert.Equal(4, invalid);   // FF FF / 0F 0F 00 00 / C4 E1 78 00 00 / trailing D6
			Assert.True(memory >= 10, "memory operands expected, got " + memory);
			Assert.True(flow >= 8, "branches/flow control expected, got " + flow);
			Assert.True(immediate >= 10, "immediates expected, got " + immediate);

			// Anchor the key semantic fields: addresses, widths and flow targets.
			Assert.Equal(Code.Mov_r64_rm64, insns[0].Code);
			Assert.Equal(Register.RBX, insns[0].MemoryBase);
			Assert.Equal(Register.RCX, insns[0].MemoryIndex);
			Assert.Equal(8, insns[0].MemoryIndexScale);
			Assert.Equal(0x1234UL, insns[0].MemoryDisplacement64);

			Assert.Equal(Code.Mov_rm32_imm32, insns[1].Code);
			Assert.Equal(MemorySize.UInt32, insns[1].MemorySize);
			Assert.Equal(0x401000UL, insns[1].MemoryDisplacement64);
			Assert.Equal(0xDEADBEEFu, insns[1].Immediate32);

			Assert.Equal(Code.Mov_r64_imm64, insns[4].Code);
			Assert.Equal(0x1122334455667788UL, insns[4].Immediate64);

			Assert.Equal(Code.Loop_rel8_64_RCX, insns[9].Code);
			Assert.Equal(0x3FUL, insns[9].NearBranchTarget);
			Assert.Equal(Code.Je_rel32_64, insns[14].Code);
			Assert.Equal(FlowControl.ConditionalBranch, insns[14].FlowControl);
			Assert.Equal(0x12EUL, insns[14].NearBranchTarget);
			Assert.Equal(Code.Jne_rel32_64, insns[15].Code);
			Assert.Equal(0x132UL, insns[15].NearBranchTarget);
			Assert.Equal(Code.Call_rel32_64, insns[16].Code);
			Assert.Equal(FlowControl.Call, insns[16].FlowControl);
			Assert.Equal(0x133UL, insns[16].NearBranchTarget);

			Assert.True(insns[62].IsInvalid && insns[63].IsInvalid && insns[64].IsInvalid && insns[66].IsInvalid);
			Assert.Equal(Code.Ud2, insns[65].Code);
		}

		[Fact]
		public void SingleShot_DefaultRendering_MatchesLockedGolden_IntelAndGas() {
			var insns = DecodeFixed();
			var intel = RenderGolden(new IntelFormatter(), insns);
			var gas = RenderGolden(new GasFormatter(), insns);
			for (int i = 0; i < insns.Length; i++) {
				Assert.Equal<string>(ExpectedIntel[i], intel[i]);
				Assert.Equal<string>(ExpectedGas[i], gas[i]);
			}

			// A second independent single-shot pass with brand-new formatters and
			// outputs must reproduce the identical text.
			var intel2 = RenderGolden(new IntelFormatter(), insns);
			var gas2 = RenderGolden(new GasFormatter(), insns);
			for (int i = 0; i < insns.Length; i++) {
				Assert.Equal<string>(ExpectedIntel[i], intel2[i]);
				Assert.Equal<string>(ExpectedGas[i], gas2[i]);
			}
		}

		[Fact]
		public void SwitchingBetweenIntelAndGasEntries_Repeatedly_NeverChangesOutput() {
			var insns = DecodeFixed();
			var intel = new IntelFormatter();
			var gas = new GasFormatter();
			// One output per syntax, reused across every call (the same lifetime
			// pattern a batch driver uses).
			var intelOutput = new StringOutput();
			var gasOutput = new StringOutput();

			for (int round = 0; round < 12; round++) {
				for (int i = 0; i < insns.Length; i++) {
					intel.Format(insns[i], intelOutput);
					Assert.Equal<string>(ExpectedIntel[i], intelOutput.ToStringAndReset());

					gas.Format(insns[i], gasOutput);
					Assert.Equal<string>(ExpectedGas[i], gasOutput.ToStringAndReset());

					// Interleave the other entry on neighbouring instructions and
					// share one output object across the two entries.
					var shared = new StringOutput();
					intel.Format(insns[(i + 1) % insns.Length], shared);
					var afterIntel = shared.ToStringAndReset();
					gas.Format(insns[(i + 2) % insns.Length], shared);
					var afterGas = shared.ToStringAndReset();
					Assert.Equal<string>(ExpectedIntel[(i + 1) % insns.Length], afterIntel);
					Assert.Equal<string>(ExpectedGas[(i + 2) % insns.Length], afterGas);
				}
			}
		}

		[Fact]
		public void ReusedFormatter_OverThousandInstructions_NoDriftVersusFreshFormatter() {
			const int blocks = 40; // 40 * 67 = 2680 instructions through one formatter pair
			var longLivedIntel = new IntelFormatter();
			var longLivedGas = new GasFormatter();
			var reusedIntelOutput = new StringOutput();
			var reusedGasOutput = new StringOutput();
			int total = 0;

			for (int block = 0; block < blocks; block++) {
				var insns = DecodeFixed((ulong)(block * FixedHex.Length / 2));
				var freshIntel = new IntelFormatter();
				var freshGas = new GasFormatter();
				var freshIntelOutput = new StringOutput();
				var freshGasOutput = new StringOutput();
				Assert.Equal(67, insns.Length);

				for (int i = 0; i < insns.Length; i++) {
					total++;
					longLivedIntel.Format(insns[i], reusedIntelOutput);
					var reusedIntel = reusedIntelOutput.ToStringAndReset();
					freshIntel.Format(insns[i], freshIntelOutput);
					var freshIntelText = freshIntelOutput.ToStringAndReset();
					Assert.Equal<string>(freshIntelText, reusedIntel);

					longLivedGas.Format(insns[i], reusedGasOutput);
					var reusedGas = reusedGasOutput.ToStringAndReset();
					freshGas.Format(insns[i], freshGasOutput);
					var freshGasText = freshGasOutput.ToStringAndReset();
					Assert.Equal<string>(freshGasText, reusedGas);
				}
			}
			Assert.True(total >= 1000, "expected at least 1000 formatted instructions, got " + total);
		}

		[Fact]
		public void IllegalAndEmptyInput_DoesNotPolluteNextInstruction() {
			// Malformed encodings (truncated VEX/EVEX and invalid opcodes).
			byte[] poison = { 0xC4, 0xE1, 0x78, 0x00, 0x00, 0x0F, 0xFF, 0xFF, 0xD6, 0x62, 0x01, 0x00, 0x00 };
			var poisonReader = new ByteArrayCodeReader(poison);
			var poisonDecoder = Decoder.Create(64, poisonReader, 0x1000);
			var poisonInstructions = new List<Instruction>();
			while (poisonReader.CanReadByte)
				poisonInstructions.Add(poisonDecoder.Decode());

			var intel = new IntelFormatter();
			var gas = new GasFormatter();
			var intelOutput = new StringOutput();
			var gasOutput = new StringOutput();
			foreach (var bad in poisonInstructions) {
				intel.Format(bad, intelOutput);
				_ = intelOutput.ToStringAndReset();
				gas.Format(bad, gasOutput);
				_ = gasOutput.ToStringAndReset();
			}

			// Empty byte stream: one decode yields the default invalid instruction.
			var emptyDecoder = Decoder.Create(64, new ByteArrayCodeReader(Array.Empty<byte>()), 0);
			var empty = emptyDecoder.Decode();
			Assert.True(empty.IsInvalid);
			intel.Format(empty, intelOutput);
			_ = intelOutput.ToStringAndReset();
			gas.Format(empty, gasOutput);
			_ = gasOutput.ToStringAndReset();

			// A default(Instruction) must also be harmless.
			intel.Format(default(Instruction), intelOutput);
			_ = intelOutput.ToStringAndReset();
			gas.Format(default(Instruction), gasOutput);
			_ = gasOutput.ToStringAndReset();

			// The canonical batch through the same instances must be the ordinary
			// single-shot result.
			var insns = DecodeFixed();
			for (int i = 0; i < insns.Length; i++) {
				intel.Format(insns[i], intelOutput);
				Assert.Equal<string>(ExpectedIntel[i], intelOutput.ToStringAndReset());
				gas.Format(insns[i], gasOutput);
				Assert.Equal<string>(ExpectedGas[i], gasOutput.ToStringAndReset());
			}
		}

		[Fact]
		public void RepeatedFormattingOfSameInstruction_IsIdempotent() {
			var insns = DecodeFixed();
			var intel = new IntelFormatter();
			var gas = new GasFormatter();
			var output = new StringOutput();
			for (int i = 0; i < insns.Length; i++) {
				string firstIntel = string.Empty, firstGas = string.Empty;
				bool haveFirst = false;
				for (int repeat = 0; repeat < 25; repeat++) {
					intel.Format(insns[i], output);
					var ti = output.ToStringAndReset();
					gas.Format(insns[i], output);
					var tg = output.ToStringAndReset();
					if (!haveFirst) {
						firstIntel = ti;
						firstGas = tg;
						haveFirst = true;
					}
					else {
						Assert.Equal(firstIntel, ti);
						Assert.Equal(firstGas, tg);
					}
				}
				Assert.Equal<string>(ExpectedIntel[i], firstIntel);
				Assert.Equal<string>(ExpectedGas[i], firstGas);
			}
		}
	}
}
