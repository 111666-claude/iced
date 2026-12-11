// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Iced.Intel;
using Iced.Intel.RegisterUsage;
using Xunit;

namespace Iced.UnitTests.Intel.RegisterUsage {
	/// <summary>
	/// uid403 acceptance tests for the cross-instruction stable register set merge.
	/// <para>
	/// The fixed 19-byte 64-bit sequence decodes to eight instructions that collectively read and
	/// write multiple explicit registers (RCX/RAX/RDX/RDI/RBX) and implicit registers
	/// (RSP, the MUL accumulator RAX/RDX, and the REP MOVS RCX/RSI/RDI machinery). The per-instruction
	/// manifest below is the independent decode checklist; the merged manifest is the fixed-name
	/// sorted union of exactly those uses.
	/// </para>
	/// </summary>
	public sealed class UID403RegisterUsageAcceptanceTests {
		const int Bitness = 64;
		const ulong BaseIp = 0x10000;

		// 48 89 c1            mov    rcx, rax
		// 48 01 d1            add    rcx, rdx
		// 48 8d 3c 01         lea    rdi, [rcx+rax]
		// 48 f7 e1            mul    rcx
		// 50                  push   rax
		// f3 48 a5            rep    movsq
		// 5b                  pop    rbx
		// c3                  ret
		const string FixedHex = "4889c14801d1488d3c0148f7e150f348a55bc3";
		static readonly byte[] Fixed = Hex(FixedHex);

		static readonly int[] StartOffsets = { 0, 3, 6, 10, 13, 14, 17, 18 };
		static readonly int[] EndOffsets = { 3, 6, 10, 13, 14, 17, 18, 19 };
		static readonly int[] InstructionLengths = { 3, 3, 4, 3, 1, 3, 1, 1 };
		static readonly ulong[] InstructionIps = StartOffsets.Select(o => BaseIp + (ulong)o).ToArray();
		static readonly Code[] InstructionCodes = {
			Code.Mov_rm64_r64, Code.Add_rm64_r64, Code.Lea_r64_m, Code.Mul_rm64,
			Code.Push_r64, Code.Movsq_m64_m64, Code.Pop_r64, Code.Retnq,
		};

		// Independent per-instruction manifest: (fixed register name, OpAccess, explicit/implicit).
		static readonly (string Reg, string Access, string Kind)[][] ExpectedUses = {
			new[] { ("RCX", "Write", "Explicit"), ("RAX", "Read", "Explicit") },
			new[] { ("RCX", "ReadWrite", "Explicit"), ("RDX", "Read", "Explicit") },
			new[] { ("RDI", "Write", "Explicit"), ("RCX", "Read", "Explicit"), ("RAX", "Read", "Explicit") },
			new[] { ("RCX", "Read", "Explicit"), ("RDX", "Write", "Implicit"), ("RAX", "ReadWrite", "Implicit") },
			new[] { ("RAX", "Read", "Explicit"), ("RSP", "ReadWrite", "Implicit") },
			new[] { ("RCX", "ReadCondWrite", "Implicit"), ("RDI", "CondRead", "Implicit"), ("RDI", "CondWrite", "Implicit"),
					("RSI", "CondRead", "Implicit"), ("RSI", "CondWrite", "Implicit") },
			new[] { ("RBX", "Write", "Explicit"), ("RSP", "ReadWrite", "Implicit") },
			new[] { ("RSP", "ReadWrite", "Implicit") },
		};

		// Merged manifest in default ordinal fixed-name order:
		// (name, reads, writes, provenance ToString, use occurrences, distinct instructions).
		static readonly (string Name, bool Read, bool Written, string Provenance, int Occurrences, int Instructions)[] ExpectedMergedOrdinal = {
			("RAX", true,  true,  "Explicit, Implicit", 4, 4),
			("RBX", false, true,  "Explicit", 1, 1),
			("RCX", true,  true,  "Explicit, Implicit", 5, 5),
			("RDI", true,  true,  "Explicit, Implicit", 3, 2),
			("RDX", true,  true,  "Explicit, Implicit", 2, 2),
			("RSI", true,  true,  "Implicit", 2, 1),
			("RSP", true,  true,  "Implicit", 3, 3),
		};

		static readonly string[] ExpectedNamesOrdinal = ExpectedMergedOrdinal.Select(e => e.Name).ToArray();
		static readonly string[] ExpectedCanonicalNames = { "RAX", "RCX", "RDX", "RBX", "RSP", "RSI", "RDI" };
		static readonly string[] ExpectedReadNamesOrdinal = { "RAX", "RCX", "RDI", "RDX", "RSI", "RSP" };

		static RegisterUsageReport ScanFixed() => RegisterUsageScanner.Scan(Fixed, Bitness, BaseIp);

		static (string Name, string Access, string Kind)[] UseSignature(InstructionRegisterUsage usage) =>
			usage.Uses.Select(u => (u.Name, u.Access.ToString(), u.Kind.ToString())).ToArray();

		static void AssertUsesEqual(IReadOnlyList<InstructionRegisterUsage> actual, IReadOnlyList<InstructionRegisterUsage> expected) {
			Assert.Equal(expected.Count, actual.Count);
			for (int i = 0; i < expected.Count; i++) {
				Assert.Equal(expected[i].Sequence, actual[i].Sequence);
				Assert.Equal(expected[i].IP, actual[i].IP);
				Assert.Equal(expected[i].Code, actual[i].Code);
				Assert.Equal(UseSignature(expected[i]), UseSignature(actual[i]));
			}
		}

		static byte[] Hex(string s) {
			var bytes = new byte[s.Length / 2];
			for (int i = 0; i < bytes.Length; i++)
				bytes[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
			return bytes;
		}

		static List<Instruction> DecodeAll(byte[] data, ulong ip = BaseIp) {
			var decoder = Decoder.Create(Bitness, data, ip);
			var list = new List<Instruction>();
			while (true) {
				decoder.Decode(out var instruction);
				if (instruction.Length == 0)
					break;
				list.Add(instruction);
			}
			return list;
		}

		[Fact]
		public void TestUID403_01_PerInstructionSets_MatchIndependentManifest_WithExplicitAndImplicitSeparated() {
			var report = ScanFixed();

			Assert.Equal(RegisterUsageStatus.Completed, report.Status);
			Assert.Equal(8, report.ConfirmedCount);
			Assert.Equal(8, report.Instructions.Count);

			for (int i = 0; i < 8; i++) {
				var usage = report.Instructions[i];
				Assert.Equal(i, usage.Sequence);
				Assert.Equal(InstructionIps[i], usage.IP);
				Assert.Equal(InstructionLengths[i], usage.Length);
				Assert.Equal(InstructionCodes[i], usage.Code);

				var actualUses = usage.Uses.Select(u => (u.Name, u.Access.ToString(), u.Kind.ToString())).ToArray();
				Assert.Equal(ExpectedUses[i], actualUses);

				// The independent instruction info lists explicit and implicit uses separately, and the
				// partitions together are exactly the ordered full use list.
				Assert.Equal(ExpectedUses[i].Count(t => t.Kind == "Explicit"), usage.ExplicitUses.Count);
				Assert.Equal(ExpectedUses[i].Count(t => t.Kind == "Implicit"), usage.ImplicitUses.Count);
				Assert.All(usage.ExplicitUses, u => Assert.Equal(RegisterUsageKinds.Explicit, u.Kind));
				Assert.All(usage.ImplicitUses, u => Assert.Equal(RegisterUsageKinds.Implicit, u.Kind));
				Assert.Equal(usage.Uses.Count, usage.ExplicitUses.Count + usage.ImplicitUses.Count);

				// Read/write sets preserve first-occurrence order and agree with the access flags.
				Assert.Equal(usage.Uses.Where(u => u.IsRead).Select(u => u.Register).Distinct().ToArray(), usage.ReadRegisters.ToArray());
				Assert.Equal(usage.Uses.Where(u => u.IsWritten).Select(u => u.Register).Distinct().ToArray(), usage.WrittenRegisters.ToArray());
			}

			// The fixed sequence really does cover both classes on the same stream.
			Assert.Contains(report.Instructions.SelectMany(i => i.ExplicitUses).Select(u => u.Name), n => n == "RCX");
			Assert.Contains(report.Instructions.SelectMany(i => i.ImplicitUses).Select(u => u.Name), n => n == "RSP");
			Assert.Contains(report.Instructions.SelectMany(i => i.ImplicitUses).Select(u => u.Name), n => n == "RAX");
		}

		[Fact]
		public void TestUID403_02_MergedSet_IsStableFixedNameOrder_AndIsExactlyTheUnion() {
			var report = ScanFixed();
			var merged = report.Merged;

			Assert.Equal(RegisterSetOrder.NameOrdinal, merged.Order);
			Assert.Equal(ExpectedNamesOrdinal, merged.Names.ToArray());
			Assert.Equal(ExpectedCanonicalNames, merged.CanonicalNames.ToArray());
			Assert.Equal(ExpectedReadNamesOrdinal, merged.ReadNames.ToArray());
			Assert.Equal(ExpectedNamesOrdinal, merged.WrittenNames.ToArray()); // every register is written somewhere
			Assert.Equal(ExpectedNamesOrdinal.Length, merged.Count);
			Assert.Equal(merged.Names.Distinct().Count(), merged.Names.Count); // a set never repeats a name

			for (int i = 0; i < ExpectedMergedOrdinal.Length; i++) {
				var expected = ExpectedMergedOrdinal[i];
				Assert.True(merged.TryGet(Enum.Parse<Register>(expected.Name), out var entry), $"missing {expected.Name}");
				Assert.Equal(expected.Name, entry.Name);
				Assert.Equal(expected.Read, entry.IsRead);
				Assert.Equal(expected.Written, entry.IsWritten);
				Assert.Equal(expected.Provenance, entry.Provenance.ToString());
				Assert.Equal(expected.Occurrences, entry.UseOccurrences);
				Assert.Equal(expected.Instructions, entry.InstructionCount);
			}

			// Explicit fixed Register-table ordering is available as an alternative stable order.
			var canonical = RegisterUsageSet.Merge(report.Instructions, RegisterSetOrder.FixedRegisterIndex);
			Assert.Equal(ExpectedCanonicalNames, canonical.Names.ToArray());

			// Merging the per-instruction read/write register sets yields the same read/write union.
			var readUnion = report.Instructions.SelectMany(i => i.ReadRegisters).ToHashSet();
			var writtenUnion = report.Instructions.SelectMany(i => i.WrittenRegisters).ToHashSet();
			Assert.Equal(readUnion, merged.ReadNames.Select(Enum.Parse<Register>).ToHashSet());
			Assert.Equal(writtenUnion, merged.WrittenNames.Select(Enum.Parse<Register>).ToHashSet());

			// Stability across independent scans of the same fixed sequence.
			var second = ScanFixed();
			Assert.Equal(merged.Names.ToArray(), second.Merged.Names.ToArray());
			AssertUsesEqual(report.Instructions, second.Instructions);
			Assert.Equal(report.Format(), second.Format());
		}

		[Fact]
		public void TestUID403_03_PerInstructionInfo_IsFaithfulProjectionOf_UnchangedInstructionInfoEntry() {
			// Gate 1 compatibility: the single-instruction entry point (InstructionInfoFactory.GetInfo)
			// stays the source of truth and is not modified; the new per-instruction info only tags
			// provenance and packages its ordered register/access sequence.
			var decoder = Decoder.Create(Bitness, Fixed, BaseIp);
			var factory = new InstructionInfoFactory();
			var analyzer = new RegisterUsageAnalyzer(factory);

			int sequence = 0;
			while (true) {
				decoder.Decode(out var instruction);
				if (instruction.Length == 0)
					break;

				var usage = analyzer.Analyze(in instruction, sequence);

				var info = factory.GetInfo(in instruction);
				var legacy = info.GetUsedRegisters().Select(u => (u.Register, u.Access)).ToArray();
				var projected = usage.Uses.Select(u => (u.Register, u.Access)).ToArray();
				Assert.Equal(legacy, projected);

				sequence++;
			}
			Assert.Equal(8, sequence);

			// The legacy entry point and its iterator still behave exactly as before.
			var first = DecodeAll(Fixed)[0];
			var legacyInfo = new InstructionInfoFactory().GetInfo(in first);
			Assert.Equal(2, legacyInfo.GetUsedRegisters().Count());
			Assert.Equal(Code.Mov_rm64_r64, first.Code);
		}

		[Fact]
		public void TestUID403_04_EmptyStream_And_SingleInstruction_KeepTheSameSetFormat() {
			var empty = RegisterUsageScanner.Scan(Array.Empty<byte>(), Bitness, BaseIp);
			Assert.Equal(RegisterUsageStatus.Completed, empty.Status);
			Assert.Equal(0, empty.ConfirmedCount);
			Assert.Equal(0, empty.Merged.Count);
			Assert.Empty(empty.Merged.Names);
			Assert.Empty(empty.Merged.Registers);
			Assert.Empty(empty.Merged.CanonicalNames);
			Assert.Empty(empty.Merged.ReadNames);
			Assert.Empty(empty.Merged.WrittenNames);
			Assert.Equal("", empty.Merged.Format());
			Assert.Equal("0:0", empty.Checkpoint.ToString());
			Assert.DoesNotContain("null", empty.Format(), StringComparison.Ordinal);

			var emptyMerge = RegisterUsageSet.Merge(Array.Empty<InstructionRegisterUsage>());
			Assert.Equal(0, emptyMerge.Count);
			Assert.Empty(emptyMerge.Names);
			Assert.Equal("", emptyMerge.Format());

			// Single explicit+implicit instruction: same report/set shape, one merged entry set.
			var pushOne = RegisterUsageScanner.Scan(Hex("50"), Bitness, BaseIp);
			Assert.Equal(RegisterUsageStatus.Completed, pushOne.Status);
			Assert.Equal(1, pushOne.ConfirmedCount);
			Assert.Equal(new[] { ("RAX", "Read", "Explicit"), ("RSP", "ReadWrite", "Implicit") }, UseSignature(pushOne.Instructions[0]));
			Assert.Equal(new[] { "RAX", "RSP" }, pushOne.Merged.Names.ToArray());
			Assert.Equal(new[] { "RAX", "RSP" }, pushOne.Merged.CanonicalNames.ToArray());
			Assert.Equal("RAX:Read, RSP:ReadWrite", pushOne.Merged.Format());
			Assert.Equal("1:1", pushOne.Checkpoint.ToString());
			Assert.Contains("[0000] 0x10000 Push", pushOne.Format(), StringComparison.Ordinal);

			// Single implicit-only instruction uses the identical rendering rule.
			var retOne = RegisterUsageScanner.Scan(Hex("c3"), Bitness, BaseIp);
			Assert.Equal(new[] { "RSP" }, retOne.Merged.Names.ToArray());
			Assert.Equal(new[] { ("RSP", "ReadWrite", "Implicit") }, UseSignature(retOne.Instructions[0]));
			Assert.Equal("RSP:ReadWrite", retOne.Merged.Format());
		}

		[Fact]
		public void TestUID403_05_DecodeFailure_AtTruncatedTail_KeepsTheWholeVerifiedPrefix() {
			var full = ScanFixed();
			var withTruncatedTail = Hex(FixedHex + "0f"); // eight fixed instructions plus one truncated 0F

			var report = RegisterUsageScanner.Scan(withTruncatedTail, Bitness, BaseIp);

			Assert.Equal(RegisterUsageStatus.DecodeFailed, report.Status);
			Assert.Equal(DecoderError.NoMoreBytes, report.DecoderError);
			Assert.Equal(8, report.ConfirmedCount);
			Assert.Equal(19, report.Checkpoint.ByteOffset);
			AssertUsesEqual(report.Instructions, full.Instructions);
			Assert.Equal(full.Merged.Names.ToArray(), report.Merged.Names.ToArray());
			Assert.Equal(full.Merged.Entries.Select(EntrySignature).ToArray(), report.Merged.Entries.Select(EntrySignature).ToArray());
		}

		[Fact]
		public void TestUID403_06_DecodeFailure_MidStream_KeepsOnlyPrefix_AndRetryIsStable() {
			// First three fixed instructions occupy 10 bytes; the trailing 0F is truncated.
			var midStream = Hex("4889c14801d1488d3c010f");
			var report = RegisterUsageScanner.Scan(midStream, Bitness, BaseIp);

			Assert.Equal(RegisterUsageStatus.DecodeFailed, report.Status);
			Assert.Equal(DecoderError.NoMoreBytes, report.DecoderError);
			Assert.Equal(3, report.ConfirmedCount);
			Assert.Equal(10, report.Checkpoint.ByteOffset);
			Assert.Equal(new[] { "RAX", "RCX", "RDI", "RDX" }, report.Merged.Names.ToArray());
			Assert.Equal(new[] { "RAX", "RCX", "RDX", "RDI" }, report.Merged.CanonicalNames.ToArray());

			// Registers belonging to instructions after the failure boundary never enter the result.
			foreach (var absent in new[] { "RSI", "RBX", "RSP" })
				Assert.False(report.Merged.Contains(Enum.Parse<Register>(absent)));

			// A retry (fresh run, mirroring the platform's automatic retry) reproduces the same prefix.
			var retry = RegisterUsageScanner.Scan(midStream, Bitness, BaseIp);
			Assert.Equal(report.Status, retry.Status);
			Assert.Equal(report.DecoderError, retry.DecoderError);
			Assert.Equal(report.Merged.Names.ToArray(), retry.Merged.Names.ToArray());
			Assert.Equal(report.Instructions.Select(UseSignature).ToArray(), retry.Instructions.Select(UseSignature).ToArray());
		}

		[Fact]
		public void TestUID403_07_ListBasedScan_StopsAtInvalidInstruction_WithSamePrefix() {
			var decoded = DecodeAll(Hex(FixedHex + "0f"));
			Assert.Contains(decoded, instruction => instruction.IsInvalid);

			var report = RegisterUsageScanner.Scan(decoded);
			Assert.Equal(RegisterUsageStatus.DecodeFailed, report.Status);
			Assert.Equal(8, report.ConfirmedCount);
			AssertUsesEqual(report.Instructions, ScanFixed().Instructions);
		}

		[Theory]
		[InlineData(1)]
		[InlineData(2)]
		[InlineData(4)]
		[InlineData(6)]
		[InlineData(8)]
		public void TestUID403_08_CancelAfterN_OnlyTheVerifiedPrefixIsMerged(int cancelAfter) {
			var full = ScanFixed();

			using var session = new RegisterUsageSession(Fixed, Bitness, BaseIp);
			using var cts = new CancellationTokenSource();
			int seen = 0;
			var report = session.Drain(_ => {
				seen++;
				if (seen == cancelAfter)
					cts.Cancel();
			}, cts.Token);

			Assert.Equal(RegisterUsageStatus.Cancelled, report.Status);
			Assert.Equal(cancelAfter, seen);
			Assert.Equal(cancelAfter, session.Collector.ConfirmedCount);
			Assert.Equal(EndOffsets[cancelAfter - 1], session.Checkpoint.ByteOffset);
			Assert.Equal(cancelAfter, session.Checkpoint.InstructionSequence);

			// The retained entries are exactly the first K instructions of the uninterrupted scan.
			var expectedPrefix = full.Instructions.Take(cancelAfter).ToList();
			AssertUsesEqual(session.Collector.Instructions, expectedPrefix);

			var prefixSet = RegisterUsageSet.Merge(expectedPrefix);
			Assert.Equal(prefixSet.Names.ToArray(), session.Collector.Merged.Names.ToArray());
			Assert.Equal(session.Collector.Merged.Names.Distinct().Count(), session.Collector.Merged.Count);

			// The instruction that would have followed the cancel boundary is unconfirmed. Registers
			// it shares with the prefix are already verified; only registers unique to that next
			// instruction must be absent from the canceled result.
			if (cancelAfter < 8) {
				var prefixRegisters = new HashSet<Register>(expectedPrefix.SelectMany(i => i.Uses).Select(u => u.Register));
				var nextOnlyRegisters = full.Instructions[cancelAfter].Uses
					.Select(u => u.Register)
					.Where(r => !prefixRegisters.Contains(r))
					.Distinct();
				foreach (var register in nextOnlyRegisters)
					Assert.False(session.Collector.Merged.Contains(register),
						$"register {register} from unconfirmed instruction {cancelAfter} leaked into the canceled result");
			}
		}

		[Fact]
		public void TestUID403_09_CancelBeforeStart_KeepsEmptyPrefixAndSameFormat() {
			using var session = new RegisterUsageSession(Fixed, Bitness, BaseIp);
			using var cts = new CancellationTokenSource();
			cts.Cancel();

			var report = session.ScanAll(cts.Token);

			Assert.Equal(RegisterUsageStatus.Cancelled, report.Status);
			Assert.Equal(0, report.ConfirmedCount);
			Assert.Empty(report.Merged.Names);
			Assert.Equal(new RegisterUsageCheckpoint(0, 0), report.Checkpoint);
			Assert.Equal("", report.Merged.Format());
		}

		[Fact]
		public void TestUID403_10_RetryAfterCancel_OnSameSession_ConfirmsTheSuffixExactlyOnce() {
			var full = ScanFixed();

			using var session = new RegisterUsageSession(Fixed, Bitness, BaseIp);
			using var cts = new CancellationTokenSource();
			int seen = 0;
			var first = session.Drain(_ => {
				seen++;
				if (seen == 4)
					cts.Cancel();
			}, cts.Token);

			Assert.Equal(RegisterUsageStatus.Cancelled, first.Status);
			Assert.Equal(4, session.Collector.ConfirmedCount);

			// Retry with a fresh token on the retained session: no instruction is re-added and the
			// remaining suffix is confirmed once, ending at the complete merged set.
			var retried = session.Drain(null, CancellationToken.None);

			Assert.Equal(RegisterUsageStatus.Completed, retried.Status);
			Assert.Equal(8, session.Collector.ConfirmedCount);
			Assert.Equal(Enumerable.Range(0, 8).ToArray(), session.Collector.Instructions.Select(i => i.Sequence).ToArray());
			AssertUsesEqual(session.Collector.Instructions, full.Instructions);
			Assert.Equal(full.Merged.Names.ToArray(), retried.Merged.Names.ToArray());
			Assert.Equal(full.Merged.Entries.Select(EntrySignature).ToArray(), retried.Merged.Entries.Select(EntrySignature).ToArray());
		}

		[Theory]
		[InlineData(1)]
		[InlineData(3)]
		[InlineData(5)]
		[InlineData(7)]
		[InlineData(8)]
		public void TestUID403_11_CheckpointResume_InNewSession_ConcatsToExactlyTheUninterruptedMerge(int cancelAfter) {
			var full = ScanFixed();

			RegisterUsageCheckpoint checkpoint;
			IReadOnlyList<InstructionRegisterUsage> prefix;
			using (var session = new RegisterUsageSession(Fixed, Bitness, BaseIp))
			using (var cts = new CancellationTokenSource()) {
				int seen = 0;
				var canceled = session.Drain(_ => {
					seen++;
					if (seen == cancelAfter)
						cts.Cancel();
				}, cts.Token);
				Assert.Equal(RegisterUsageStatus.Cancelled, canceled.Status);
				checkpoint = session.Checkpoint;
				prefix = session.Collector.Instructions.ToList();
			}

			using var suffix = new RegisterUsageSession(Fixed, Bitness, BaseIp, order: RegisterSetOrder.NameOrdinal, checkpoint: checkpoint);
			var suffixReport = suffix.ScanAll();

			Assert.Equal(RegisterUsageStatus.Completed, suffixReport.Status);
			Assert.Equal(8 - cancelAfter, suffixReport.ConfirmedCount);

			var rejoined = prefix.Concat(suffixReport.Instructions).ToList();
			Assert.Equal(8, rejoined.Count);
			var rejoinedSet = RegisterUsageSet.Merge(rejoined);

			Assert.Equal(full.Merged.Names.ToArray(), rejoinedSet.Names.ToArray());
			Assert.Equal(full.Merged.Entries.Select(EntrySignature).ToArray(), rejoinedSet.Entries.Select(EntrySignature).ToArray());
			Assert.Equal(rejoinedSet.Names.Distinct().Count(), rejoinedSet.Count);
		}

		[Fact]
		public void TestUID403_12_ReapplyingVerifiedPrefixToCollector_NeverDuplicatesRegisters() {
			var report = ScanFixed();
			var collector = new RegisterUsageCollector(RegisterSetOrder.NameOrdinal);

			// Simulate a retry that re-applies the retained verified prefix to the same merger.
			foreach (var usage in report.Instructions) {
				collector.Add(usage);
				collector.Add(usage);
			}

			var merged = collector.Merged;
			Assert.Equal(7, merged.Count);
			Assert.Equal(ExpectedNamesOrdinal, merged.Names.ToArray());
			Assert.Equal(merged.Names.Distinct().Count(), merged.Count);

			// Occurrence accounting sees the double application, but register identity stays unique.
			var rax = merged.Entries.Single(e => e.Name == "RAX");
			Assert.Equal(8, rax.UseOccurrences); // 4 original RAX uses, applied twice
		}

		[Fact]
		public void TestUID403_13_32BitSequence_UsesLibraryWidthCanonicalization_AndClassifies() {
			// 31 C0 in 32-bit mode is xor eax, eax; the unchanged factory reports the 32-bit register.
			var report = RegisterUsageScanner.Scan(Hex("31c0"), 32, 0);
			Assert.Equal(RegisterUsageStatus.Completed, report.Status);
			Assert.Single(report.Instructions);
			Assert.Equal(new[] { ("EAX", "Write", "Explicit") }, UseSignature(report.Instructions[0]));
			Assert.Equal(new[] { "EAX" }, report.Merged.Names.ToArray());
			Assert.True(report.Merged.TryGet(Register.EAX, out var entry));
			Assert.True(entry.IsWritten);
			Assert.False(entry.IsRead);
		}

		[Fact]
		public void TestUID403_14_64BitMode_32BitWrite_CanonicalizedName_StillClassifiedExplicit() {
			// 31 C0 decoded as 64-bit code is "xor eax, eax"; the unchanged factory canonicalizes the
			// 32-bit write to RAX:Write. Provenance must still mark that emitted register as explicit.
			var report = RegisterUsageScanner.Scan(Hex("31c0"), 64, BaseIp);
			Assert.Equal(RegisterUsageStatus.Completed, report.Status);
			Assert.Single(report.Instructions);
			Assert.Equal(new[] { ("RAX", "Write", "Explicit") }, UseSignature(report.Instructions[0]));
			Assert.Equal(new[] { "RAX" }, report.Merged.Names.ToArray());
			Assert.True(report.Merged.TryGet(Register.RAX, out var entry));
			Assert.True(entry.IsWritten);
			Assert.Equal(RegisterUsageKinds.Explicit, entry.Provenance);
		}

		[Fact]
		[Trait("Category", "UID403Gate")]
		public void TestUID403_Gate_FixedReport_ListsBothKinds_AndRendersDeterministically() {
			var report = ScanFixed();
			var text = report.Format();

			Assert.Contains("status=Completed", text, StringComparison.Ordinal);
			Assert.Contains("explicit:", text, StringComparison.Ordinal);
			Assert.Contains("implicit:", text, StringComparison.Ordinal);
			Assert.Contains("RCX:Write", text, StringComparison.Ordinal);
			Assert.Contains("RSP:ReadWrite", text, StringComparison.Ordinal);
			Assert.Contains("RCX:ReadCondWrite", text, StringComparison.Ordinal);
			for (int i = 0; i < 8; i++)
				Assert.Contains($"[{i:D4}]", text, StringComparison.Ordinal);

			Assert.Equal(text, ScanFixed().Format());
		}

		static (string Name, bool Read, bool Written, string Provenance, int Occurrences, int Instructions) EntrySignature(MergedRegisterUsage e) =>
			(e.Name, e.IsRead, e.IsWritten, e.Provenance.ToString(), e.UseOccurrences, e.InstructionCount);
	}
}
