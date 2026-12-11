// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if INSTR_INFO
using System;
using System.Collections.Generic;

namespace Iced.Intel.RegisterUsage {
	/// <summary>
	/// Stateful accumulator of the verified instruction prefix.
	/// <para>
	/// Instructions are committed one at a time through <see cref="TryConfirm(in Instruction, out InstructionRegisterUsage?)"/>;
	/// an invalid instruction is rejected without touching the prefix. The merged view is a true
	/// register set: folding the same prefix again (a retry) can only revisit register identities and
	/// never produces duplicate entries in <see cref="RegisterUsageSet.Names"/>.
	/// </para>
	/// </summary>
	public sealed class RegisterUsageCollector {
		readonly RegisterUsageAnalyzer analyzer;
		readonly List<InstructionRegisterUsage> instructions = new List<InstructionRegisterUsage>();
		readonly int sequenceOffset;

		/// <summary>
		/// Creates an empty collector.
		/// </summary>
		/// <param name="order">Sort order of <see cref="Merged"/>.</param>
		/// <param name="factory">Optional reusable single-instruction info factory.</param>
		/// <param name="sequenceOffset">Sequence number assigned to the first confirmed instruction (used when resuming a suffix).</param>
		public RegisterUsageCollector(RegisterSetOrder order = RegisterSetOrder.NameOrdinal, InstructionInfoFactory? factory = null, int sequenceOffset = 0) {
			if (sequenceOffset < 0)
				throw new ArgumentOutOfRangeException(nameof(sequenceOffset));
			Order = order;
			this.sequenceOffset = sequenceOffset;
			analyzer = new RegisterUsageAnalyzer(factory ?? new InstructionInfoFactory());
		}

		/// <summary>Sort order of the merged set.</summary>
		public RegisterSetOrder Order { get; }

		/// <summary>Sequence offset used for confirmed instructions.</summary>
		public int SequenceOffset => sequenceOffset;

		/// <summary>Analyzer wrapping the unchanged per-instruction entry point.</summary>
		public RegisterUsageAnalyzer Analyzer => analyzer;

		/// <summary>Number of confirmed instructions currently retained.</summary>
		public int ConfirmedCount => instructions.Count;

		/// <summary>Confirmed per-instruction information in commit order (the verified prefix).</summary>
		public IReadOnlyList<InstructionRegisterUsage> Instructions => instructions;

		/// <summary>Stable merged register set of the retained prefix.</summary>
		public RegisterUsageSet Merged => RegisterUsageSet.Merge(instructions, Order);

		/// <summary>
		/// Analyzes and atomically commits one decoded instruction.
		/// </summary>
		/// <returns><see langword="true"/> when the instruction was valid and committed; <see langword="false"/> for an invalid instruction (prefix unchanged).</returns>
		public bool TryConfirm(in Instruction instruction, out InstructionRegisterUsage? usage) {
			if (instruction.IsInvalid) {
				usage = null;
				return false;
			}
			usage = analyzer.Analyze(instruction, sequenceOffset + instructions.Count);
			instructions.Add(usage);
			return true;
		}

		/// <summary>
		/// Confirms a valid instruction or throws <see cref="ArgumentException"/> if it is invalid.
		/// </summary>
		public InstructionRegisterUsage Confirm(in Instruction instruction) {
			if (!TryConfirm(instruction, out var usage) || usage is null)
				throw new ArgumentException("Cannot confirm an invalid instruction.", nameof(instruction));
			return usage;
		}

		/// <summary>
		/// Adds an already analyzed per-instruction record to the prefix (used by list-based scans and
		/// by retry/re-merge flows). The merged register set still deduplicates by register identity.
		/// </summary>
		public void Add(InstructionRegisterUsage usage) {
			if (usage is null)
				throw new ArgumentNullException(nameof(usage));
			instructions.Add(usage);
		}

		/// <summary>Clears the retained prefix.</summary>
		public void Clear() => instructions.Clear();
	}
}
#endif
