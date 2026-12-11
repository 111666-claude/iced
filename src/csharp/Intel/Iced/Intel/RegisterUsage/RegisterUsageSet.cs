// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if INSTR_INFO
using System;
using System.Collections.Generic;
using System.Linq;

namespace Iced.Intel.RegisterUsage {
	/// <summary>
	/// The stable, cross-instruction merged register set of a confirmed instruction prefix.
	/// <para>
	/// The set contains every register used by at least one confirmed instruction exactly once;
	/// repeated uses and retries of the same prefix never duplicate a register. The materialized
	/// <see cref="Names"/> list is sorted with the fixed register-name order selected by
	/// <see cref="Order"/> (ordinal name sort by default); <see cref="CanonicalNames"/> always uses
	/// the fixed <see cref="Register"/> table index order. The shape of an empty set and of a
	/// single-instruction set is identical.
	/// </para>
	/// </summary>
	public sealed class RegisterUsageSet {
		readonly MergedRegisterUsage[] entries;
		readonly HashSet<Register> registerSet;

		internal RegisterUsageSet(IEnumerable<MergedRegisterUsage> sortedEntries, RegisterSetOrder order) {
			Order = order;
			entries = sortedEntries as MergedRegisterUsage[] ?? sortedEntries.ToArray();
			registerSet = new HashSet<Register>(entries.Select(e => e.Register));

			Registers = entries.Select(e => e.Register).ToArray();
			Names = entries.Select(e => e.Name).ToArray();
			ReadNames = entries.Where(e => e.IsRead).Select(e => e.Name).ToArray();
			WrittenNames = entries.Where(e => e.IsWritten).Select(e => e.Name).ToArray();
			CanonicalNames = entries
				.OrderBy(e => (int)e.Register)
				.Select(e => e.Name)
				.ToArray();
		}

		/// <summary>Order used for <see cref="Entries"/> and <see cref="Names"/>.</summary>
		public RegisterSetOrder Order { get; }

		/// <summary>Number of distinct registers in the merged set.</summary>
		public int Count => entries.Length;

		/// <summary>Merged entries sorted according to <see cref="Order"/>.</summary>
		public IReadOnlyList<MergedRegisterUsage> Entries => entries;

		/// <summary>Distinct registers sorted according to <see cref="Order"/>.</summary>
		public IReadOnlyList<Register> Registers { get; }

		/// <summary>Fixed register names sorted according to <see cref="Order"/>.</summary>
		public IReadOnlyList<string> Names { get; }

		/// <summary>Fixed register names in the canonical <see cref="Register"/> table index order.</summary>
		public IReadOnlyList<string> CanonicalNames { get; }

		/// <summary>Names of registers that are read by at least one instruction, in <see cref="Order"/>.</summary>
		public IReadOnlyList<string> ReadNames { get; }

		/// <summary>Names of registers that are written by at least one instruction, in <see cref="Order"/>.</summary>
		public IReadOnlyList<string> WrittenNames { get; }

		/// <summary>Checks whether the merged set contains the register.</summary>
		public bool Contains(Register register) => registerSet.Contains(register);

		/// <summary>Gets the merged entry for a register, or <see langword="false"/> if absent.</summary>
		public bool TryGet(Register register, out MergedRegisterUsage entry) {
			for (int i = 0; i < entries.Length; i++) {
				if (entries[i].Register == register) {
					entry = entries[i];
					return true;
				}
			}
			entry = default;
			return false;
		}

		/// <summary>
		/// Merges the per-instruction register information of a confirmed prefix into one stable set.
		/// Every instruction's ordered <see cref="InstructionRegisterUsage.Uses"/> are folded by
		/// register identity, so read/write access and explicit/implicit provenance accumulate while
		/// the register itself appears exactly once.
		/// </summary>
		/// <param name="instructions">Confirmed per-instruction information in stream order.</param>
		/// <param name="order">Name sort order for the returned set.</param>
		public static RegisterUsageSet Merge(IEnumerable<InstructionRegisterUsage> instructions, RegisterSetOrder order = RegisterSetOrder.NameOrdinal) {
			if (instructions is null)
				throw new ArgumentNullException(nameof(instructions));

			var aggregates = new Dictionary<Register, Aggregate>();
			foreach (var instruction in instructions) {
				if (instruction is null)
					throw new ArgumentException("Instruction list contains a null entry.", nameof(instructions));

				var touchedThisInstruction = new HashSet<Register>();
				foreach (var use in instruction.Uses) {
					if (!aggregates.TryGetValue(use.Register, out var agg)) {
						agg = new Aggregate();
						aggregates[use.Register] = agg;
					}
					agg.UseOccurrences++;
					if (use.IsRead)
						agg.IsRead = true;
					if (use.IsWritten)
						agg.IsWritten = true;
					agg.Provenance |= use.Kind;
					if (touchedThisInstruction.Add(use.Register))
						agg.InstructionCount++;
				}
			}

			var merged = new List<MergedRegisterUsage>(aggregates.Count);
			foreach (var kv in aggregates) {
				var agg = kv.Value;
				merged.Add(new MergedRegisterUsage(kv.Key, agg.IsRead, agg.IsWritten, agg.Provenance, agg.UseOccurrences, agg.InstructionCount));
			}
			SortEntries(merged, order);
			return new RegisterUsageSet(merged, order);
		}

		/// <summary>
		/// Renders the sorted set as <c>NAME:Access</c> entries separated by <c>", "</c>.
		/// The empty set renders as an empty string; the rendering rule never depends on the stream length.
		/// </summary>
		public string Format() => string.Join(", ", entries.Select(e => e.Name + ":" + e.AccessText));

		/// <summary>Same as <see cref="Format"/>.</summary>
		public override string ToString() => Format();

		internal static void SortEntries(List<MergedRegisterUsage> entries, RegisterSetOrder order) {
			switch (order) {
			case RegisterSetOrder.FixedRegisterIndex:
				entries.Sort(static (a, b) => ((int)a.Register).CompareTo((int)b.Register));
				break;
			default:
				entries.Sort(static (a, b) => {
					int cmp = string.CompareOrdinal(a.Name, b.Name);
					return cmp != 0 ? cmp : ((int)a.Register).CompareTo((int)b.Register);
				});
				break;
			}
		}

		sealed class Aggregate {
			public bool IsRead;
			public bool IsWritten;
			public RegisterUsageKinds Provenance;
			public int UseOccurrences;
			public int InstructionCount;
		}
	}
}
#endif
