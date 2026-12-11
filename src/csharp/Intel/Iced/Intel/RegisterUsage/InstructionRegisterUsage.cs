// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if INSTR_INFO
using System;
using System.Collections.Generic;
using System.Text;

namespace Iced.Intel.RegisterUsage {
	/// <summary>
	/// The independent register-usage information for one confirmed instruction.
	/// <para>
	/// <see cref="Uses"/> preserves the order produced by the unchanged <see cref="InstructionInfo"/>
	/// entry point (explicit operand uses first, then implied uses). <see cref="ExplicitUses"/> and
	/// <see cref="ImplicitUses"/> list the two provenance classes separately, so every explicit and
	/// implicit register use of the instruction can be checked on its own.
	/// </para>
	/// </summary>
	public sealed class InstructionRegisterUsage {
		/// <summary>
		/// Constructor.
		/// </summary>
		/// <param name="sequence">Zero-based position of the instruction in the confirmed prefix.</param>
		/// <param name="ip">Instruction start address.</param>
		/// <param name="length">Instruction length in bytes.</param>
		/// <param name="code">Instruction code.</param>
		/// <param name="mnemonic">Instruction mnemonic.</param>
		/// <param name="uses">All register uses in the library's emission order.</param>
		public InstructionRegisterUsage(int sequence, ulong ip, int length, Code code, Mnemonic mnemonic, IReadOnlyList<RegisterUse> uses) {
			if (uses is null)
				throw new ArgumentNullException(nameof(uses));
			if (sequence < 0)
				throw new ArgumentOutOfRangeException(nameof(sequence));
			if (length < 0)
				throw new ArgumentOutOfRangeException(nameof(length));

			Sequence = sequence;
			IP = ip;
			Length = length;
			Code = code;
			Mnemonic = mnemonic;
			Uses = uses;

			var explicitUses = new List<RegisterUse>(uses.Count);
			var implicitUses = new List<RegisterUse>(uses.Count);
			var readUses = new List<RegisterUse>(uses.Count);
			var writtenUses = new List<RegisterUse>(uses.Count);
			var readRegisters = new List<Register>(uses.Count);
			var writtenRegisters = new List<Register>(uses.Count);
			var readSeen = new HashSet<Register>();
			var writtenSeen = new HashSet<Register>();

			for (int i = 0; i < uses.Count; i++) {
				var use = uses[i];
				if ((use.Kind & RegisterUsageKinds.Explicit) != 0)
					explicitUses.Add(use);
				if ((use.Kind & RegisterUsageKinds.Implicit) != 0)
					implicitUses.Add(use);
				if (use.IsRead) {
					readUses.Add(use);
					if (readSeen.Add(use.Register))
						readRegisters.Add(use.Register);
				}
				if (use.IsWritten) {
					writtenUses.Add(use);
					if (writtenSeen.Add(use.Register))
						writtenRegisters.Add(use.Register);
				}
			}

			ExplicitUses = explicitUses;
			ImplicitUses = implicitUses;
			ReadUses = readUses;
			WrittenUses = writtenUses;
			ReadRegisters = readRegisters;
			WrittenRegisters = writtenRegisters;
		}

		/// <summary>Zero-based position in the confirmed instruction prefix.</summary>
		public int Sequence { get; }

		/// <summary>Instruction start address.</summary>
		public ulong IP { get; }

		/// <summary>Instruction length in bytes.</summary>
		public int Length { get; }

		/// <summary>Instruction code.</summary>
		public Code Code { get; }

		/// <summary>Instruction mnemonic.</summary>
		public Mnemonic Mnemonic { get; }

		/// <summary>All register uses in the per-instruction info order (explicit then implicit where applicable).</summary>
		public IReadOnlyList<RegisterUse> Uses { get; }

		/// <summary>Explicit register uses (registers named by the instruction operands), in info order.</summary>
		public IReadOnlyList<RegisterUse> ExplicitUses { get; }

		/// <summary>Implicit register uses (hardcoded by the instruction architecture), in info order.</summary>
		public IReadOnlyList<RegisterUse> ImplicitUses { get; }

		/// <summary>Uses that read the register, in info order.</summary>
		public IReadOnlyList<RegisterUse> ReadUses { get; }

		/// <summary>Uses that write the register, in info order.</summary>
		public IReadOnlyList<RegisterUse> WrittenUses { get; }

		/// <summary>Distinct registers read by this instruction, in first-occurrence order.</summary>
		public IReadOnlyList<Register> ReadRegisters { get; }

		/// <summary>Distinct registers written by this instruction, in first-occurrence order.</summary>
		public IReadOnlyList<Register> WrittenRegisters { get; }

		/// <summary>
		/// Renders one stable, human-checkable line for this instruction, with explicit and implicit
		/// uses listed in separate sections.
		/// </summary>
		public string FormatLine() {
			var sb = new StringBuilder();
			sb.Append('[').Append(Sequence.ToString("D4")).Append("] 0x").Append(IP.ToString("X")).Append(' ').Append(Mnemonic.ToString());
			sb.Append(" | explicit: ").Append(FormatUses(ExplicitUses));
			sb.Append(" | implicit: ").Append(FormatUses(ImplicitUses));
			return sb.ToString();
		}

		internal static string FormatUses(IReadOnlyList<RegisterUse> uses) {
			if (uses.Count == 0)
				return "-";
			var sb = new StringBuilder();
			for (int i = 0; i < uses.Count; i++) {
				if (i != 0)
					sb.Append(", ");
				sb.Append(uses[i].Name).Append(':').Append(uses[i].Access.ToString());
			}
			return sb.ToString();
		}

		/// <summary>Same as <see cref="FormatLine"/>.</summary>
		public override string ToString() => FormatLine();
	}
}
#endif
