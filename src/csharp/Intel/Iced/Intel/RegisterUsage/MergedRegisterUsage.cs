// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if INSTR_INFO
using System;

namespace Iced.Intel.RegisterUsage {
	/// <summary>
	/// One register in a merged <see cref="RegisterUsageSet"/>: the union of every confirmed
	/// instruction's use of that fixed register, with read/write and provenance information folded in.
	/// </summary>
	public readonly struct MergedRegisterUsage : IEquatable<MergedRegisterUsage> {
		/// <summary>
		/// Constructor.
		/// </summary>
		public MergedRegisterUsage(Register register, bool isRead, bool isWritten, RegisterUsageKinds provenance, int useOccurrences, int instructionCount) {
			Register = register;
			IsRead = isRead;
			IsWritten = isWritten;
			Provenance = provenance;
			UseOccurrences = useOccurrences;
			InstructionCount = instructionCount;
		}

		/// <summary>Fixed register.</summary>
		public Register Register { get; }

		/// <summary>Fixed register name.</summary>
		public string Name => Register.ToString();

		/// <summary><see langword="true"/> if at least one confirmed instruction reads the register.</summary>
		public bool IsRead { get; }

		/// <summary><see langword="true"/> if at least one confirmed instruction writes the register.</summary>
		public bool IsWritten { get; }

		/// <summary>Whether the register was used explicitly, implicitly, or both across the prefix.</summary>
		public RegisterUsageKinds Provenance { get; }

		/// <summary>Total number of <see cref="RegisterUse"/> occurrences folded into this register.</summary>
		public int UseOccurrences { get; }

		/// <summary>Number of distinct confirmed instructions that touched this register.</summary>
		public int InstructionCount { get; }

		/// <summary>Compact access label: <c>ReadWrite</c>, <c>Read</c>, <c>Write</c> or <c>None</c>.</summary>
		public string AccessText {
			get {
				if (IsRead && IsWritten)
					return "ReadWrite";
				if (IsRead)
					return "Read";
				if (IsWritten)
					return "Write";
				return "None";
			}
		}

		/// <summary>Equality.</summary>
		public bool Equals(MergedRegisterUsage other) =>
			Register == other.Register && IsRead == other.IsRead && IsWritten == other.IsWritten &&
			Provenance == other.Provenance && UseOccurrences == other.UseOccurrences && InstructionCount == other.InstructionCount;

		/// <summary>Equality.</summary>
		public override bool Equals(object? obj) => obj is MergedRegisterUsage other && Equals(other);

		/// <summary>Hash code.</summary>
		public override int GetHashCode() => (int)Register ^ (UseOccurrences << 8) ^ (InstructionCount << 16);

		/// <summary><c>NAME:Access</c></summary>
		public override string ToString() => Name + ":" + AccessText;
	}
}
#endif
