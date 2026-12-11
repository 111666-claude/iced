// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if INSTR_INFO
using System;

namespace Iced.Intel.RegisterUsage {
	/// <summary>
	/// Resume boundary of a <see cref="RegisterUsageSession"/>: the byte offset of the next
	/// unprocessed instruction and the number of confirmed instructions in the retained prefix.
	/// </summary>
	public readonly struct RegisterUsageCheckpoint : IEquatable<RegisterUsageCheckpoint> {
		/// <summary>
		/// Constructor.
		/// </summary>
		/// <param name="byteOffset">Byte offset of the next instruction in the source byte array.</param>
		/// <param name="instructionSequence">Number of instructions already confirmed before this boundary.</param>
		public RegisterUsageCheckpoint(int byteOffset, int instructionSequence) {
			if (byteOffset < 0)
				throw new ArgumentOutOfRangeException(nameof(byteOffset));
			if (instructionSequence < 0)
				throw new ArgumentOutOfRangeException(nameof(instructionSequence));
			ByteOffset = byteOffset;
			InstructionSequence = instructionSequence;
		}

		/// <summary>Byte offset of the next instruction in the source byte array.</summary>
		public int ByteOffset { get; }

		/// <summary>Number of confirmed instructions before this boundary.</summary>
		public int InstructionSequence { get; }

		/// <summary>Equality.</summary>
		public bool Equals(RegisterUsageCheckpoint other) =>
			ByteOffset == other.ByteOffset && InstructionSequence == other.InstructionSequence;

		/// <summary>Equality.</summary>
		public override bool Equals(object? obj) => obj is RegisterUsageCheckpoint other && Equals(other);

		/// <summary>Hash code.</summary>
		public override int GetHashCode() => ByteOffset << 8 ^ InstructionSequence;

		/// <summary>Equality operator.</summary>
		public static bool operator ==(RegisterUsageCheckpoint left, RegisterUsageCheckpoint right) => left.Equals(right);

		/// <summary>Inequality operator.</summary>
		public static bool operator !=(RegisterUsageCheckpoint left, RegisterUsageCheckpoint right) => !left.Equals(right);

		/// <summary><c>byteOffset:instructionSequence</c></summary>
		public override string ToString() => ByteOffset.ToString() + ":" + InstructionSequence.ToString();
	}
}
#endif
