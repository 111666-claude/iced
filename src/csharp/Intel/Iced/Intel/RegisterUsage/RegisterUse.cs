// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if INSTR_INFO
using System;

namespace Iced.Intel.RegisterUsage {
	/// <summary>
	/// One register use of a single instruction: a fixed register name, its access and whether the
	/// use is explicit (named by an operand) or implicit (added by the instruction's architecture model).
	/// <para>
	/// The access is the same <see cref="OpAccess"/> reported by the unchanged per-instruction entry
	/// point <see cref="InstructionInfoFactory.GetInfo(in Instruction)"/>.
	/// </para>
	/// </summary>
	public readonly struct RegisterUse : IEquatable<RegisterUse> {
		/// <summary>
		/// Constructor.
		/// </summary>
		/// <param name="register">Register.</param>
		/// <param name="access">Register access.</param>
		/// <param name="kind">Explicit or implicit provenance.</param>
		public RegisterUse(Register register, OpAccess access, RegisterUsageKinds kind)
			: this(register, access, kind, -1) {
		}

		/// <summary>
		/// Constructor.
		/// </summary>
		/// <param name="register">Register.</param>
		/// <param name="access">Register access.</param>
		/// <param name="kind">Explicit or implicit provenance.</param>
		/// <param name="operandIndex">Operand index that named the register, or <c>-1</c> for an implicit use.</param>
		public RegisterUse(Register register, OpAccess access, RegisterUsageKinds kind, int operandIndex) {
			Register = register;
			Access = access;
			Kind = kind;
			OperandIndex = operandIndex;
		}

		/// <summary>Register.</summary>
		public Register Register { get; }

		/// <summary>Register access as reported by <see cref="InstructionInfo"/>.</summary>
		public OpAccess Access { get; }

		/// <summary>Whether the use is explicit or implicit.</summary>
		public RegisterUsageKinds Kind { get; }

		/// <summary>Operand index that named the register, or <c>-1</c> when the use is implicit.</summary>
		public int OperandIndex { get; }

		/// <summary>Fixed register name (the <see cref="Register"/> enum member name).</summary>
		public string Name => Register.ToString();

		/// <summary><see langword="true"/> if the use reads the register (including conditional reads and read/write).</summary>
		public bool IsRead {
			get {
				switch (Access) {
				case OpAccess.Read:
				case OpAccess.CondRead:
				case OpAccess.ReadWrite:
				case OpAccess.ReadCondWrite:
					return true;
				default:
					return false;
				}
			}
		}

		/// <summary><see langword="true"/> if the use writes the register (including conditional writes and read/write).</summary>
		public bool IsWritten {
			get {
				switch (Access) {
				case OpAccess.Write:
				case OpAccess.CondWrite:
				case OpAccess.ReadWrite:
				case OpAccess.ReadCondWrite:
					return true;
				default:
					return false;
				}
			}
		}

		/// <summary><see langword="true"/> if the access is conditional in at least one direction.</summary>
		public bool IsConditional {
			get {
				switch (Access) {
				case OpAccess.CondRead:
				case OpAccess.CondWrite:
				case OpAccess.ReadCondWrite:
					return true;
				default:
					return false;
				}
			}
		}

		/// <summary>Equality.</summary>
		public bool Equals(RegisterUse other) =>
			Register == other.Register && Access == other.Access && Kind == other.Kind && OperandIndex == other.OperandIndex;

		/// <summary>Equality.</summary>
		public override bool Equals(object? obj) => obj is RegisterUse other && Equals(other);

		/// <summary>Hash code.</summary>
		public override int GetHashCode() => ((int)Register << 8) ^ ((int)Access <<  4) ^ (int)Kind ^ OperandIndex;

		/// <summary>Equality operator.</summary>
		public static bool operator ==(RegisterUse left, RegisterUse right) => left.Equals(right);

		/// <summary>Inequality operator.</summary>
		public static bool operator !=(RegisterUse left, RegisterUse right) => !left.Equals(right);

		/// <summary><c>NAME:Access</c></summary>
		public override string ToString() => Name + ":" + Access.ToString();
	}
}
#endif
