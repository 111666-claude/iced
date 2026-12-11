// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if INSTR_INFO
using System;

namespace Iced.Intel.RegisterUsage {
	/// <summary>
	/// Provenance of a single register use inside one instruction.
	/// </summary>
	[Flags]
	public enum RegisterUsageKinds : byte {
		/// <summary>No provenance (used only as an internal default).</summary>
		None = 0,

		/// <summary>
		/// The register is named by an explicit instruction operand: a register operand, the base/index
		/// register or an explicit segment prefix of a memory operand, or an opmask register.
		/// </summary>
		Explicit = 1,

		/// <summary>
		/// The register is used implicitly by the instruction without being named in its operands,
		/// eg. <c>RSP</c> for <c>PUSH</c>/<c>POP</c>/<c>RET</c>, <c>RAX</c>/<c>RDX</c> for <c>MUL</c>,
		/// or <c>RCX</c>/<c>RSI</c>/<c>RDI</c> for <c>REP MOVS</c>.
		/// </summary>
		Implicit = 2,
	}

	/// <summary>
	/// Sort order used when materializing a merged <see cref="RegisterUsageSet"/>.
	/// </summary>
	public enum RegisterSetOrder {
		/// <summary>
		/// Sort the fixed register names with ordinal (culture-invariant) string comparison,
		/// eg. <c>RAX</c>, <c>RBX</c>, <c>RCX</c>, <c>RDI</c>, <c>RDX</c>, <c>RSI</c>, <c>RSP</c>.
		/// </summary>
		NameOrdinal = 0,

		/// <summary>
		/// Sort by the fixed <see cref="Register"/> enum/table index, i.e. the canonical register
		/// ordering defined by the iced register table (8-bit, 16-bit, 32-bit, 64-bit, IP, segments, ...).
		/// </summary>
		FixedRegisterIndex = 1,
	}

	/// <summary>
	/// Lifecycle status of a register-usage scan over an instruction stream.
	/// </summary>
	public enum RegisterUsageStatus {
		/// <summary>The whole stream was decoded and every instruction was confirmed.</summary>
		Completed = 0,

		/// <summary>Cancellation was requested at an instruction boundary; only the verified prefix is retained.</summary>
		Cancelled = 1,

		/// <summary>Decoding failed at an instruction; the failing instruction was not confirmed and only the verified prefix is retained.</summary>
		DecodeFailed = 2,
	}

	/// <summary>
	/// Outcome of one incremental <see cref="RegisterUsageSession.TryStep"/> call.
	/// </summary>
	public enum RegisterUsageStop {
		/// <summary>The next instruction was decoded, analyzed and added to the verified prefix.</summary>
		Confirmed = 0,

		/// <summary>The end of the input stream was reached.</summary>
		EndOfStream = 1,

		/// <summary>The cancellation token was already canceled at a boundary; nothing new was decoded or merged.</summary>
		Cancelled = 2,

		/// <summary>The next instruction decoded as invalid; it was not confirmed.</summary>
		DecodeFailed = 3,
	}
}
#endif
