// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if INSTR_INFO
using System;
using System.Collections.Generic;
using System.Text;

namespace Iced.Intel.RegisterUsage {
	/// <summary>
	/// The result of a register-usage scan: the lifecycle status, the independently listed per-instruction
	/// information of the verified prefix and the stable cross-instruction merged register set.
	/// <para>
	/// After a decode failure or cancellation, <see cref="Instructions"/> and <see cref="Merged"/>
	/// contain exactly the verified prefix; the instruction that failed or was in flight is never included.
	/// </para>
	/// </summary>
	public sealed class RegisterUsageReport {
		/// <summary>
		/// Constructor.
		/// </summary>
		public RegisterUsageReport(
			RegisterUsageStatus status,
			DecoderError decoderError,
			RegisterUsageCheckpoint checkpoint,
			IReadOnlyList<InstructionRegisterUsage> instructions,
			RegisterUsageSet merged) {
			Status = status;
			DecoderError = decoderError;
			Checkpoint = checkpoint;
			Instructions = instructions ?? throw new ArgumentNullException(nameof(instructions));
			Merged = merged ?? throw new ArgumentNullException(nameof(merged));
		}

		/// <summary>Terminal lifecycle status of the scan.</summary>
		public RegisterUsageStatus Status { get; }

		/// <summary>Decoder error when <see cref="Status"/> is <see cref="RegisterUsageStatus.DecodeFailed"/>; otherwise <see cref="DecoderError.None"/>.</summary>
		public DecoderError DecoderError { get; }

		/// <summary>Resume boundary after the retained verified prefix.</summary>
		public RegisterUsageCheckpoint Checkpoint { get; }

		/// <summary>Confirmed per-instruction information in stream order (the verified prefix).</summary>
		public IReadOnlyList<InstructionRegisterUsage> Instructions { get; }

		/// <summary>Stable merged register set of <see cref="Instructions"/>.</summary>
		public RegisterUsageSet Merged { get; }

		/// <summary>Number of confirmed instructions in the prefix.</summary>
		public int ConfirmedCount => Instructions.Count;

		/// <summary><see langword="true"/> when every instruction of the stream was confirmed.</summary>
		public bool IsCompleted => Status == RegisterUsageStatus.Completed;

		/// <summary>
		/// Renders the full report: one stable line per instruction with separate explicit/implicit
		/// sections, followed by the merged sorted register set. The rendering shape is the same for
		/// empty and single-instruction streams.
		/// </summary>
		public string Format() {
			var sb = new StringBuilder();
			sb.Append("Register usage report: ").Append(Instructions.Count).Append(" instruction(s), ")
			  .Append(Merged.Count).Append(" register(s), status=").Append(Status.ToString());
			if (Status == RegisterUsageStatus.DecodeFailed)
				sb.Append(" (").Append(DecoderError.ToString()).Append(')');
			for (int i = 0; i < Instructions.Count; i++) {
				sb.AppendLine();
				sb.Append(Instructions[i].FormatLine());
			}
			sb.AppendLine();
			sb.Append("Merged [").Append(Merged.Order.ToString()).Append("]: ").Append(Merged.Format());
			return sb.ToString();
		}

		/// <summary>Same as <see cref="Format"/>.</summary>
		public override string ToString() => Format();
	}
}
#endif
