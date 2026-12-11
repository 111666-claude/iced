// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if DECODER
using System;

namespace Iced.Intel.BlockScan {
	/// <summary>
	/// Options for <see cref="ControlFlowBlockScanner"/> and <see cref="BlockScanSession"/>.
	/// The defaults implement the canonical leader-based basic-block partition used by the acceptance
	/// manifest: region starts, direct branch targets and the instructions following terminators are
	/// block leaders; a block ends at a branch/return/interrupt/invalid instruction. Calls do not end
	/// a block because control returns to the following instruction.
	/// </summary>
	public sealed class BlockScanOptions {
		/// <summary>Default decoder bitness for regions that do not specify their own (16/32/64). Default: 64.</summary>
		public int DefaultBitness { get; set; } = 64;

		/// <summary>Options forwarded to the underlying Iced <see cref="Decoder"/>.</summary>
		public DecoderOptions DecoderOptions { get; set; } = DecoderOptions.None;

		/// <summary>
		/// Start a new block at every direct branch target mapped into a region. This keeps every branch
		/// endpoint aligned with a block start even for backward or middle-of-stream targets. Default: <see langword="true"/>.
		/// </summary>
		public bool SplitAtBranchTargets { get; set; } = true;

		/// <summary>Start a new block at the target of a direct <c>CALL</c>. Default: <see langword="false"/> (calls are not block terminators).</summary>
		public bool SplitAtCallTargets { get; set; }

		/// <summary>Treat <c>INT</c>/<c>INT3</c>/<c>INTO</c> and related interrupt instructions as block terminators. Default: <see langword="true"/>.</summary>
		public bool TerminateOnInterrupt { get; set; } = true;

		/// <summary>Treat invalid/exception instructions (<c>UD2</c>, <c>Code.INVALID</c>, truncated tail) as block terminators. Default: <see langword="true"/>.</summary>
		public bool TerminateOnInvalid { get; set; } = true;

		/// <summary>
		/// Hard bound on scanner-owned block auxiliary capacity (the leader bitmap, one bit per code byte).
		/// The scan fails with <see cref="BlockScanCapacityException"/> if the required bitmap exceeds it.
		/// Default: 2 MiB, matching the acceptance gate for an 8 MiB region (bitmap = 1 MiB).
		/// </summary>
		public long AuxiliaryCapacityLimitBytes { get; set; } = 2L * 1024 * 1024;

		/// <summary>Creates options with the canonical defaults.</summary>
		public static BlockScanOptions Default => new BlockScanOptions();

		internal int EffectiveBitness(CodeRegion region) => region.Bitness != 0 ? region.Bitness : DefaultBitness;

		internal bool IsTerminator(FlowControl flow) {
			switch (flow) {
			case FlowControl.ConditionalBranch:
			case FlowControl.UnconditionalBranch:
			case FlowControl.IndirectBranch:
			case FlowControl.Return:
			case FlowControl.XbeginXabortXend:
				return true;
			case FlowControl.Interrupt:
				return TerminateOnInterrupt;
			case FlowControl.Exception:
				return TerminateOnInvalid;
			default:
				return false; // Next, Call, IndirectCall
			}
		}
	}

	/// <summary>Thrown when a scan would exceed the configured bounded auxiliary capacity.</summary>
	public sealed class BlockScanCapacityException : Exception {
		/// <summary>Requested auxiliary capacity in bytes.</summary>
		public long RequestedBytes { get; }

		/// <summary>Configured limit in bytes.</summary>
		public long LimitBytes { get; }

		/// <summary>Creates the exception.</summary>
		public BlockScanCapacityException(long requestedBytes, long limitBytes)
			: base($"Block scanner auxiliary capacity {requestedBytes} bytes exceeds the limit {limitBytes} bytes") {
			RequestedBytes = requestedBytes;
			LimitBytes = limitBytes;
		}
	}
}
#endif
