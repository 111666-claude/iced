// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if INSTR_INFO
using System;
using System.Collections.Generic;
using System.Threading;

namespace Iced.Intel.RegisterUsage {
	/// <summary>
	/// Incremental, resumable register-usage session over one contiguous code byte array.
	/// <para>
	/// Each decoded instruction becomes a confirmed entry only after successful analysis; the merged
	/// set is updated atomically at that boundary. Cancellation is honored before decoding the next
	/// instruction, so an instruction that has not been confirmed can never contribute registers.
	/// A session stopped by cancellation can be drained again with a fresh token: the retained prefix
	/// and decoder position are kept and the remaining instructions are confirmed exactly once.
	/// </para>
	/// </summary>
	public sealed class RegisterUsageSession : IDisposable {
		readonly Decoder decoder;
		readonly RegisterUsageCollector collector;
		int cursorOffset;
		DecoderError failureError = DecoderError.None;
		bool terminal;

		/// <summary>
		/// Creates a session over <paramref name="code"/>.
		/// </summary>
		/// <param name="code">Code bytes.</param>
		/// <param name="bitness">16, 32 or 64.</param>
		/// <param name="baseIp">Address of the first byte of <paramref name="code"/>.</param>
		/// <param name="options">Decoder options.</param>
		/// <param name="order">Merged set name order.</param>
		/// <param name="checkpoint">Optional resume checkpoint (byte offset and confirmed sequence).</param>
		public RegisterUsageSession(
			byte[] code,
			int bitness = 64,
			ulong baseIp = 0,
			DecoderOptions options = DecoderOptions.None,
			RegisterSetOrder order = RegisterSetOrder.NameOrdinal,
			RegisterUsageCheckpoint? checkpoint = null) {
			if (code is null)
				throw new ArgumentNullException(nameof(code));
			if (bitness is not (16 or 32 or 64))
				throw new ArgumentOutOfRangeException(nameof(bitness), "Bitness must be 16, 32 or 64.");

			var cp = checkpoint ?? default;
			if (cp.ByteOffset < 0 || cp.ByteOffset > code.Length)
				throw new ArgumentOutOfRangeException(nameof(checkpoint), "Checkpoint byte offset is outside the code array.");
			if (cp.InstructionSequence < 0)
				throw new ArgumentOutOfRangeException(nameof(checkpoint), "Checkpoint sequence is negative.");

			cursorOffset = cp.ByteOffset;
			collector = new RegisterUsageCollector(order, null, cp.InstructionSequence);

			var reader = new ByteArrayCodeReader(code, cp.ByteOffset, code.Length - cp.ByteOffset);
			decoder = Decoder.Create(bitness, reader, baseIp + (ulong)cp.ByteOffset, options);
		}

		/// <summary>Collector holding the verified prefix.</summary>
		public RegisterUsageCollector Collector => collector;

		/// <summary>Current resume boundary after the retained verified prefix.</summary>
		public RegisterUsageCheckpoint Checkpoint =>
			new RegisterUsageCheckpoint(cursorOffset, collector.SequenceOffset + collector.ConfirmedCount);

		/// <summary>
		/// The session owns only managed state; <c>Dispose</c> is provided for <c>using</c> semantics
		/// and future resource ownership.
		/// </summary>
		public void Dispose() {
			// No unmanaged resources.
		}

		/// <summary>
		/// Processes the next instruction at the current boundary.
		/// </summary>
		/// <returns>The step outcome.</returns>
		public RegisterUsageStop TryStep(CancellationToken cancellationToken, out InstructionRegisterUsage? confirmed) {
			confirmed = null;
			if (terminal)
				return RegisterUsageStop.EndOfStream;
			if (cancellationToken.IsCancellationRequested)
				return RegisterUsageStop.Cancelled;

			decoder.Decode(out var instruction);
			if (instruction.Length == 0) {
				terminal = true;
				return RegisterUsageStop.EndOfStream;
			}

			int startOffset = cursorOffset;
			int endOffset = startOffset + instruction.Length;

			if (instruction.IsInvalid) {
				// The failing instruction is deliberately not confirmed and the cursor stays at the
				// verified prefix boundary so the prefix (and its checkpoint) remain exact.
				failureError = decoder.LastError;
				terminal = true;
				return RegisterUsageStop.DecodeFailed;
			}

			if (!collector.TryConfirm(instruction, out var usage) || usage is null) {
				failureError = DecoderError.InvalidInstruction;
				terminal = true;
				return RegisterUsageStop.DecodeFailed;
			}

			cursorOffset = endOffset;
			confirmed = usage;
			return RegisterUsageStop.Confirmed;
		}

		/// <summary>
		/// Drains the session until end of stream, decode failure or cancellation. The callback runs
		/// after each instruction is confirmed (so canceling from the callback stops before the next one).
		/// The method can be called again after a cancellation with a new token to retry the remaining
		/// suffix on the same retained prefix.
		/// </summary>
		public RegisterUsageReport Drain(Action<InstructionRegisterUsage>? onConfirmed = null, CancellationToken cancellationToken = default) {
			while (true) {
				var stop = TryStep(cancellationToken, out var usage);
				if (stop == RegisterUsageStop.Confirmed) {
					onConfirmed?.Invoke(usage!);
					continue;
				}
				return BuildReport(stop);
			}
		}

		/// <summary>Drains the whole session and returns the report for the retained prefix.</summary>
		public RegisterUsageReport ScanAll(CancellationToken cancellationToken = default) => Drain(null, cancellationToken);

		RegisterUsageReport BuildReport(RegisterUsageStop stop) {
			RegisterUsageStatus status;
			DecoderError error = DecoderError.None;
			switch (stop) {
			case RegisterUsageStop.EndOfStream:
				status = RegisterUsageStatus.Completed;
				break;
			case RegisterUsageStop.Cancelled:
				status = RegisterUsageStatus.Cancelled;
				break;
			case RegisterUsageStop.DecodeFailed:
				status = RegisterUsageStatus.DecodeFailed;
				error = failureError;
				break;
			default:
				throw new InvalidOperationException("Unknown stop state: " + stop.ToString());
			}

			return new RegisterUsageReport(status, error, Checkpoint, collector.Instructions, collector.Merged);
		}
	}

	/// <summary>
	/// Stateless facade for one-shot register-usage scans over fixed instruction sequences.
	/// </summary>
	public static class RegisterUsageScanner {
		/// <summary>
		/// Decodes and merges a complete code byte array.
		/// </summary>
		/// <param name="data">Code bytes.</param>
		/// <param name="bitness">16, 32 or 64.</param>
		/// <param name="baseIp">Address of the first byte.</param>
		/// <param name="options">Decoder options.</param>
		/// <param name="order">Merged set name order.</param>
		/// <param name="cancellationToken">Cancellation observed at instruction boundaries.</param>
		public static RegisterUsageReport Scan(
			byte[] data,
			int bitness = 64,
			ulong baseIp = 0,
			DecoderOptions options = DecoderOptions.None,
			RegisterSetOrder order = RegisterSetOrder.NameOrdinal,
			CancellationToken cancellationToken = default) {
			if (data is null)
				throw new ArgumentNullException(nameof(data));
			using var session = new RegisterUsageSession(data, bitness, baseIp, options, order, null);
			return session.ScanAll(cancellationToken);
		}

		/// <summary>
		/// Merges an already decoded instruction sequence without decoding again. An invalid instruction
		/// stops the scan; the instructions before it form the retained verified prefix.
		/// </summary>
		/// <param name="instructions">Decoded instructions in stream order.</param>
		/// <param name="order">Merged set name order.</param>
		public static RegisterUsageReport Scan(IReadOnlyList<Instruction> instructions, RegisterSetOrder order = RegisterSetOrder.NameOrdinal) {
			if (instructions is null)
				throw new ArgumentNullException(nameof(instructions));

			var collector = new RegisterUsageCollector(order);
			var status = RegisterUsageStatus.Completed;
			var error = DecoderError.None;

			for (int i = 0; i < instructions.Count; i++) {
				var instruction = instructions[i];
				if (instruction.IsInvalid) {
					status = RegisterUsageStatus.DecodeFailed;
					error = DecoderError.InvalidInstruction;
					break;
				}
				collector.Confirm(instruction);
			}

			var checkpoint = new RegisterUsageCheckpoint(0, collector.ConfirmedCount);
			return new RegisterUsageReport(status, error, checkpoint, collector.Instructions, collector.Merged);
		}
	}
}
#endif
