// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present iced project and contributors

#if DECODER
using System;
using System.Collections.Generic;
using System.Diagnostics;

namespace Iced.Intel {
	/// <summary>
	/// The result of decoding one complete instruction from a chunked stream.
	/// </summary>
	public readonly struct DecodedInstruction : IEquatable<DecodedInstruction> {
		/// <summary>
		/// The decoded instruction. Its <see cref="Instruction.IP"/> is the absolute IP of the
		/// first byte of the instruction and its <see cref="Instruction.NextIP"/> is the IP
		/// at which the next instruction starts.
		/// </summary>
		public Instruction Instruction { get; }

		/// <summary>
		/// Decoder error (<see cref="DecoderError.None"/> if the instruction is valid). A
		/// complete but invalid instruction (for example an illegal opcode) is reported here;
		/// a partial instruction whose bytes have not all arrived yet is never reported until
		/// the rest of its bytes (or end of stream) is seen.
		/// </summary>
		public DecoderError Error { get; }

		/// <summary>
		/// Constructor
		/// </summary>
		/// <param name="instruction">Decoded instruction</param>
		/// <param name="error">Decoder error</param>
		public DecodedInstruction(in Instruction instruction, DecoderError error) {
			Instruction = instruction;
			Error = error;
		}

		/// <summary>
		/// Checks if this instance is equal to <paramref name="other"/>
		/// </summary>
		/// <param name="other">Other instance</param>
		/// <returns></returns>
		public bool Equals(DecodedInstruction other) =>
			Error == other.Error && Instruction.EqualsAllBits(Instruction, other.Instruction);

		/// <summary>
		/// Checks if this instance is equal to <paramref name="obj"/>
		/// </summary>
		/// <param name="obj">Other object</param>
		/// <returns></returns>
		public override bool Equals(object? obj) => obj is DecodedInstruction other && Equals(other);

		/// <summary>
		/// Gets the hash code
		/// </summary>
		/// <returns></returns>
		public override int GetHashCode() =>
			(int)Error * 397 + Instruction.GetHashCode();

		/// <summary>
		/// ToString()
		/// </summary>
		/// <returns></returns>
		public override string ToString() =>
			Error == DecoderError.None ? Instruction.ToString() : Instruction.ToString() + " [" + Error.ToString() + "]";
	}

	/// <summary>
	/// Decodes a byte stream that arrives in arbitrary chunks (for example data read from a
	/// socket or pipe) and yields exactly the same instructions, IPs, lengths and
	/// <see cref="DecoderError"/>s as decoding the whole byte array at once.
	/// <br/>
	/// <br/>
	/// A plain <see cref="Decoder"/> backed by a <see cref="StreamCodeReader"/> treats a
	/// temporarily empty source as end of data: the first <c>-1</c> from
	/// <see cref="CodeReader.ReadByte"/> ends the current instruction with
	/// <see cref="DecoderError.NoMoreBytes"/>, advances the IP and loses the prefix/opcode
	/// bytes that were already consumed, so a multi-byte instruction split across chunks gets
	/// torn into two instructions and every later offset drifts. This class keeps the bytes of
	/// the unfinished instruction (<c>pending</c> bytes), presents them followed by every new
	/// chunk as one continuous view to a private <see cref="Decoder"/>, and only publishes an
	/// instruction once it is complete. Incomplete instructions stay pending across any number
	/// of empty chunks.
	/// <br/>
	/// <br/>
	/// State lifecycle:
	/// <list type="bullet">
	/// <item><description>Chunks are appended behind the pending bytes and the combined view is
	/// decoded; every complete instruction is published and the truncated tail (if any) stays
	/// pending until the next chunk. Pending prefixes are preserved verbatim and never replayed
	/// twice or skipped.</description></item>
	/// <item><description>An incomplete tail keeps its partial state until more data arrives or
	/// <see cref="CompleteStream"/> is called.</description></item>
	/// <item><description><see cref="Reset(ulong)"/> clears all pending bytes and starts a new,
	/// independent stream; bytes of the previous stream can never leak into the next
	/// one.</description></item>
	/// </list>
	/// This class does not allocate per chunk and is not thread safe.
	/// </summary>
	public sealed class StreamingDecoder {
		// Max x86 instruction length (IcedConstants.MaxInstructionLength is internal)
		const int MaxInstructionLength = 15;
		static readonly byte[] EmptyByteArray = new byte[0];

		readonly Decoder decoder;
		// Bytes of the single unfinished instruction carried over from earlier chunks. It is at
		// most one instruction, so it never exceeds MaxInstructionLength bytes.
		readonly byte[] pending = new byte[MaxInstructionLength];
		int pendingCount;
		// Reused decode buffer: pending bytes followed by the latest chunk. Pending is at most
		// 15 bytes and one chunk can be arbitrarily large, so grow it on demand.
		byte[] work = new byte[64];
		// IP of the first pending byte / next instruction to decode
		ulong resumeIp;
		bool enumerating;

		// Reads a linear slice [0, count) of the work buffer and reports how far it got.
		// ReadByte() returns -1 only once every work byte has been consumed.
		sealed class ArraySliceReader : CodeReader {
			byte[] data = EmptyByteArray;
			int count;
			int position;

			public void SetData(byte[] data, int count) {
				this.data = data;
				this.count = count;
				position = 0;
			}

			public int Position => position;

			public override int ReadByte() {
				if (position < count)
					return data[position++];
				return -1;
			}
		}
		readonly ArraySliceReader reader;

		/// <summary>
		/// Creates a streaming decoder
		/// </summary>
		/// <param name="bitness">16, 32 or 64</param>
		/// <param name="ip">Initial <c>IP</c>/<c>EIP</c>/<c>RIP</c> value of the first stream byte</param>
		/// <param name="options">Decoder options</param>
		public StreamingDecoder(int bitness, ulong ip = 0, DecoderOptions options = DecoderOptions.None) {
			if (bitness != 16 && bitness != 32 && bitness != 64)
				throw new ArgumentOutOfRangeException(nameof(bitness));
			reader = new ArraySliceReader();
			decoder = Decoder.Create(bitness, reader, ip, options);
			resumeIp = ip;
		}

		/// <summary>
		/// Gets the bitness (16, 32 or 64)
		/// </summary>
		public int Bitness => decoder.Bitness;

		/// <summary>
		/// IP of the next instruction that will be decoded, i.e. the IP of the first pending
		/// byte. It only advances when a complete instruction is published; truncated attempts
		/// that wait for more bytes do not move it.
		/// </summary>
		public ulong IP => resumeIp;

		/// <summary>
		/// Number of bytes of the unfinished instruction that are currently buffered waiting
		/// for more data. <c>0</c> means the next chunk starts on an instruction boundary.
		/// </summary>
		public int PendingByteCount => pendingCount;

		/// <summary>
		/// <see langword="true"/> if one or more bytes of an unfinished instruction are buffered
		/// </summary>
		public bool IsIncomplete => pendingCount != 0;

		/// <summary>
		/// Feeds one chunk of stream bytes and returns every instruction that can now be
		/// completed. The chunk may contain zero, one or many instructions, may split any
		/// instruction at any byte and may be empty; empty chunks simply retry the unfinished
		/// instruction without publishing anything.
		/// </summary>
		/// <param name="chunk">Stream bytes; the data is read, not retained</param>
		/// <returns>Complete instructions, in stream order; identical to whole-array decoding</returns>
		public List<DecodedInstruction> DecodeChunk(byte[] chunk) {
			if (chunk is null)
				throw new ArgumentNullException(nameof(chunk));
			return DecodeChunk(chunk, 0, chunk.Length);
		}

		/// <summary>
		/// Feeds one chunk of stream bytes and returns every instruction that can now be
		/// completed.
		/// </summary>
		/// <param name="chunk">Buffer containing the stream bytes; the data is read, not retained</param>
		/// <param name="offset">Index of the first stream byte in <paramref name="chunk"/></param>
		/// <param name="count">Number of stream bytes in <paramref name="chunk"/></param>
		/// <returns>Complete instructions, in stream order; identical to whole-array decoding</returns>
		public List<DecodedInstruction> DecodeChunk(byte[] chunk, int offset, int count) {
			if (chunk is null)
				throw new ArgumentNullException(nameof(chunk));
			if (offset < 0)
				throw new ArgumentOutOfRangeException(nameof(offset));
			if (count < 0)
				throw new ArgumentOutOfRangeException(nameof(count));
			if ((uint)offset + (uint)count > (uint)chunk.Length)
				throw new ArgumentOutOfRangeException(nameof(count));
			if (enumerating)
				throw new InvalidOperationException("An enumeration started by EnumerateChunk is still active.");

			var results = new List<DecodedInstruction>();
			if (count != 0)
				Decode(chunk, offset, count, results);
			return results;
		}

		/// <summary>
		/// Feeds one chunk of stream bytes and yields every instruction that can now be
		/// completed, without allocating a result list. The enumeration must finish before
		/// another chunk is fed to this instance.
		/// </summary>
		/// <param name="chunk">Stream bytes; the data is read, not retained</param>
		/// <returns>Complete instructions, in stream order; identical to whole-array decoding</returns>
		public IEnumerable<DecodedInstruction> EnumerateChunk(byte[] chunk) {
			if (chunk is null)
				throw new ArgumentNullException(nameof(chunk));
			return EnumerateChunk(chunk, 0, chunk.Length);
		}

		/// <summary>
		/// Feeds one chunk of stream bytes and yields every instruction that can now be
		/// completed, without allocating a result list.
		/// </summary>
		/// <param name="chunk">Buffer containing the stream bytes; the data is read, not retained</param>
		/// <param name="offset">Index of the first stream byte in <paramref name="chunk"/></param>
		/// <param name="count">Number of stream bytes in <paramref name="chunk"/></param>
		/// <returns>Complete instructions, in stream order; identical to whole-array decoding</returns>
		public IEnumerable<DecodedInstruction> EnumerateChunk(byte[] chunk, int offset, int count) {
			if (chunk is null)
				throw new ArgumentNullException(nameof(chunk));
			if (offset < 0)
				throw new ArgumentOutOfRangeException(nameof(offset));
			if (count < 0)
				throw new ArgumentOutOfRangeException(nameof(count));
			if ((uint)offset + (uint)count > (uint)chunk.Length)
				throw new ArgumentOutOfRangeException(nameof(count));
			if (enumerating)
				throw new InvalidOperationException("An enumeration started by EnumerateChunk is still active.");
			if (count == 0)
				yield break;
			enumerating = true;
			try {
				var results = new List<DecodedInstruction>();
				Decode(chunk, offset, count, results);
				foreach (var result in results)
					yield return result;
			}
			finally {
				enumerating = false;
			}
		}

		/// <summary>
		/// Signals that no more bytes will arrive and returns the final instruction if an
		/// incomplete tail is buffered. The returned instruction fails with
		/// <see cref="DecoderError.NoMoreBytes"/> and reports the number of bytes that had
		/// arrived, matching what whole-array decoding of the full stream reports at its end.
		/// After this call the instance has no pending bytes and a new, independent stream can
		/// be started with <see cref="Reset(ulong)"/>.
		/// </summary>
		/// <param name="result">The final, incomplete instruction, or a default value when there was no incomplete tail</param>
		/// <returns><see langword="true"/> if an incomplete tail was flushed</returns>
		public bool CompleteStream(out DecodedInstruction result) {
			if (enumerating)
				throw new InvalidOperationException("An enumeration started by EnumerateChunk is still active.");
			if (pendingCount == 0) {
				result = default;
				return false;
			}

			// Run the inner decoder one last time on the pending bytes with nothing following. It
			// stops with NoMoreBytes exactly as whole-array decoding does at the end of data.
			reader.SetData(pending, pendingCount);
			decoder.IP = resumeIp;
			var instruction = decoder.Decode();
			Debug.Assert(decoder.LastError == DecoderError.NoMoreBytes);
			var length = instruction.Length;
			result = new DecodedInstruction(instruction, DecoderError.NoMoreBytes);
			pendingCount = 0;
			resumeIp += (ulong)length;
			return true;
		}

		/// <summary>
		/// Clears all buffered bytes and starts a new, independent stream at <paramref name="ip"/>.
		/// No byte or decoder state of the previous stream can leak into the next one.
		/// </summary>
		/// <param name="ip"><c>IP</c>/<c>EIP</c>/<c>RIP</c> of the first byte of the new stream</param>
		public void Reset(ulong ip = 0) {
			if (enumerating)
				throw new InvalidOperationException("An enumeration started by EnumerateChunk is still active.");
			pendingCount = 0;
			resumeIp = ip;
		}

		void Decode(byte[] chunk, int chunkOffset, int chunkCount, List<DecodedInstruction> results) {
			// Build one continuous view = [old pending bytes][new chunk bytes].
			int total = pendingCount + chunkCount;
			if (work.Length < total)
				Array.Resize(ref work, Math.Max(work.Length * 2, total));
			Array.Copy(pending, 0, work, 0, pendingCount);
			Array.Copy(chunk, chunkOffset, work, pendingCount, chunkCount);
			reader.SetData(work, total);

			// Decode every instruction that fits in the view. The read position only moves
			// forward, so completed instructions never get replayed or skipped.
			int viewStart = 0;
			while (true) {
				decoder.IP = resumeIp;
				var instruction = decoder.Decode();
				var error = decoder.LastError;
				int tail = total - reader.Position;

				if (error == DecoderError.NoMoreBytes) {
					// The decoder wanted a byte the view does not have. The inner decoder gives
					// the same state (NoMoreBytes, every available byte consumed) whether this is
					// a chunk boundary or the true end of the stream, so it cannot be decided
					// from the bytes alone: always keep the remaining view pending and wait for
					// the next chunk or CompleteStream(). The pending bytes are the whole
					// remaining view work[viewStart..total] (consumed prefixes included), which
					// is a single unfinished instruction of at most MaxInstructionLength bytes.
					int pendingLen = total - viewStart;
					Debug.Assert(pendingLen >= 1 && pendingLen <= MaxInstructionLength);
					Array.Copy(work, viewStart, pending, 0, pendingLen);
					pendingCount = pendingLen;
					return;
				}

				// A complete instruction (valid, or invalid for a reason other than NoMoreBytes).
				results.Add(new DecodedInstruction(instruction, error));
				resumeIp += (ulong)instruction.Length;

				if (tail == 0) {
					// The view ended exactly on an instruction boundary; nothing is left pending.
					Debug.Assert(reader.Position == total);
					pendingCount = 0;
					return;
				}
				// Bytes for the next instruction remain; keep decoding from the same view.
				viewStart = reader.Position;
			}
		}
	}
}
#endif
