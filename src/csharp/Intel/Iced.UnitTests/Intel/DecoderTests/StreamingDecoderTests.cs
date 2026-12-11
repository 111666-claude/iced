// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present iced project and contributors

using System;
using System.Collections.Generic;
using System.Linq;
using Iced.Intel;
using Xunit;

namespace Iced.UnitTests.Intel.DecoderTests {
	// Tests for the chunked-stream decoder. Every test compares against whole-array decoding,
	// which is the reference behavior the streaming decoder must match instruction by
	// instruction (code/IP/length/error), at every possible chunk cut point.
	public sealed class StreamingDecoderTests {
		// Instructions with long prefix chains, VEX/EVEX prefixes, ModRM/SIB, displacements and
		// immediates so cuts land between every kind of byte. All are valid in 64-bit mode.
		static readonly byte[] SampleStream = HexUtils.ToByteArray(
			// 9 bytes: REX.W + 66 + F2 + F3 + 66 prefixes, opcode, ModRM, disp32
			"66F2F366488B042578563412" +
			// 6 bytes: EVEX vaddps zmm0{k1}{z}, zmm1, [rax+0x12345678]
			"62F17449580408" +
			// 3 bytes: VEX vxorps ymm2, ymm3, ymm4
			"C5ECD1E3" +
			// 7 bytes: mov rax, imm64
			"48B80011223344556677" +
			// 5 bytes: rel32 branch
			"E911223344" +
			// 15 bytes: maximum-length legal-ish prefix chain + mov
			"666666666666666666666666666689D9" +
			// 2 bytes: nop; 1-byte ret
			"90C3" +
			// invalid opcode (complete but invalid -> InvalidInstruction, not NoMoreBytes)
			"0F0B" +
			// lock without a lockable instruction -> invalid
			"F090" +
			// another valid instruction after the invalid ones
			"31C0"
		);

		sealed class ReferenceResult {
			public readonly Instruction Instruction;
			public readonly DecoderError Error;
			public ReferenceResult(in Instruction instruction, DecoderError error) {
				Instruction = instruction;
				Error = error;
			}
		}

		static List<ReferenceResult> DecodeReference(int bitness, byte[] data, ulong ip, DecoderOptions options = DecoderOptions.None) {
			var decoder = Decoder.Create(bitness, new ByteArrayCodeReader(data), ip, options);
			var list = new List<ReferenceResult>();
			while (decoder.IP - ip < (ulong)data.Length) {
				var instr = decoder.Decode();
				list.Add(new ReferenceResult(instr, decoder.LastError));
				if (instr.Length == 0)
					break;
			}
			return list;
		}

		static void AssertEqual(List<ReferenceResult> expected, List<DecodedInstruction> actual) {
			Assert.Equal(expected.Count, actual.Count);
			for (int i = 0; i < expected.Count; i++) {
				var e = expected[i];
				var a = actual[i];
				Assert.True(Instruction.EqualsAllBits(e.Instruction, a.Instruction),
					$"Instruction #{i} differs: expected {e.Instruction}, got {a.Instruction}");
				Assert.Equal(e.Error, a.Error);
				Assert.Equal(e.Instruction.IP, a.Instruction.IP);
				Assert.Equal(e.Instruction.NextIP, a.Instruction.NextIP);
				Assert.Equal(e.Instruction.Length, a.Instruction.Length);
			}
		}

		static List<DecodedInstruction> FeedFixedChunks(StreamingDecoder decoder, byte[] data, int chunkSize) {
			var all = new List<DecodedInstruction>();
			for (int off = 0; off < data.Length; off += chunkSize) {
				int count = Math.Min(chunkSize, data.Length - off);
				all.AddRange(decoder.DecodeChunk(data, off, count));
			}
			return all;
		}

		// Feeds every byte in fixed-size chunks and then signals end of stream, so any buffered
		// tail is flushed exactly as whole-array decoding would report it.
		static List<DecodedInstruction> FeedAndComplete(StreamingDecoder decoder, byte[] data, int chunkSize) {
			var all = FeedFixedChunks(decoder, data, chunkSize);
			if (decoder.CompleteStream(out var tail))
				all.Add(tail);
			Assert.False(decoder.IsIncomplete);
			return all;
		}

		[Theory]
		[InlineData(16)]
		[InlineData(32)]
		[InlineData(64)]
		void Every_cut_point_matches_whole_array_decoding(int bitness) {
			const ulong ip = 0x7FFF_FFFF_FFFF_0000UL;
			for (int cut = 1; cut < SampleStream.Length; cut++) {
				var expected = DecodeReference(bitness, SampleStream, ip);

				var decoder = new StreamingDecoder(bitness, ip);
				var actual = new List<DecodedInstruction>();
				actual.AddRange(decoder.DecodeChunk(SubArray(SampleStream, 0, cut)));
				actual.AddRange(decoder.DecodeChunk(SubArray(SampleStream, cut, SampleStream.Length - cut)));
				if (decoder.CompleteStream(out var tail))
					actual.Add(tail);

				AssertEqual(expected, actual);
				Assert.False(decoder.IsIncomplete);
				Assert.Equal(0, decoder.PendingByteCount);
				Assert.Equal(ip + (ulong)SampleStream.Length, decoder.IP);
			}
		}

		[Theory]
		[InlineData(16)]
		[InlineData(32)]
		[InlineData(64)]
		void Every_fixed_chunk_size_matches_whole_array_decoding(int bitness) {
			const ulong ip = 0x1000;
			var expected = DecodeReference(bitness, SampleStream, ip);
			// chunk size 1 = the harshest possible fragmentation: one byte per feed
			for (int chunkSize = 1; chunkSize <= SampleStream.Length + 2; chunkSize++) {
				var decoder = new StreamingDecoder(bitness, ip);
				var actual = FeedAndComplete(decoder, SampleStream, chunkSize);
				AssertEqual(expected, actual);
				Assert.Equal(ip + (ulong)SampleStream.Length, decoder.IP);
			}
		}

		[Fact]
		void Empty_chunks_do_not_split_or_emit_anything() {
			const ulong ip = 0x2000;
			var expected = DecodeReference(64, SampleStream, ip);

			var decoder = new StreamingDecoder(64, ip);
			var actual = new List<DecodedInstruction>();
			// Leading empties, and an empty chunk after every single real byte.
			Assert.Empty(decoder.DecodeChunk(EmptyArray()));
			for (int i = 0; i < SampleStream.Length; i++) {
				Assert.Empty(decoder.DecodeChunk(EmptyArray()));
				actual.AddRange(decoder.DecodeChunk(new[] { SampleStream[i] }));
				Assert.Empty(decoder.DecodeChunk(EmptyArray()));
			}
			Assert.Empty(decoder.DecodeChunk(EmptyArray()));

			if (decoder.CompleteStream(out var tail))
				actual.Add(tail);
			AssertEqual(expected, actual);
		}

		[Fact]
		void Incomplete_tail_stays_pending_and_resumes_without_replay_or_skip() {
			const ulong ip = 0x3000;
			// Cut inside the 10-byte EVEX instruction (offset 14 in SampleStream) at byte 4 of it.
			int cut = 14 + 4;
			var expected = DecodeReference(64, SampleStream, ip);

			var decoder = new StreamingDecoder(64, ip);
			var first = decoder.DecodeChunk(SubArray(SampleStream, 0, cut));
			// Only instructions fully inside the first part are published; the EVEX instruction
			// is held back even though four of its bytes already arrived, and the decoder IP
			// points at the start of that held-back instruction.
			Assert.True(decoder.IsIncomplete);
			Assert.Equal(expected[first.Count].Instruction.IP, decoder.IP);
			int pendingAfterFirst = decoder.PendingByteCount;

			// Repeated empty feeds must not change anything: no duplicate, no error, no byte lost.
			Assert.Empty(decoder.DecodeChunk(EmptyArray()));
			Assert.Empty(decoder.DecodeChunk(EmptyArray()));
			Assert.Equal(pendingAfterFirst, decoder.PendingByteCount);
			int countAfterEmpties = first.Count;

			// Feed the remaining bytes and end the stream; the EVEX instruction is completed
			// exactly once and every later instruction matches the reference.
			var rest = decoder.DecodeChunk(SubArray(SampleStream, cut, SampleStream.Length - cut));
			if (decoder.CompleteStream(out var tail))
				rest.Add(tail);
			var actual = first.Concat(rest).ToList();
			Assert.Equal(actual.Count, countAfterEmpties + rest.Count);
			Assert.False(decoder.IsIncomplete);
			AssertEqual(expected, actual);
		}

		[Fact]
		void Resume_matches_when_each_instruction_arrives_one_byte_at_a_time() {
			const ulong ip = 0x4000;
			var expected = DecodeReference(64, SampleStream, ip);
			var decoder = new StreamingDecoder(64, ip);
			var actual = FeedAndComplete(decoder, SampleStream, 1);
			AssertEqual(expected, actual);
			Assert.False(decoder.IsIncomplete);
		}

		[Fact]
		void CompleteStream_reports_NoMoreBytes_like_the_reference_decoder() {
			const ulong ip = 0x5000;
			// Split a 9-byte instruction after 3 bytes; the tail never arrives.
			int cut = 3;
			var full = DecodeReference(64, SampleStream, ip);
			var partialReference = DecodeReference(64, SubArray(SampleStream, 0, cut), ip);
			var lastRef = partialReference[partialReference.Count - 1];
			Assert.Equal(DecoderError.NoMoreBytes, lastRef.Error);

			var decoder = new StreamingDecoder(64, ip);
			var before = decoder.DecodeChunk(SubArray(SampleStream, 0, cut));
			Assert.True(decoder.IsIncomplete);
			Assert.True(decoder.CompleteStream(out var flushed));
			Assert.Equal(DecoderError.NoMoreBytes, flushed.Error);
			Assert.True(Instruction.EqualsAllBits(lastRef.Instruction, flushed.Instruction));
			Assert.Equal(lastRef.Instruction.Length, flushed.Instruction.Length);
			Assert.False(decoder.IsIncomplete);
			Assert.Equal(0, decoder.PendingByteCount);

			// The instructions published before the truncated tail still match.
			var expectedBefore = full.Take(before.Count).ToList();
			AssertEqual(expectedBefore, before);

			// Calling again on an empty state is a no-op.
			Assert.False(decoder.CompleteStream(out var nothing));
			Assert.Equal(default, nothing);
		}

		[Fact]
		void Reset_starts_an_independent_stream_without_cross_stream_pollution() {
			const ulong ip1 = 0x6000;
			const ulong ip2 = 0xDEAD_BEEF_0000UL;
			var stream1 = SampleStream;
			var stream2 = HexUtils.ToByteArray("4889E8" + "55" + "4883C004");
			var expected2 = DecodeReference(64, stream2, ip2);

			var decoder = new StreamingDecoder(64, ip1);
			// Leave the first stream half-decoded with an incomplete tail.
			decoder.DecodeChunk(SubArray(stream1, 0, 5));
			Assert.True(decoder.IsIncomplete);

			decoder.Reset(ip2);
			Assert.False(decoder.IsIncomplete);
			Assert.Equal(0, decoder.PendingByteCount);
			Assert.Equal(ip2, decoder.IP);

			// Feed the new stream in awkward chunks and verify no byte/state from stream 1 leaks.
			var actual = new List<DecodedInstruction>();
			actual.AddRange(decoder.DecodeChunk(SubArray(stream2, 0, 2)));
			actual.AddRange(decoder.DecodeChunk(EmptyArray()));
			actual.AddRange(decoder.DecodeChunk(SubArray(stream2, 2, 3)));
			actual.AddRange(decoder.DecodeChunk(SubArray(stream2, 5, stream2.Length - 5)));
			if (decoder.CompleteStream(out var tail))
				actual.Add(tail);
			AssertEqual(expected2, actual);
			Assert.Equal(ip2 + (ulong)stream2.Length, decoder.IP);
		}

		[Fact]
		void EnumerateChunk_yields_the_same_instructions() {
			const ulong ip = 0x7000;
			var expected = DecodeReference(64, SampleStream, ip);
			var decoder = new StreamingDecoder(64, ip);
			var actual = new List<DecodedInstruction>();
			int cut = SampleStream.Length / 3;
			foreach (var instr in decoder.EnumerateChunk(SubArray(SampleStream, 0, cut)))
				actual.Add(instr);
			foreach (var instr in decoder.EnumerateChunk(SubArray(SampleStream, cut, SampleStream.Length - cut)))
				actual.Add(instr);
			if (decoder.CompleteStream(out var tail))
				actual.Add(tail);
			AssertEqual(expected, actual);
		}

		[Fact]
		void Fuzz_random_streams_and_cut_patterns_against_reference() {
			const ulong ip = 0x8000;
			var rng = new Random(0x404_404);
			for (int bitnessIndex = 0; bitnessIndex < 3; bitnessIndex++) {
				int bitness = new[] { 16, 32, 64 }[bitnessIndex];
				for (int iter = 0; iter < 200; iter++) {
					var data = new byte[rng.Next(1, 128)];
					rng.NextBytes(data);
					var expected = DecodeReference(bitness, data, ip);

					// Random chunk sizes, including explicit zero-length chunks between feeds.
					var decoder = new StreamingDecoder(bitness, ip);
					var actual = new List<DecodedInstruction>();
					int pos = 0;
					while (pos < data.Length) {
						if (rng.Next(3) == 0)
							actual.AddRange(decoder.DecodeChunk(Array.Empty<byte>()));
						int take = Math.Min(rng.Next(1, 8), data.Length - pos);
						actual.AddRange(decoder.DecodeChunk(data, pos, take));
						pos += take;
					}
					// Some runs end with an incomplete tail; compare the published prefix, then
					// flush the tail and compare the final NoMoreBytes instruction too.
					if (decoder.IsIncomplete) {
						Assert.True(decoder.CompleteStream(out var flushed));
						actual.Add(flushed);
					}
					AssertEqual(expected, actual);
				}
			}
		}

		[Fact]
		void Invalid_instructions_inside_the_stream_keep_their_error_and_position() {
			const ulong ip = 0x9000;
			var data = HexUtils.ToByteArray("90" + "0F0B" + "F090" + "C3");
			var expected = DecodeReference(64, data, ip);

			var decoder = new StreamingDecoder(64, ip);
			var actual = new List<DecodedInstruction>();
			// Cut right in the middle of the two-byte invalid opcode.
			actual.AddRange(decoder.DecodeChunk(HexUtils.ToByteArray("900F")));
			Assert.True(decoder.IsIncomplete);
			actual.AddRange(decoder.DecodeChunk(HexUtils.ToByteArray("0BF090C3")));
			if (decoder.CompleteStream(out var tail))
				actual.Add(tail);
			Assert.False(decoder.IsIncomplete);

			AssertEqual(expected, actual);
			Assert.Contains(actual, r => r.Error == DecoderError.InvalidInstruction);
			Assert.DoesNotContain(actual, r => r.Error == DecoderError.NoMoreBytes);
		}

		[Fact]
		void Overlong_prefix_chain_never_overflows_the_pending_buffer() {
			const ulong ip = 0xA000;
			// 20 legacy prefixes + two opcodes: the decoder caps the first instruction at the
			// 15-byte maximum, so the pending buffer (15 bytes) must never overflow.
			var data = new byte[22];
			for (int i = 0; i < 20; i++)
				data[i] = 0x66;
			data[20] = 0x90;
			data[21] = 0xC3;
			var expected = DecodeReference(64, data, ip);

			var decoder = new StreamingDecoder(64, ip);
			var actual = new List<DecodedInstruction>();
			foreach (var b in data) {
				actual.AddRange(decoder.DecodeChunk(new[] { b }));
				Assert.True(decoder.PendingByteCount <= 15);
			}
			if (decoder.CompleteStream(out var tail))
				actual.Add(tail);
			AssertEqual(expected, actual);
			Assert.False(decoder.IsIncomplete);
		}

		[Fact]
		void Argument_validation() {
			var decoder = new StreamingDecoder(64);
			Assert.Throws<ArgumentOutOfRangeException>(() => new StreamingDecoder(8));
			Assert.Throws<ArgumentNullException>(() => decoder.DecodeChunk(null!));
			Assert.Throws<ArgumentOutOfRangeException>(() => decoder.DecodeChunk(new byte[4], -1, 1));
			Assert.Throws<ArgumentOutOfRangeException>(() => decoder.DecodeChunk(new byte[4], 0, -1));
			Assert.Throws<ArgumentOutOfRangeException>(() => decoder.DecodeChunk(new byte[4], 2, 3));
			Assert.Throws<ArgumentNullException>(() => decoder.EnumerateChunk(null!));
		}

		static byte[] SubArray(byte[] data, int offset, int count) {
			var result = new byte[count];
			Array.Copy(data, offset, result, 0, count);
			return result;
		}

		static byte[] EmptyArray() => Array.Empty<byte>();
	}
}
