// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if DECODER
using System;

namespace Iced.Intel.BlockScan {
	/// <summary>
	/// A contiguous run of code bytes belonging to one non-contiguous code region.
	/// Multiple <see cref="CodeRegion"/> instances describe the non-contiguous input; each region is
	/// decoded independently with its own <see cref="BaseAddress"/> and <see cref="Bitness"/>.
	/// </summary>
	public sealed class CodeRegion {
		/// <summary>Stable region identifier supplied by the caller (also used as the region index in results).</summary>
		public int Id { get; }

		/// <summary>IP (RIP/EIP/IP) of the first byte of <see cref="Data"/>.</summary>
		public ulong BaseAddress { get; }

		/// <summary>Raw region bytes. An empty array describes an empty region.</summary>
		public byte[] Data { get; }

		/// <summary>Decoder bitness: 16, 32 or 64.</summary>
		public int Bitness { get; }

		/// <summary>Region length in bytes.</summary>
		public int Length => Data.Length;

		/// <summary>
		/// Creates a code region.
		/// </summary>
		/// <param name="data">Raw region bytes (may be empty for an empty region).</param>
		/// <param name="baseAddress">IP of the first byte.</param>
		/// <param name="id">Stable region id; defaults to the ordinal position in the region list.</param>
		/// <param name="bitness">16, 32 or 64.</param>
		public CodeRegion(byte[] data, ulong baseAddress = 0, int id = 0, int bitness = 64) {
			Data = data ?? throw new ArgumentNullException(nameof(data));
			if (bitness != 16 && bitness != 32 && bitness != 64)
				throw new ArgumentOutOfRangeException(nameof(bitness), "Bitness must be 16, 32 or 64");
			BaseAddress = baseAddress;
			Id = id;
			Bitness = bitness;
		}

		/// <summary>Returns the region-relative offset of <paramref name="address"/> if it lies inside this region, else <c>-1</c>.</summary>
		public int TryGetOffset(ulong address) {
			ulong end = BaseAddress + (ulong)Data.Length; // wraps only for unrealistic >2^64 mappings
			if (address >= BaseAddress && address < end)
				return (int)(address - BaseAddress);
			return -1;
		}

		/// <inheritdoc/>
		public override string ToString() =>
			"region#" + Id + " base=0x" + BaseAddress.ToString("X") + " len=" + Data.Length.ToString();
	}
}
#endif
