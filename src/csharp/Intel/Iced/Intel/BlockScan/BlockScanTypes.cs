// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if DECODER
using System;
using System.Globalization;

namespace Iced.Intel.BlockScan {
	/// <summary>
	/// Kind of the instruction that terminates a <see cref="ControlFlowBlock"/>.
	/// </summary>
	public enum BlockTerminatorKind : byte {
		/// <summary>The block was ended by a leader (a branch target or region boundary), not by a control-transfer instruction.</summary>
		None = 0,

		/// <summary>Conditional branch: <c>Jcc</c>, <c>LOOP</c>, <c>LOOPcc</c>, <c>JRCXZ</c>, <c>JKccD</c>.</summary>
		ConditionalBranch = 1,

		/// <summary>Unconditional direct branch: <c>JMP NEAR</c>/<c>JMP FAR</c>.</summary>
		UnconditionalBranch = 2,

		/// <summary>Unconditional indirect branch: <c>JMP reg</c>/<c>JMP [mem]</c>.</summary>
		IndirectBranch = 3,

		/// <summary>Return: <c>RET</c>, <c>RETF</c>, <c>IRET</c>, <c>SYSRET</c>, <c>SYSEXIT</c>, <c>RSM</c>.</summary>
		Return = 4,

		/// <summary>Interrupt/trap instruction: <c>INT n</c>, <c>INT3</c>, <c>INT1</c>, <c>INTO</c>.</summary>
		Interrupt = 5,

		/// <summary>Invalid/exception instruction: <c>Code.INVALID</c>, <c>UD0</c>, <c>UD1</c>, <c>UD2</c>, or a truncated tail.</summary>
		Exception = 6,
	}

	/// <summary>
	/// Kind of a branch endpoint recorded for a block terminator.
	/// </summary>
	public enum BlockBranchKind : byte {
		/// <summary>No branch endpoint (the terminator is a return/interrupt/exception or the block ended at a leader).</summary>
		None = 0,

		/// <summary>Direct near branch with a static target IP (<c>Jcc</c>/<c>JMP</c> near).</summary>
		NearDirect = 1,

		/// <summary>Direct far branch with a selector:offset target.</summary>
		FarDirect = 2,

		/// <summary>Indirect branch whose target is only known at runtime (register/memory operand).</summary>
		Indirect = 3,
	}

	/// <summary>
	/// A resolved branch endpoint of a block's terminating instruction.
	/// </summary>
	public readonly struct BlockBranchTarget : IEquatable<BlockBranchTarget> {
		/// <summary>Kind of the branch.</summary>
		public BlockBranchKind Kind { get; }

		/// <summary>
		/// Target IP as decoded by Iced for a direct branch (near target IP, or far offset).
		/// <see langword="0"/> for indirect branches.
		/// </summary>
		public ulong Address { get; }

		/// <summary>
		/// Index of the <see cref="CodeRegion"/> containing <see cref="Address"/>, or <c>-1</c> if the
		/// target lies outside every scanned region (an external target).
		/// </summary>
		public int RegionIndex { get; }

		/// <summary>Region-relative byte offset of the target, or <c>-1</c> when <see cref="RegionIndex"/> is <c>-1</c>.</summary>
		public int Offset { get; }

		/// <summary>Far branch selector (only meaningful for <see cref="BlockBranchKind.FarDirect"/>).</summary>
		public ushort Selector { get; }

		/// <summary>
		/// Creates a branch endpoint.
		/// </summary>
		public BlockBranchTarget(BlockBranchKind kind, ulong address, int regionIndex, int offset, ushort selector = 0) {
			Kind = kind;
			Address = address;
			RegionIndex = regionIndex;
			Offset = offset;
			Selector = selector;
		}

		/// <summary><see langword="true"/> if this record describes a direct branch with a static target.</summary>
		public bool HasStaticTarget => Kind == BlockBranchKind.NearDirect || Kind == BlockBranchKind.FarDirect;

		/// <summary>Equality.</summary>
		public bool Equals(BlockBranchTarget other) =>
			Kind == other.Kind && Address == other.Address && RegionIndex == other.RegionIndex && Offset == other.Offset && Selector == other.Selector;

		/// <inheritdoc/>
		public override bool Equals(object? obj) => obj is BlockBranchTarget other && Equals(other);

		/// <inheritdoc/>
		public override int GetHashCode() => RegionIndex * 397 ^ Offset;

		/// <summary>Equality operator.</summary>
		public static bool operator ==(BlockBranchTarget left, BlockBranchTarget right) => left.Equals(right);

		/// <summary>Inequality operator.</summary>
		public static bool operator !=(BlockBranchTarget left, BlockBranchTarget right) => !left.Equals(right);

		/// <inheritdoc/>
		public override string ToString() {
			switch (Kind) {
			case BlockBranchKind.NearDirect:
				return "->" + Address.ToString("X", CultureInfo.InvariantCulture) +
					(RegionIndex >= 0 ? "(r" + RegionIndex + "+0x" + Offset.ToString("X", CultureInfo.InvariantCulture) + ")" : "(external)");
			case BlockBranchKind.FarDirect:
				return "->far " + Selector.ToString("X4", CultureInfo.InvariantCulture) + ":" + Address.ToString("X", CultureInfo.InvariantCulture);
			case BlockBranchKind.Indirect:
				return "->indirect";
			default:
				return "<none>";
			}
		}
	}

	/// <summary>
	/// A resumable scan position: the index of a <see cref="CodeRegion"/>, a byte offset inside it,
	/// and the region-global ordinal of the next block. The offset always points at the first byte of
	/// the next block to scan (a stable block boundary); the ordinal keeps block numbering stable
	/// across cancel/resume.
	/// </summary>
	public readonly struct BlockScanCheckpoint : IEquatable<BlockScanCheckpoint> {
		/// <summary>Region index (0-based in the input region list).</summary>
		public int RegionIndex { get; }

		/// <summary>Region-relative byte offset of the next block's first instruction.</summary>
		public int Offset { get; }

		/// <summary>Region-global ordinal of the next block (0-based).</summary>
		public int BlockOrdinal { get; }

		/// <summary>Creates a checkpoint.</summary>
		public BlockScanCheckpoint(int regionIndex, int offset, int blockOrdinal = 0) {
			if (regionIndex < 0)
				throw new ArgumentOutOfRangeException(nameof(regionIndex));
			if (offset < 0)
				throw new ArgumentOutOfRangeException(nameof(offset));
			if (blockOrdinal < 0)
				throw new ArgumentOutOfRangeException(nameof(blockOrdinal));
			RegionIndex = regionIndex;
			Offset = offset;
			BlockOrdinal = blockOrdinal;
		}

		/// <summary>The initial checkpoint: first region, offset zero, block ordinal zero.</summary>
		public static BlockScanCheckpoint Start => new BlockScanCheckpoint(0, 0, 0);

		/// <summary>Checkpoint token used in manifests/CLI output: <c>r&lt;region&gt;:0x&lt;offset&gt;:&lt;ordinal&gt;</c>, or <c>end:r&lt;count&gt;</c>.</summary>
		public string Encode() =>
			"r" + RegionIndex.ToString(CultureInfo.InvariantCulture) + ":0x" + Offset.ToString("X", CultureInfo.InvariantCulture) +
			":" + BlockOrdinal.ToString(CultureInfo.InvariantCulture);

		/// <summary>Encodes the completed-sentinel checkpoint.</summary>
		public static string EncodeCompleted(int regionCount) =>
			"end:r" + regionCount.ToString(CultureInfo.InvariantCulture);

		/// <summary>
		/// Parses a checkpoint token produced by <see cref="Encode"/>. Accepts the full
		/// <c>r3:0x12:4</c> form, the shorter <c>r3:0x12</c> form (ordinal defaults to 0),
		/// <c>start</c>, and the <c>end</c> sentinel.
		/// </summary>
		public static bool TryParse(string? text, out BlockScanCheckpoint checkpoint) {
			checkpoint = default;
			if (text == null || string.IsNullOrWhiteSpace(text))
				return false;
			var token = text.Trim();
			if (token == "start" || token == "0" || token == "r0:0x0" || token == "r0:0:0" || token == "r0:0x0:0") {
				checkpoint = Start;
				return true;
			}
			if (token.StartsWith("end", StringComparison.OrdinalIgnoreCase)) {
				// Completed sentinel carries no resumable position; callers treat it as "nothing to do".
				checkpoint = new BlockScanCheckpoint(int.MaxValue, 0, 0);
				return true;
			}
			var parts = token.Split(':');
			if (parts.Length != 2 && parts.Length != 3)
				return false;
			var rText = parts[0];
			if (rText.Length == 0 || (rText[0] != 'r' && rText[0] != 'R'))
				return false;
			if (!int.TryParse(rText.Substring(1), NumberStyles.Integer, CultureInfo.InvariantCulture, out var region))
				return false;
			var oText = parts[1];
			if (oText.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
				oText = oText.Substring(2);
			if (!int.TryParse(oText, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var offset))
				return false;
			int ordinal = 0;
			if (parts.Length == 3 && !int.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out ordinal))
				return false;
			if (region < 0 || offset < 0 || ordinal < 0)
				return false;
			checkpoint = new BlockScanCheckpoint(region, offset, ordinal);
			return true;
		}

		/// <summary>Equality.</summary>
		public bool Equals(BlockScanCheckpoint other) =>
			RegionIndex == other.RegionIndex && Offset == other.Offset && BlockOrdinal == other.BlockOrdinal;

		/// <inheritdoc/>
		public override bool Equals(object? obj) => obj is BlockScanCheckpoint other && Equals(other);

		/// <inheritdoc/>
		public override int GetHashCode() => (RegionIndex * 397 ^ Offset) * 31 + BlockOrdinal;

		/// <summary>Equality operator.</summary>
		public static bool operator ==(BlockScanCheckpoint left, BlockScanCheckpoint right) => left.Equals(right);

		/// <summary>Inequality operator.</summary>
		public static bool operator !=(BlockScanCheckpoint left, BlockScanCheckpoint right) => !left.Equals(right);

		/// <inheritdoc/>
		public override string ToString() => Encode();
	}
}
#endif
