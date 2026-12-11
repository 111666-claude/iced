// SPDX-License-Identifier: MIT
// Copyright (C) 2026 iced project and contributors

#if INSTR_INFO
using System;
using System.Collections.Generic;

namespace Iced.Intel.RegisterUsage {
	/// <summary>
	/// Builds the independent <see cref="InstructionRegisterUsage"/> for one instruction.
	/// <para>
	/// The authoritative register/access sequence is obtained from the unchanged single-instruction
	/// entry point <see cref="InstructionInfoFactory.GetInfo(in Instruction)"/>; this analyzer only
	/// adds the explicit/implicit provenance classification and packages the result. The existing
	/// <see cref="InstructionInfo"/> API and factory behavior are not modified.
	/// </para>
	/// <para>
	/// A register use is <see cref="RegisterUsageKinds.Explicit"/> when its register is named by a
	/// normal register operand, by the base/index registers or an explicit segment prefix of a
	/// <see cref="OpKind.Memory"/> operand, or by the opmask. Registers contributed by the implied
	/// access model (stack pointer, accumulators, string-operation registers, ...) and the fixed
	/// registers of the special implicit-memory operand kinds (<c>MemoryESRDI</c>, <c>MemorySegRSI</c>, ...)
	/// are <see cref="RegisterUsageKinds.Implicit"/>.
	/// </para>
	/// <para>
	/// An analyzer is stateful only through its reusable <see cref="InstructionInfoFactory"/> and is
	/// not thread-safe; use one analyzer per scan/session.
	/// </para>
	/// </summary>
	public sealed class RegisterUsageAnalyzer {
		readonly InstructionInfoFactory factory;

		/// <summary>Creates an analyzer with a new <see cref="InstructionInfoFactory"/>.</summary>
		public RegisterUsageAnalyzer()
			: this(new InstructionInfoFactory()) {
		}

		/// <summary>Creates an analyzer reusing an existing <see cref="InstructionInfoFactory"/>.</summary>
		public RegisterUsageAnalyzer(InstructionInfoFactory factory) {
			this.factory = factory ?? throw new ArgumentNullException(nameof(factory));
		}

		/// <summary>The underlying single-instruction info factory (the unchanged entry point).</summary>
		public InstructionInfoFactory Factory => factory;

		/// <summary>
		/// Analyzes one instruction. The returned <see cref="InstructionRegisterUsage.Uses"/> sequence
		/// has exactly the same registers and accesses, in the same order, as
		/// <c>factory.GetInfo(instruction).GetUsedRegisters()</c>.
		/// </summary>
		/// <param name="instruction">Decoded instruction (must be valid for a confirmed result).</param>
		/// <param name="sequence">Position in the confirmed prefix.</param>
		public InstructionRegisterUsage Analyze(in Instruction instruction, int sequence) =>
			Analyze(in instruction, sequence, instruction.IP);

		/// <summary>
		/// Analyzes one instruction with an explicit start address (used when decoding a suffix at a checkpoint).
		/// </summary>
		/// <param name="instruction">Decoded instruction.</param>
		/// <param name="sequence">Position in the confirmed prefix.</param>
		/// <param name="ip">Instruction start address.</param>
		public InstructionRegisterUsage Analyze(in Instruction instruction, int sequence, ulong ip) {
			// This is the unchanged single-instruction information entry point.
			var info = factory.GetInfo(in instruction);
			var explicitRegisters = CollectExplicitRegisters(in instruction);

			var used = info.GetUsedRegisters();
			var uses = new List<RegisterUse>();
			foreach (var usedRegister in used) {
				var kind = IsExplicitUse(usedRegister.Register, explicitRegisters)
					? RegisterUsageKinds.Explicit
					: RegisterUsageKinds.Implicit;
				uses.Add(new RegisterUse(usedRegister.Register, usedRegister.Access, kind));
			}

			return new InstructionRegisterUsage(sequence, ip, instruction.Length, instruction.Code, instruction.Mnemonic, uses);
		}

		static HashSet<Register> CollectExplicitRegisters(in Instruction instruction) {
			var explicitRegisters = new HashSet<Register>();

			for (int operand = 0; operand < instruction.OpCount; operand++) {
				switch (instruction.GetOpKind(operand)) {
				case OpKind.Register:
					Add(explicitRegisters, instruction.GetOpRegister(operand));
					break;

				case OpKind.Memory:
					// Generic memory operands are written with their base/index registers and an
					// optional explicit segment prefix. The default DS/SS segment is not textual.
					Add(explicitRegisters, instruction.MemoryBase);
					Add(explicitRegisters, instruction.MemoryIndex);
					if (instruction.HasSegmentPrefix)
						Add(explicitRegisters, instruction.SegmentPrefix);
					break;

				default:
					// Special implicit memory operand kinds (MemoryESDI/MemorySegRSI/...) name no
					// register in the assembly syntax; their fixed registers are implicit uses.
					break;
				}
			}

			if (instruction.HasOpMask)
				Add(explicitRegisters, instruction.OpMask);

			return explicitRegisters;
		}

		static void Add(HashSet<Register> set, Register register) {
			if (register != Register.None)
				set.Add(register);
		}

		// The info factory may report an explicit operand through a different fixed register name:
		// 32-bit GPR writes in 64-bit mode are canonicalized to the 64-bit register (a pure write
		// replaces the name; a read/write emits the 32-bit read plus the 64-bit write), LEA rewrites
		// its memory address registers to the destination width, and vector writes are modeled as the
		// zero-extended ZMM register. Match those canonicalized names back to the explicit operands.
		static bool IsExplicitUse(Register emitted, HashSet<Register> explicitRegisters) {
			if (explicitRegisters.Contains(emitted))
				return true;

			if (TryGetGprFamily(emitted, out int emittedFamily)) {
				foreach (var explicitRegister in explicitRegisters) {
					if (TryGetGprFamily(explicitRegister, out int explicitFamily) && explicitFamily == emittedFamily)
						return true;
				}
			}

			if (emitted >= Register.ZMM0 && emitted <= Register.ZMM31) {
				int index = emitted - Register.ZMM0;
				if (explicitRegisters.Contains(Register.XMM0 + index) || explicitRegisters.Contains(Register.YMM0 + index))
					return true;
			}

			return false;
		}

		// Maps the aligned AL/AX/EAX/RAX (and R8L/R8W/R8D/R8) width chain to a 0..15 family index.
		// The AH/CH/DH/BH high-byte registers are excluded: they are distinct fixed names and are
		// never canonicalized to their wider family by the info factory.
		static bool TryGetGprFamily(Register register, out int family) {
			if (register >= Register.RAX && register <= Register.R15) {
				family = register - Register.RAX;
				return true;
			}
			if (register >= Register.EAX && register <= Register.R15D) {
				family = register - Register.EAX;
				return true;
			}
			if (register >= Register.AX && register <= Register.R15W) {
				family = register - Register.AX;
				return true;
			}
			if (register >= Register.R8L && register <= Register.R15L) {
				family = 8 + (register - Register.R8L);
				return true;
			}
			if (register >= Register.SPL && register <= Register.DIL) {
				family = 4 + (register - Register.SPL);
				return true;
			}
			if (register >= Register.AL && register <= Register.BL) {
				family = register - Register.AL;
				return true;
			}
			family = -1;
			return false;
		}
	}
}
#endif
