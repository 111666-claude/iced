//! Control-flow block graph report.
//!
//! The previous report accumulated *every* unconditional jump as a loop.  That
//! conflated three different boundaries that only the complete block graph can
//! separate:
//!
//! * a jump whose edge closes a cycle inside one function is a **loop back
//!   edge**;
//! * a direct jump to a later block of the same function is a **forward jump**;
//! * a jump target that resolves to another declared function is an **illegal
//!   cross-function target** (the encoding is valid, the control-flow graph is
//!   not intra-procedural);
//! * a block whose last instruction is `ret`/`iret`/... is a **return block**
//!   and has no successor, so it is never a jump or a loop.
//!
//! Classification is therefore computed from the full block graph: leaders are
//! collected from every branch target and every terminator fallthrough, blocks
//! are partitioned on those leaders, edges are resolved against the function
//! table, and loop edges are found with a deterministic iterative DFS
//! back-edge scan.  The address order of a single jump is never used as the
//! loop criterion on its own (an illegal cross-function jump may also point
//! backwards in the image).
//!
//! [`ControlFlowSession`] adds the state lifecycle: functions are confirmed one
//! at a time.  A truncated tail or an illegal target blocks only the suffix
//! currently being processed; already confirmed [`FunctionReport`]s stay
//! readable and cached, and [`ControlFlowSession::retry`] never rebuilds them.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::{Decoder, DecoderError, DecoderOptions, FlowControl, Instruction};

/// One declared function in the fixed binary.
///
/// Addresses are absolute instruction pointers in the same address space as
/// `base_ip`/`bytes` passed to [`analyze_bytes`].  Ranges are half-open
/// `[start, end)` and must not overlap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionSpec {
	/// Function name (the fixture uses stable names such as `f_loop`).
	pub name: String,
	/// Address of the first byte of the function.
	pub start: u64,
	/// One past the last byte of the function.
	pub end: u64,
}

impl FunctionSpec {
	/// Creates a function range.
	#[must_use]
	pub fn new(name: impl Into<String>, start: u64, end: u64) -> Self {
		Self { name: name.into(), start, end }
	}
}

/// Errors that prevent a graph from being built.  Content-level problems such
/// as a cross-function jump are *not* errors here: they are reported as
/// [`Diagnostic`]s / [`EdgeClassification::CrossFunctionIllegal`] so the whole
/// graph stays observable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowError {
	/// The function table or the byte window is inconsistent (overlapping
	/// ranges, range outside the image, `start >= end`, ...).
	InvalidLayout(String),
	/// The byte slice ends in the middle of an instruction.
	Truncated {
		/// Function being decoded.
		function: String,
		/// IP of the instruction that could not be completed.
		at_ip: u64,
	},
	/// The decoder rejected an encoding.
	InvalidInstruction {
		/// Function being decoded.
		function: String,
		/// IP of the invalid instruction.
		at_ip: u64,
	},
}

impl core::fmt::Display for FlowError {
	fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
		match self {
			Self::InvalidLayout(msg) => write!(f, "invalid control-flow layout: {msg}"),
			Self::Truncated { function, at_ip } => {
				write!(f, "truncated instruction in {function} at 0x{at_ip:X}")
			}
			Self::InvalidInstruction { function, at_ip } => {
				write!(f, "invalid instruction in {function} at 0x{at_ip:X}")
			}
		}
	}
}

#[cfg(feature = "std")]
impl std::error::Error for FlowError {}

/// Role of a block in its function graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockRole {
	/// The block starts at the function entry address.
	Entry,
	/// An ordinary block.
	Ordinary,
	/// Target of one or more loop back edges.
	LoopHeader {
		/// Loop id (see [`LoopInfo::id`]).
		loop_id: u32,
	},
	/// Block terminated by a return-class instruction (`ret`, `iret`, ...).
	Return,
}

impl BlockRole {
	/// Stable machine-readable name.
	#[must_use]
	pub const fn as_str(self) -> &'static str {
		match self {
			Self::Entry => "entry",
			Self::Ordinary => "ordinary",
			Self::LoopHeader { .. } => "loop_header",
			Self::Return => "return",
		}
	}
}

/// Kind of the instruction that terminates a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TerminatorKind {
	/// The last instruction has [`FlowControl::Next`] (linear code).
	Linear,
	/// A conditional branch (`Jcc`, `LOOP`, ...).
	ConditionalBranch,
	/// A direct unconditional jump (`JMP near`/`JMP far`).
	UnconditionalJump,
	/// A return-class instruction.
	Return,
	/// An indirect branch (`JMP reg`/`JMP [mem]`): no static target.
	IndirectJump,
	/// A direct call.
	Call,
	/// An indirect call.
	IndirectCall,
	/// An interrupt / exception-class transfer.
	Interrupt,
	/// Anything else.
	Other,
}

impl TerminatorKind {
	/// Stable machine-readable name.
	#[must_use]
	pub const fn as_str(self) -> &'static str {
		match self {
			Self::Linear => "linear",
			Self::ConditionalBranch => "conditional_branch",
			Self::UnconditionalJump => "unconditional_jump",
			Self::Return => "return",
			Self::IndirectJump => "indirect_jump",
			Self::Call => "call",
			Self::IndirectCall => "indirect_call",
			Self::Interrupt => "interrupt",
			Self::Other => "other",
		}
	}
}

/// How an edge leaves a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EdgeKind {
	/// Linear fallthrough to the next block.
	Fallthrough,
	/// The taken arm of a conditional branch.
	ConditionalTaken,
	/// A direct unconditional jump.
	UnconditionalJump,
	/// The terminal marker of a return block (no successor).
	ReturnTerminal,
	/// A direct call edge.
	Call,
	/// An indirect transfer with no static target.
	Indirect,
	/// An interrupt edge.
	Interrupt,
}

impl EdgeKind {
	/// Stable machine-readable name.
	#[must_use]
	pub const fn as_str(self) -> &'static str {
		match self {
			Self::Fallthrough => "fallthrough",
			Self::ConditionalTaken => "conditional_taken",
			Self::UnconditionalJump => "unconditional_jump",
			Self::ReturnTerminal => "return",
			Self::Call => "call",
			Self::Indirect => "indirect",
			Self::Interrupt => "interrupt",
		}
	}
}

/// The corrected classification of one graph edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EdgeClassification {
	/// Ordinary fallthrough.
	Fallthrough,
	/// The edge is a DFS back edge closing a loop.
	LoopBackEdge {
		/// Loop id.
		loop_id: u32,
	},
	/// A same-function direct jump to a block that does not cycle back.
	ForwardJump,
	/// A direct jump target belongs to another declared function.
	CrossFunctionIllegal {
		/// Index of the target function in the [`FunctionSpec`] table.
		target_function: usize,
	},
	/// The target address is outside every declared function and the image.
	OutsideImage,
	/// Return terminal of a return block.
	Return,
	/// A call edge (cross-function calls are normal and not an error).
	Call,
	/// No static target (indirect transfer).
	Indirect,
	/// Interrupt transfer.
	Interrupt,
}

impl EdgeClassification {
	/// Stable machine-readable name.
	#[must_use]
	pub const fn as_str(self) -> &'static str {
		match self {
			Self::Fallthrough => "fallthrough",
			Self::LoopBackEdge { .. } => "loop_back_edge",
			Self::ForwardJump => "forward_jump",
			Self::CrossFunctionIllegal { .. } => "cross_function_illegal",
			Self::OutsideImage => "outside_image",
			Self::Return => "return",
			Self::Call => "call",
			Self::Indirect => "indirect",
			Self::Interrupt => "interrupt",
		}
	}

	/// `true` for the four report categories the task gates on.
	#[must_use]
	pub const fn is_gated_category(self) -> bool {
		matches!(self, Self::LoopBackEdge { .. } | Self::ForwardJump | Self::CrossFunctionIllegal { .. } | Self::Return)
	}
}

/// Code for a graph diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiagnosticCode {
	/// Direct jump targets another function's range.
	CrossFunctionTarget,
	/// Direct jump target is outside the image.
	TargetOutsideImage,
}

impl DiagnosticCode {
	/// Stable machine-readable name.
	#[must_use]
	pub const fn as_str(self) -> &'static str {
		match self {
			Self::CrossFunctionTarget => "cross_function_target",
			Self::TargetOutsideImage => "target_outside_image",
		}
	}
}

/// A content-level problem found while building a function graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
	/// Diagnostic code.
	pub code: DiagnosticCode,
	/// Human-readable detail.
	pub message: String,
	/// Address of the offending transfer instruction.
	pub at: u64,
	/// Edge id carrying the problem, when known.
	pub edge_id: Option<usize>,
}

/// One basic block with its exact byte span and owning function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockInfo {
	/// Block index within the function (sorted by start address).
	pub index: usize,
	/// First instruction address.
	pub start: u64,
	/// One past the last instruction byte.
	pub end: u64,
	/// Number of decoded instructions in the block.
	pub instruction_count: usize,
	/// Graph role.
	pub role: BlockRole,
	/// Terminator class of the block's last instruction.
	pub terminator: TerminatorKind,
}

/// One edge of the block graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeInfo {
	/// Edge id within the function (assignment order is deterministic).
	pub id: usize,
	/// Source block index.
	pub from_block: usize,
	/// Edge kind.
	pub kind: EdgeKind,
	/// Raw direct target address, when the edge has one.
	pub target: Option<u64>,
	/// Resolved target function index, if the target lies in a declared range.
	pub target_function: Option<usize>,
	/// Resolved target block index within that function, when same-function.
	pub target_block: Option<usize>,
	/// Corrected classification.
	pub classification: EdgeClassification,
}

/// A loop identified by one header block and its back edge(s).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopInfo {
	/// Loop id local to the function (headers sorted by address).
	pub id: u32,
	/// Header block index (the block targeted by the back edge).
	pub header_block: usize,
	/// Header start address.
	pub header_address: u64,
	/// Ids of the back edges closing this loop.
	pub back_edge_ids: Vec<usize>,
	/// Addresses of the back-edge transfer instructions.
	pub back_edge_addresses: Vec<u64>,
}

/// A target address reached by two or more branch edges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateTarget {
	/// Shared target address.
	pub address: u64,
	/// Target block index within the function, when resolved.
	pub block: Option<usize>,
	/// Ids of all branch edges targeting this address.
	pub incoming_edge_ids: Vec<usize>,
}

/// Complete classified graph for one function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionReport {
	/// Function index in the input table.
	pub index: usize,
	/// Function name.
	pub name: String,
	/// Function range start.
	pub start: u64,
	/// Function range end (exclusive).
	pub end: u64,
	/// Blocks in address order.
	pub blocks: Vec<BlockInfo>,
	/// Edges in deterministic construction order.
	pub edges: Vec<EdgeInfo>,
	/// Loops found in this function.
	pub loops: Vec<LoopInfo>,
	/// Targets with more than one incoming branch edge.
	pub duplicate_targets: Vec<DuplicateTarget>,
	/// Content diagnostics (cross-function / outside-image targets).
	pub diagnostics: Vec<Diagnostic>,
	/// Total decoded instruction count.
	pub instruction_count: usize,
}

impl FunctionReport {
	/// `true` if the function graph contains an illegal cross-function jump.
	#[must_use]
	pub fn has_cross_function_illegal(&self) -> bool {
		self.diagnostics.iter().any(|d| d.code == DiagnosticCode::CrossFunctionTarget)
	}

	/// Number of edges classified as loop back edges.
	#[must_use]
	pub fn loop_back_edge_count(&self) -> usize {
		self.edges.iter().filter(|e| matches!(e.classification, EdgeClassification::LoopBackEdge { .. })).count()
	}

	/// Number of edges classified as forward jumps.
	#[must_use]
	pub fn forward_jump_count(&self) -> usize {
		self.edges.iter().filter(|e| e.classification == EdgeClassification::ForwardJump).count()
	}

	/// Number of return blocks.
	#[must_use]
	pub fn return_block_count(&self) -> usize {
		self.blocks.iter().filter(|b| b.role == BlockRole::Return).count()
	}
}

/// Aggregated counters for a whole binary report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReportSummary {
	/// Number of declared functions analyzed.
	pub function_count: usize,
	/// Number of blocks.
	pub block_count: usize,
	/// Number of decoded instructions.
	pub instruction_count: usize,
	/// Number of distinct loops (headers).
	pub loop_count: usize,
	/// Number of loop back edges.
	pub loop_back_edge_count: usize,
	/// Number of same-function forward jump edges (conditional + unconditional).
	pub forward_jump_count: usize,
	/// Number of unconditional forward jump edges.
	pub unconditional_forward_jump_count: usize,
	/// Number of illegal cross-function jump edges.
	pub cross_function_count: usize,
	/// Number of return blocks.
	pub return_block_count: usize,
	/// Number of duplicate target addresses.
	pub duplicate_target_count: usize,
}

/// The complete control-flow report for one binary image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlFlowReport {
	/// Decoder bitness (16/32/64).
	pub bitness: u32,
	/// Base IP corresponding to `bytes[0]`.
	pub base_ip: u64,
	/// Length of the decoded image in bytes.
	pub byte_len: usize,
	/// Per-function reports in table order.
	pub functions: Vec<FunctionReport>,
	/// Aggregated counters.
	pub summary: ReportSummary,
}

impl ControlFlowReport {
	/// Serializes the report as deterministic, pretty-ish JSON (two-space
	/// indentation is not required; the output is one object per line fields).
	#[must_use]
	pub fn to_json(&self) -> String {
		let mut out = String::new();
		out.push_str("{\n");
		out.push_str(&format!("  \"bitness\": {},\n", self.bitness));
		out.push_str(&format!("  \"baseIp\": \"0x{:X}\",\n", self.base_ip));
		out.push_str(&format!("  \"byteLength\": {},\n", self.byte_len));
		out.push_str("  \"summary\": ");
		out.push_str(&self.summary_json());
		out.push_str(",\n  \"functions\": [");
		for (i, f) in self.functions.iter().enumerate() {
			if i != 0 {
				out.push(',');
			}
			out.push('\n');
			out.push_str(&f.to_json());
		}
		if !self.functions.is_empty() {
			out.push('\n');
		}
		out.push_str("  ]\n}\n");
		out
	}

	fn summary_json(&self) -> String {
		let s = &self.summary;
		format!(
			"{{\"functionCount\":{},\"blockCount\":{},\"instructionCount\":{},\"loopCount\":{},\"loopBackEdgeCount\":{},\"forwardJumpCount\":{},\"unconditionalForwardJumpCount\":{},\"crossFunctionCount\":{},\"returnBlockCount\":{},\"duplicateTargetCount\":{}}}",
			s.function_count,
			s.block_count,
			s.instruction_count,
			s.loop_count,
			s.loop_back_edge_count,
			s.forward_jump_count,
			s.unconditional_forward_jump_count,
			s.cross_function_count,
			s.return_block_count,
			s.duplicate_target_count,
		)
	}
}

impl FunctionReport {
	/// Serializes one function report as a JSON object string.
	#[must_use]
	pub fn to_json(&self) -> String {
		let mut out = String::new();
		out.push_str("    {\n");
		out.push_str(&format!("      \"index\": {},\n", self.index));
		out.push_str(&format!("      \"name\": {},\n", json_string(&self.name)));
		out.push_str(&format!("      \"start\": \"0x{:X}\", \"end\": \"0x{:X}\",\n", self.start, self.end));
		out.push_str(&format!("      \"instructionCount\": {},\n", self.instruction_count));
		out.push_str("      \"blocks\": [");
		for (i, b) in self.blocks.iter().enumerate() {
			if i != 0 {
				out.push(',');
			}
			out.push_str(&format!(
				"{{\"index\":{},\"start\":\"0x{:X}\",\"end\":\"0x{:X}\",\"instructionCount\":{},\"role\":\"{}\",\"terminator\":\"{}\"}}",
				b.index,
				b.start,
				b.end,
				b.instruction_count,
				b.role.as_str(),
				b.terminator.as_str()
			));
		}
		out.push_str("],\n      \"edges\": [");
		for (i, e) in self.edges.iter().enumerate() {
			if i != 0 {
				out.push(',');
			}
			let target = e.target.map(|a| format!("\"0x{a:X}\"")).unwrap_or_else(|| "null".into());
			let tf = e.target_function.map(|v| format!("{v}")).unwrap_or_else(|| "null".into());
			let tb = e.target_block.map(|v| format!("{v}")).unwrap_or_else(|| "null".into());
			let class = match e.classification {
				EdgeClassification::LoopBackEdge { loop_id } => format!("loop_back_edge:{loop_id}"),
				EdgeClassification::CrossFunctionIllegal { target_function } => {
					format!("cross_function_illegal:{target_function}")
				}
				other => other.as_str().into(),
			};
			out.push_str(&format!(
				"{{\"id\":{},\"fromBlock\":{},\"kind\":\"{}\",\"target\":{target},\"targetFunction\":{tf},\"targetBlock\":{tb},\"classification\":\"{class}\"}}",
				e.id, e.from_block, e.kind.as_str()
			));
		}
		out.push_str("],\n      \"loops\": [");
		for (i, l) in self.loops.iter().enumerate() {
			if i != 0 {
				out.push(',');
			}
			let bes = l.back_edge_ids.iter().map(|v| format!("{v}")).collect::<Vec<_>>().join(",");
			let bea = l.back_edge_addresses.iter().map(|a| format!("\"0x{a:X}\"")).collect::<Vec<_>>().join(",");
			out.push_str(&format!(
				"{{\"id\":{},\"headerBlock\":{},\"headerAddress\":\"0x{:X}\",\"backEdgeIds\":[{bes}],\"backEdgeAddresses\":[{bea}]}}",
				l.id, l.header_block, l.header_address
			));
		}
		out.push_str("],\n      \"duplicateTargets\": [");
		for (i, d) in self.duplicate_targets.iter().enumerate() {
			if i != 0 {
				out.push(',');
			}
			let inc = d.incoming_edge_ids.iter().map(|v| format!("{v}")).collect::<Vec<_>>().join(",");
			let blk = d.block.map(|v| format!("{v}")).unwrap_or_else(|| "null".into());
			out.push_str(&format!("{{\"address\":\"0x{:X}\",\"block\":{blk},\"incomingEdgeIds\":[{inc}]}}", d.address));
		}
		out.push_str("],\n      \"diagnostics\": [");
		for (i, d) in self.diagnostics.iter().enumerate() {
			if i != 0 {
				out.push(',');
			}
			out.push_str(&format!(
				"{{\"code\":\"{}\",\"message\":{},\"at\":\"0x{:X}\",\"edgeId\":{}}}",
				d.code.as_str(),
				json_string(&d.message),
				d.at,
				d.edge_id.map(|v| format!("{v}")).unwrap_or_else(|| "null".into())
			));
		}
		out.push_str("]\n    }");
		out
	}
}

fn json_string(s: &str) -> String {
	let mut out = String::with_capacity(s.len() + 2);
	out.push('"');
	for ch in s.chars() {
		match ch {
			'"' => out.push_str("\\\""),
			'\\' => out.push_str("\\\\"),
			'\n' => out.push_str("\\n"),
			'\r' => out.push_str("\\r"),
			'\t' => out.push_str("\\t"),
			c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
			c => out.push(c),
		}
	}
	out.push('"');
	out
}

#[derive(Debug, Clone)]
struct DecodedInsn {
	ip: u64,
	next_ip: u64,
	flow: FlowControl,
	target: Option<u64>,
}

impl DecodedInsn {
	fn from_instruction(instr: &Instruction) -> Self {
		let ip = instr.ip();
		let flow = instr.flow_control();
		let target = match flow {
			FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch | FlowControl::Call | FlowControl::XbeginXabortXend => {
				Some(instr.near_branch_target())
			}
			_ => None,
		};
		Self { ip, next_ip: instr.next_ip(), flow, target }
	}
}

/// Builds the complete classified block graph for one function.
///
/// `code` is the function's own byte window and `spec.start` is the IP of its
/// first byte.  `functions` is the full function table used to resolve targets
/// across functions.
///
/// # Errors
///
/// Returns [`FlowError::Truncated`] or [`FlowError::InvalidInstruction`] when
/// the decoder cannot consume the window.
pub fn analyze_function(bitness: u32, code: &[u8], spec: &FunctionSpec, functions: &[FunctionSpec]) -> Result<FunctionReport, FlowError> {
	let mut decoder = Decoder::with_ip(bitness, code, spec.start, DecoderOptions::NONE);
	let mut insns = Vec::new();
	while decoder.can_decode() {
		let instr = decoder.decode();
		match decoder.last_error() {
			DecoderError::None => insns.push(DecodedInsn::from_instruction(&instr)),
			DecoderError::NoMoreBytes => return Err(FlowError::Truncated { function: spec.name.clone(), at_ip: instr.ip() }),
			DecoderError::InvalidInstruction => return Err(FlowError::InvalidInstruction { function: spec.name.clone(), at_ip: instr.ip() }),
		}
	}
	build_graph_from_instructions(spec, functions, insns)
}

/// Builds a [`ControlFlowReport`] for a complete image.
///
/// `bytes[0]` is mapped at `base_ip`.  Every [`FunctionSpec`] range must lie
/// inside the image and the ranges must be sorted and non-overlapping
/// (adjacent ranges are allowed).
///
/// Content problems (an illegal cross-function jump) are returned in the report,
/// not as `Err`; only layout/decoding failures return [`FlowError`].
///
/// # Errors
///
/// See [`FlowError`].
pub fn analyze_bytes(bitness: u32, bytes: &[u8], base_ip: u64, functions: &[FunctionSpec]) -> Result<ControlFlowReport, FlowError> {
	validate_layout(base_ip, bytes.len() as u64, functions)?;

	let mut reports = Vec::with_capacity(functions.len());
	for (index, spec) in functions.iter().enumerate() {
		let lo = (spec.start - base_ip) as usize;
		let hi = (spec.end - base_ip) as usize;
		let code = &bytes[lo..hi];
		let mut report = analyze_function(bitness, code, spec, functions)?;
		report.index = index;
		reports.push(report);
	}

	let mut summary = ReportSummary::default();
	summary.function_count = reports.len();
	for f in &reports {
		summary.block_count += f.blocks.len();
		summary.instruction_count += f.instruction_count;
		summary.loop_count += f.loops.len();
		summary.loop_back_edge_count += f.loop_back_edge_count();
		summary.forward_jump_count += f.forward_jump_count();
		summary.unconditional_forward_jump_count +=
			f.edges.iter().filter(|e| e.kind == EdgeKind::UnconditionalJump && e.classification == EdgeClassification::ForwardJump).count();
		summary.cross_function_count += f.diagnostics.iter().filter(|d| d.code == DiagnosticCode::CrossFunctionTarget).count();
		summary.return_block_count += f.return_block_count();
		summary.duplicate_target_count += f.duplicate_targets.len();
	}

	Ok(ControlFlowReport { bitness, base_ip, byte_len: bytes.len(), functions: reports, summary })
}

fn validate_layout(base_ip: u64, byte_len: u64, functions: &[FunctionSpec]) -> Result<(), FlowError> {
	validate_function_table(functions)?;
	let image_end = base_ip.checked_add(byte_len).ok_or_else(|| FlowError::InvalidLayout("base_ip + byte length overflowed".into()))?;
	for (i, f) in functions.iter().enumerate() {
		if f.start < base_ip || f.end > image_end {
			return Err(FlowError::InvalidLayout(format!(
				"function {} ({}) range 0x{:X}-0x{:X} outside image 0x{:X}-0x{:X}",
				i, f.name, f.start, f.end, base_ip, image_end
			)));
		}
	}
	Ok(())
}

/// Structural checks on the function table alone.  Streaming sessions call
/// this even when later ranges are not covered by the buffered prefix yet.
fn validate_function_table(functions: &[FunctionSpec]) -> Result<(), FlowError> {
	for (i, f) in functions.iter().enumerate() {
		if f.start >= f.end {
			return Err(FlowError::InvalidLayout(format!("function {} ({}) has empty/reversed range 0x{:X}-0x{:X}", i, f.name, f.start, f.end)));
		}
		if i > 0 {
			let prev = &functions[i - 1];
			if f.start < prev.end {
				return Err(FlowError::InvalidLayout(format!("function {} ({}) overlaps previous function {} ({})", i, f.name, i - 1, prev.name)));
			}
			if f.start < prev.start {
				return Err(FlowError::InvalidLayout(format!("function table is not sorted at {} ({})", i, f.name)));
			}
		}
	}
	Ok(())
}

/// Internal mutable block under construction.
struct GraphBlock {
	start: u64,
	end: u64,
	insn_count: usize,
	terminator: TerminatorKind,
	/// Last decoded instruction (the terminator).
	term: DecodedInsn,
}

fn terminator_of(flow: FlowControl) -> TerminatorKind {
	match flow {
		FlowControl::Next => TerminatorKind::Linear,
		FlowControl::ConditionalBranch => TerminatorKind::ConditionalBranch,
		FlowControl::UnconditionalBranch => TerminatorKind::UnconditionalJump,
		FlowControl::Return => TerminatorKind::Return,
		FlowControl::IndirectBranch => TerminatorKind::IndirectJump,
		FlowControl::Call => TerminatorKind::Call,
		FlowControl::IndirectCall => TerminatorKind::IndirectCall,
		FlowControl::Interrupt => TerminatorKind::Interrupt,
		FlowControl::XbeginXabortXend | FlowControl::Exception => TerminatorKind::Other,
	}
}

#[allow(unused_results)] // Edge ids are only needed when attaching diagnostics.
fn build_graph_from_instructions(spec: &FunctionSpec, functions: &[FunctionSpec], insns: Vec<DecodedInsn>) -> Result<FunctionReport, FlowError> {
	let self_index = functions
		.iter()
		.position(|f| f.name == spec.name && f.start == spec.start && f.end == spec.end)
		.unwrap_or_else(|| functions.iter().position(|f| f == spec).unwrap_or(0));

	// --- Leaders -----------------------------------------------------------
	let mut leader_set = BTreeSet::<u64>::new();
	let _ = leader_set.insert(spec.start);
	for ins in &insns {
		match ins.flow {
			FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
				if let Some(t) = ins.target {
					let _ = leader_set.insert(t);
				}
				let _ = leader_set.insert(ins.next_ip);
			}
			FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Interrupt => {
				let _ = leader_set.insert(ins.next_ip);
			}
			_ => {}
		}
	}
	let leaders: Vec<u64> = leader_set.into_iter().filter(|a| *a >= spec.start && *a < spec.end).collect();

	// --- Blocks ------------------------------------------------------------
	let mut blocks: Vec<GraphBlock> = Vec::new();
	for (li, &leader) in leaders.iter().enumerate() {
		let bound = leaders.get(li + 1).copied().unwrap_or(spec.end);
		let members: Vec<&DecodedInsn> = insns.iter().filter(|i| i.ip >= leader && i.ip < bound).collect();
		if members.is_empty() {
			// A leader inside the function with no instruction starting there
			// cannot happen for a contiguous decoded stream; skip defensively.
			continue;
		}
		let term = (*members.last().unwrap()).clone();
		let end = term.next_ip;
		blocks.push(GraphBlock { start: leader, end, insn_count: members.len(), terminator: terminator_of(term.flow), term });
	}
	// If a defensive skip shifted indices, rebuild the address->block map from
	// the actual blocks.  In well-formed fixtures every leader has members.
	let block_index_at = |addr: u64| -> Option<usize> {
		blocks.iter().position(|b| b.start == addr).or_else(|| blocks.iter().position(|b| b.start <= addr && addr < b.end))
	};

	// --- Edges (unclassified targets resolved) ------------------------------
	let mut edges: Vec<EdgeInfo> = Vec::new();
	let mut diagnostics: Vec<Diagnostic> = Vec::new();

	let mut push_edge = |from_block: usize, kind: EdgeKind, target: Option<u64>, classification: EdgeClassification| -> usize {
		let id = edges.len();
		let (target_function, target_block) = if let Some(addr) = target {
			let tf = functions.iter().position(|f| f.start <= addr && addr < f.end);
			let tb = tf.and_then(|idx| if idx == self_index { block_index_at(addr) } else { None });
			(tf, tb)
		} else {
			(None, None)
		};
		edges.push(EdgeInfo { id, from_block, kind, target, target_function, target_block, classification });
		id
	};

	for (bi, block) in blocks.iter().enumerate() {
		let term = &block.term;
		match term.flow {
			FlowControl::Return => {
				push_edge(bi, EdgeKind::ReturnTerminal, None, EdgeClassification::Return);
			}
			FlowControl::UnconditionalBranch => {
				if let Some(t) = term.target {
					let loc = resolve_jump_target(t, spec, functions);
					match loc {
						TargetLoc::SameFunction => {
							push_edge(bi, EdgeKind::UnconditionalJump, Some(t), EdgeClassification::ForwardJump);
						}
						TargetLoc::CrossFunction(idx) => {
							let eid = push_edge(
								bi,
								EdgeKind::UnconditionalJump,
								Some(t),
								EdgeClassification::CrossFunctionIllegal { target_function: idx },
							);
							diagnostics.push(Diagnostic {
								code: DiagnosticCode::CrossFunctionTarget,
								message: format!(
									"unconditional jump at 0x{:X} targets 0x{:X} in function {} (index {})",
									term.ip, t, functions[idx].name, idx
								),
								at: term.ip,
								edge_id: Some(eid),
							});
						}
						TargetLoc::OutsideImage => {
							let eid = push_edge(bi, EdgeKind::UnconditionalJump, Some(t), EdgeClassification::OutsideImage);
							diagnostics.push(Diagnostic {
								code: DiagnosticCode::TargetOutsideImage,
								message: format!("unconditional jump at 0x{:X} targets outside image: 0x{t:X}", term.ip),
								at: term.ip,
								edge_id: Some(eid),
							});
						}
					}
				} else {
					push_edge(bi, EdgeKind::UnconditionalJump, None, EdgeClassification::Indirect);
				}
			}
			FlowControl::ConditionalBranch => {
				if let Some(t) = term.target {
					let loc = resolve_jump_target(t, spec, functions);
					match loc {
						TargetLoc::SameFunction => {
							push_edge(bi, EdgeKind::ConditionalTaken, Some(t), EdgeClassification::ForwardJump);
						}
						TargetLoc::CrossFunction(idx) => {
							let eid =
								push_edge(bi, EdgeKind::ConditionalTaken, Some(t), EdgeClassification::CrossFunctionIllegal { target_function: idx });
							diagnostics.push(Diagnostic {
								code: DiagnosticCode::CrossFunctionTarget,
								message: format!(
									"conditional branch at 0x{:X} targets 0x{:X} in function {} (index {})",
									term.ip, t, functions[idx].name, idx
								),
								at: term.ip,
								edge_id: Some(eid),
							});
						}
						TargetLoc::OutsideImage => {
							push_edge(bi, EdgeKind::ConditionalTaken, Some(t), EdgeClassification::OutsideImage);
						}
					}
				}
				// Fallthrough arm.
				if block_index_at(term.next_ip).is_some() {
					push_edge(bi, EdgeKind::Fallthrough, Some(term.next_ip), EdgeClassification::Fallthrough);
				} else {
					push_edge(bi, EdgeKind::Fallthrough, None, EdgeClassification::Fallthrough);
				}
			}
			FlowControl::IndirectBranch => {
				push_edge(bi, EdgeKind::Indirect, None, EdgeClassification::Indirect);
			}
			FlowControl::IndirectCall => {
				push_edge(bi, EdgeKind::Indirect, None, EdgeClassification::Indirect);
			}
			FlowControl::Call => {
				push_edge(bi, EdgeKind::Call, term.target, EdgeClassification::Call);
			}
			FlowControl::Interrupt => {
				push_edge(bi, EdgeKind::Interrupt, None, EdgeClassification::Interrupt);
			}
			FlowControl::Next | FlowControl::XbeginXabortXend | FlowControl::Exception => {
				// Linear flow into the next partition block when the block was
				// cut by a leader that is not its own terminator.
				if block_index_at(term.next_ip).is_some() {
					push_edge(bi, EdgeKind::Fallthrough, Some(term.next_ip), EdgeClassification::Fallthrough);
				}
			}
		}
	}

	// --- DFS back-edge detection over same-function block edges ------------
	let n = blocks.len();
	let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
	for e in &edges {
		if e.target_block.is_some() && e.kind != EdgeKind::ReturnTerminal {
			adj[e.from_block].push(e.id);
		}
	}
	// Edge ids were assigned in per-block order; adjacency follows edge order.
	let mut color = vec![0u8; n]; // 0 = white, 1 = gray (on stack), 2 = black
	let mut back_edge_ids: Vec<usize> = Vec::new();
	for root in 0..n {
		if color[root] != 0 {
			continue;
		}
		// Iterative DFS: (block, next adjacency position).
		let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
		color[root] = 1;
		while let Some((u, pos)) = stack.last_mut() {
			let u = *u;
			if *pos < adj[u].len() {
				let eid = adj[u][*pos];
				*pos += 1;
				let v = edges[eid].target_block.expect("adjacency edge has block");
				if color[v] == 0 {
					color[v] = 1;
					stack.push((v, 0));
				} else if color[v] == 1 {
					back_edge_ids.push(eid);
				}
			} else {
				color[u] = 2;
				let _ = stack.pop();
			}
		}
	}

	// --- Assign loop ids and classifications -------------------------------
	let mut header_to_loop: BTreeMap<usize, u32> = BTreeMap::new();
	for eid in &back_edge_ids {
		let e = &edges[*eid];
		let header = e.target_block.expect("back edge target block");
		if !header_to_loop.contains_key(&header) {
			let id = header_to_loop.len() as u32;
			let _ = header_to_loop.insert(header, id);
		}
	}
	let mut loops: Vec<LoopInfo> = Vec::new();
	for (header, loop_id) in &header_to_loop {
		let mut back_ids = Vec::new();
		let mut back_addrs = Vec::new();
		for eid in &back_edge_ids {
			let e = &edges[*eid];
			if e.target_block == Some(*header) {
				back_ids.push(e.id);
				// The back-edge instruction is the terminator of the source block.
				back_addrs.push(blocks[e.from_block].term.ip);
			}
		}
		loops.push(LoopInfo {
			id: *loop_id,
			header_block: *header,
			header_address: blocks[*header].start,
			back_edge_ids: back_ids,
			back_edge_addresses: back_addrs,
		});
	}

	for e in edges.iter_mut() {
		let is_back = back_edge_ids.contains(&e.id);
		match e.classification {
			EdgeClassification::ForwardJump if is_back => {
				let header = e.target_block.expect("back edge target");
				let loop_id = header_to_loop[&header];
				e.classification = EdgeClassification::LoopBackEdge { loop_id };
			}
			_ => {}
		}
	}

	// --- Duplicate targets --------------------------------------------------
	let mut target_groups: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
	for e in &edges {
		if matches!(e.kind, EdgeKind::ConditionalTaken | EdgeKind::UnconditionalJump) {
			if let Some(t) = e.target {
				target_groups.entry(t).or_default().push(e.id);
			}
		}
	}
	let duplicate_targets = target_groups
		.into_iter()
		.filter(|(_, ids)| ids.len() >= 2)
		.map(|(address, incoming_edge_ids)| DuplicateTarget { block: block_index_at(address), address, incoming_edge_ids })
		.collect();

	// --- Public blocks with roles ------------------------------------------
	let mut public_blocks = Vec::with_capacity(blocks.len());
	for (bi, b) in blocks.iter().enumerate() {
		let role = if let Some(loop_id) = header_to_loop.get(&bi) {
			BlockRole::LoopHeader { loop_id: *loop_id }
		} else if b.terminator == TerminatorKind::Return {
			BlockRole::Return
		} else if bi == 0 {
			BlockRole::Entry
		} else {
			BlockRole::Ordinary
		};
		public_blocks.push(BlockInfo { index: bi, start: b.start, end: b.end, instruction_count: b.insn_count, role, terminator: b.terminator });
	}

	let instruction_count = insns.len();
	Ok(FunctionReport {
		index: self_index,
		name: spec.name.clone(),
		start: spec.start,
		end: spec.end,
		blocks: public_blocks,
		edges,
		loops,
		duplicate_targets,
		diagnostics,
		instruction_count,
	})
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetLoc {
	SameFunction,
	CrossFunction(usize),
	OutsideImage,
}

fn resolve_jump_target(addr: u64, spec: &FunctionSpec, functions: &[FunctionSpec]) -> TargetLoc {
	if spec.start <= addr && addr < spec.end {
		return TargetLoc::SameFunction;
	}
	if let Some(idx) = functions.iter().position(|f| f.start <= addr && addr < f.end) {
		return TargetLoc::CrossFunction(idx);
	}
	TargetLoc::OutsideImage
}

// ===========================================================================
// Stateful session: verified prefix survives later illegal/truncated suffix.
// ===========================================================================

/// Reason the session could not confirm the next function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockReason {
	/// The byte buffer does not yet cover the function's declared range.
	Truncated {
		/// Function name.
		function: String,
		/// Declared range start.
		start: u64,
		/// Declared range end (needed bytes up to here).
		planned_end: u64,
		/// End IP currently covered by the buffer (`base_ip + len`).
		available_end: u64,
	},
	/// The function graph contains an illegal cross-function target.
	IllegalTarget {
		/// Function name.
		function: String,
		/// The first cross-function diagnostic.
		diagnostic: Diagnostic,
	},
	/// The decoder rejected bytes in the function window.
	InvalidInstruction {
		/// Function name.
		function: String,
		/// Error detail.
		error: String,
	},
}

/// Current session state after [`ControlFlowSession::process`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
	/// No blocking suffix yet (only possible before the first process).
	Running,
	/// Every declared function has a confirmed report.
	Complete,
	/// Processing stopped at an unconfirmed suffix.
	Blocked(BlockReason),
}

/// A readable snapshot of the session's verified prefix and lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSnapshot {
	/// Decoder bitness.
	pub bitness: u32,
	/// Base IP of the byte stream.
	pub base_ip: u64,
	/// Current state.
	pub state: SessionState,
	/// Confirmed function reports (the verified prefix), in order.
	pub confirmed: Vec<FunctionReport>,
	/// The graph of the blocked function, when it was fully decoded (illegal).
	pub pending: Option<FunctionReport>,
	/// Number of function graphs actually built (proves retries do not rebuild).
	pub graphs_built: u64,
	/// Number of bytes buffered so far.
	pub buffered_bytes: usize,
}

/// Incremental, resumable control-flow report session.
///
/// Feed the binary as one buffer or arbitrary chunks with [`Self::feed`], then
/// call [`Self::process`].  Functions are classified in table order and a
/// clean function is appended to the confirmed prefix exactly once.  A
/// truncated tail leaves the cursor on that function so a later [`Self::feed`]
/// can complete it; an illegal target is sticky and [`Self::retry`] only
/// re-reads cached state.
#[derive(Debug, Clone)]
pub struct ControlFlowSession {
	bitness: u32,
	base_ip: u64,
	functions: Vec<FunctionSpec>,
	bytes: Vec<u8>,
	confirmed: Vec<FunctionReport>,
	pending: Option<FunctionReport>,
	cursor: usize,
	blocker: Option<BlockReason>,
	state: SessionState,
	graphs_built: u64,
}

impl ControlFlowSession {
	/// Creates an empty session for the given function table.
	#[must_use]
	pub fn new(bitness: u32, base_ip: u64, functions: Vec<FunctionSpec>) -> Self {
		Self {
			bitness,
			base_ip,
			functions,
			bytes: Vec::new(),
			confirmed: Vec::new(),
			pending: None,
			cursor: 0,
			blocker: None,
			state: SessionState::Running,
			graphs_built: 0,
		}
	}

	/// Creates a session and immediately buffers the whole image.
	#[must_use]
	pub fn from_bytes(bitness: u32, base_ip: u64, bytes: &[u8], functions: Vec<FunctionSpec>) -> Self {
		let mut s = Self::new(bitness, base_ip, functions);
		s.feed(bytes);
		s
	}

	/// Appends the next chunk of the byte stream.  Chunks must be in order and
	/// cover the image contiguously from `base_ip`.
	pub fn feed(&mut self, chunk: &[u8]) {
		self.bytes.extend_from_slice(chunk);
	}

	/// Advances classification as far as the buffered bytes allow.
	///
	/// Confirmed functions are never rebuilt.  Calling this repeatedly (or
	/// [`Self::retry`]) with no new bytes is a pure read of the cached state.
	///
	/// # Errors
	///
	/// Returns [`FlowError::InvalidLayout`] if the function table is invalid.
	pub fn process(&mut self) -> Result<&SessionState, FlowError> {
		// The table itself must be well-formed; full coverage of every range is
		// deliberately NOT required: a streaming buffer may end inside a later
		// function, which is the truncation blocker handled below.
		validate_function_table(&self.functions)?;

		// A sticky blocker: retry is a read unless a truncated tail received
		// new bytes that now cover the planned range.
		if let Some(reason) = &self.blocker {
			match reason {
				BlockReason::IllegalTarget { .. } | BlockReason::InvalidInstruction { .. } => {
					return Ok(&self.state);
				}
				BlockReason::Truncated { planned_end, .. } => {
					let available_end = self.base_ip + self.bytes.len() as u64;
					if available_end < *planned_end {
						return Ok(&self.state);
					}
					// New bytes completed the window: drop the blocker and
					// rebuild only the function at the cursor.
					self.blocker = None;
					self.state = SessionState::Running;
					self.pending = None;
				}
			}
		}

		while self.cursor < self.functions.len() {
			let spec = self.functions[self.cursor].clone();
			if spec.start < self.base_ip {
				return Err(FlowError::InvalidLayout(format!(
					"function {} ({}) starts 0x{:X} below session base_ip 0x{:X}",
					self.cursor, spec.name, spec.start, self.base_ip
				)));
			}
			let available_end = self.base_ip + self.bytes.len() as u64;
			if available_end < spec.end {
				self.blocker = Some(BlockReason::Truncated { function: spec.name.clone(), start: spec.start, planned_end: spec.end, available_end });
				self.state = SessionState::Blocked(self.blocker.clone().unwrap());
				return Ok(&self.state);
			}

			let lo = (spec.start - self.base_ip) as usize;
			let hi = (spec.end - self.base_ip) as usize;
			let code = &self.bytes[lo..hi];
			match analyze_function(self.bitness, code, &spec, &self.functions) {
				Ok(report) => {
					self.graphs_built += 1;
					if report.has_cross_function_illegal() {
						let diagnostic = report
							.diagnostics
							.iter()
							.find(|d| d.code == DiagnosticCode::CrossFunctionTarget)
							.cloned()
							.expect("cross-function report has diagnostic");
						self.pending = Some(report);
						self.blocker = Some(BlockReason::IllegalTarget { function: spec.name.clone(), diagnostic });
						self.state = SessionState::Blocked(self.blocker.clone().unwrap());
						return Ok(&self.state);
					}
					self.confirmed.push(report);
					self.cursor += 1;
				}
				Err(FlowError::Truncated { at_ip, .. }) => {
					self.blocker =
						Some(BlockReason::Truncated { function: spec.name.clone(), start: spec.start, planned_end: spec.end, available_end: at_ip });
					self.state = SessionState::Blocked(self.blocker.clone().unwrap());
					return Ok(&self.state);
				}
				Err(e @ FlowError::InvalidInstruction { .. }) => {
					self.blocker = Some(BlockReason::InvalidInstruction { function: spec.name.clone(), error: format!("{e}") });
					self.state = SessionState::Blocked(self.blocker.clone().unwrap());
					return Ok(&self.state);
				}
				Err(FlowError::InvalidLayout(msg)) => return Err(FlowError::InvalidLayout(msg)),
			}
		}

		self.blocker = None;
		self.state = SessionState::Complete;
		Ok(&self.state)
	}

	/// Retries the read.  With no new bytes this returns the cached state and
	/// does not reclassify any confirmed function.
	///
	/// # Errors
	///
	/// Propagates layout errors from [`Self::process`].
	pub fn retry(&mut self) -> Result<&SessionState, FlowError> {
		self.process()
	}

	/// Confirmed function reports (the verified prefix), in table order.
	#[must_use]
	pub fn confirmed(&self) -> &[FunctionReport] {
		&self.confirmed
	}

	/// Report of the blocked function when its graph was fully decoded
	/// (currently only the illegal-cross-function case).
	#[must_use]
	pub fn pending_function(&self) -> Option<&FunctionReport> {
		self.pending.as_ref()
	}

	/// Current session state.
	#[must_use]
	pub fn state(&self) -> &SessionState {
		&self.state
	}

	/// Current blocker, if any.
	#[must_use]
	pub fn blocker(&self) -> Option<&BlockReason> {
		self.blocker.as_ref()
	}

	/// Number of function graphs built since construction.  A stable value
	/// across retries proves classification was not repeated.
	#[must_use]
	pub fn graphs_built(&self) -> u64 {
		self.graphs_built
	}

	/// Buffered byte count.
	#[must_use]
	pub fn buffered_bytes(&self) -> usize {
		self.bytes.len()
	}

	/// Returns a detached snapshot suitable for equality/retry comparisons.
	#[must_use]
	pub fn snapshot(&self) -> SessionSnapshot {
		SessionSnapshot {
			bitness: self.bitness,
			base_ip: self.base_ip,
			state: self.state.clone(),
			confirmed: self.confirmed.clone(),
			pending: self.pending.clone(),
			graphs_built: self.graphs_built,
			buffered_bytes: self.bytes.len(),
		}
	}
}
