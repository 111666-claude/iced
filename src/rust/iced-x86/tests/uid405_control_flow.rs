//! UID405 acceptance suite: loop-classification boundary + state lifecycle.
//!
//! Gate 1 compares the production graph classifier against an independent
//! oracle in this file.  The oracle cuts blocks with an instruction-index rule
//! and detects loops by transitive reachability (the production code uses a
//! leader set and iterative DFS back-edge coloring).  A hand-written canonical
//! manifest pins the exact spans/counters of the fixed 76-byte fixture so a
//! shared misunderstanding cannot make both implementations agree.
//!
//! Gate 2 exercises the session over every truncation cut, chunked feeds,
//! illegal cross-function suffixes and repeated retries.

use iced_x86::control_flow::{
	analyze_bytes, analyze_function, BlockRole, ControlFlowSession, DiagnosticCode, EdgeClassification, EdgeKind, FunctionSpec, SessionState,
	TerminatorKind,
};
use iced_x86::{Decoder, DecoderOptions, FlowControl};

const BASE_IP: u64 = 0x1000;
const FIXTURE: &[u8] = include_bytes!("../../../../tools/uid405/samples/control-flow-fixture.bin");

fn specs() -> Vec<FunctionSpec> {
	vec![
		FunctionSpec::new("f_loop", 0x1000, 0x101B),
		FunctionSpec::new("f_forward", 0x101B, 0x1032),
		FunctionSpec::new("f_straight", 0x1032, 0x103B),
		FunctionSpec::new("f_cross_bad", 0x103B, 0x104C),
	]
}

fn specs_first_three() -> Vec<FunctionSpec> {
	specs().into_iter().take(3).collect()
}

/// Decoded instruction as seen by the oracle.
struct OInsn {
	ip: u64,
	next_ip: u64,
	flow: FlowControl,
	target: Option<u64>,
}

fn oracle_decode(code: &[u8], start: u64) -> Vec<OInsn> {
	let mut dec = Decoder::with_ip(64, code, start, DecoderOptions::NONE);
	let mut out = Vec::new();
	while dec.can_decode() {
		let ins = dec.decode();
		assert_eq!(dec.last_error(), iced_x86::DecoderError::None, "oracle decode failed");
		let target = match ins.flow_control() {
			FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch | FlowControl::Call | FlowControl::XbeginXabortXend => {
				Some(ins.near_branch_target())
			}
			_ => None,
		};
		out.push(OInsn { ip: ins.ip(), next_ip: ins.next_ip(), flow: ins.flow_control(), target });
	}
	out
}

fn locate_function(addr: u64, specs: &[FunctionSpec]) -> Option<usize> {
	specs.iter().position(|f| f.start <= addr && addr < f.end)
}

/// Brute-force graph reachability used by the independent oracle.
fn reaches(edges: &[iced_x86::control_flow::EdgeInfo], adj: &[Vec<usize>], from: usize, to: usize) -> bool {
	if from == to {
		return true;
	}
	let mut seen = vec![false; adj.len()];
	let mut stack = vec![from];
	seen[from] = true;
	while let Some(u) = stack.pop() {
		for &eid in &adj[u] {
			let v = edges[eid].target_block.expect("adjacency edge resolves to a block");
			if v == to {
				return true;
			}
			if !seen[v] {
				seen[v] = true;
				stack.push(v);
			}
		}
	}
	false
}

/// Independent reference graph for the whole image (see module docs).
fn oracle_report(bytes: &[u8], base: u64, specs: &[FunctionSpec]) -> iced_x86::control_flow::ControlFlowReport {
	let mut reports = Vec::new();
	for (index, spec) in specs.iter().enumerate() {
		let lo = (spec.start - base) as usize;
		let hi = (spec.end - base) as usize;
		let insns = oracle_decode(&bytes[lo..hi], spec.start);

		// Target set first.
		let mut targets = std::collections::BTreeSet::new();
		targets.insert(spec.start);
		for i in &insns {
			if matches!(i.flow, FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch) {
				if let Some(t) = i.target {
					targets.insert(t);
				}
			}
		}
		let terminates = |f: FlowControl| {
			matches!(
				f,
				FlowControl::ConditionalBranch
					| FlowControl::UnconditionalBranch
					| FlowControl::Return
					| FlowControl::IndirectBranch
					| FlowControl::Interrupt
			)
		};

		// Instruction-index cuts.
		let mut cut_before = vec![false; insns.len()];
		cut_before[0] = true;
		for i in 1..insns.len() {
			if targets.contains(&insns[i].ip) {
				cut_before[i] = true;
			}
			if terminates(insns[i - 1].flow) {
				cut_before[i] = true;
			}
		}
		let mut groups: Vec<Vec<usize>> = Vec::new();
		for (i, _) in insns.iter().enumerate() {
			if cut_before[i] || groups.is_empty() {
				groups.push(Vec::new());
			}
			groups.last_mut().unwrap().push(i);
		}

		let mut blocks: Vec<iced_x86::control_flow::BlockInfo> = Vec::new();
		let mut block_start: Vec<u64> = Vec::new();
		for (bi, g) in groups.iter().enumerate() {
			let first = &insns[g[0]];
			let last = &insns[*g.last().unwrap()];
			let terminator = match last.flow {
				FlowControl::Next => TerminatorKind::Linear,
				FlowControl::ConditionalBranch => TerminatorKind::ConditionalBranch,
				FlowControl::UnconditionalBranch => TerminatorKind::UnconditionalJump,
				FlowControl::Return => TerminatorKind::Return,
				FlowControl::IndirectBranch => TerminatorKind::IndirectJump,
				FlowControl::Call => TerminatorKind::Call,
				FlowControl::IndirectCall => TerminatorKind::IndirectCall,
				FlowControl::Interrupt => TerminatorKind::Interrupt,
				_ => TerminatorKind::Other,
			};
			block_start.push(first.ip);
			blocks.push(iced_x86::control_flow::BlockInfo {
				index: bi,
				start: first.ip,
				end: last.next_ip,
				instruction_count: g.len(),
				role: BlockRole::Ordinary,
				terminator,
			});
		}
		let block_at = |addr: u64| -> Option<usize> { block_start.iter().position(|s| *s == addr) };

		// Edges in the same order as production.
		let mut edges: Vec<iced_x86::control_flow::EdgeInfo> = Vec::new();
		let mut diagnostics = Vec::new();
		let mut add_edge =
			|from: usize, kind: EdgeKind, target: Option<u64>, class: EdgeClassification, tf: Option<usize>, tb: Option<usize>| -> usize {
				let id = edges.len();
				edges.push(iced_x86::control_flow::EdgeInfo {
					id,
					from_block: from,
					kind,
					target,
					target_function: tf,
					target_block: tb,
					classification: class,
				});
				id
			};

		// adjacency for reachability (same-function block successors)
		let mut adj: Vec<Vec<usize>> = vec![Vec::new(); blocks.len()];
		// record raw jump edges needing cycle classification: (edge id, from block, target block)
		let mut jump_candidates: Vec<(usize, usize, usize)> = Vec::new();

		for (bi, g) in groups.iter().enumerate() {
			let last = &insns[*g.last().unwrap()];
			match last.flow {
				FlowControl::Return => {
					add_edge(bi, EdgeKind::ReturnTerminal, None, EdgeClassification::Return, None, None);
				}
				FlowControl::UnconditionalBranch => {
					let t = last.target.unwrap();
					match locate_function(t, specs) {
						Some(tf) if tf == index => {
							let tb = block_at(t).unwrap();
							let id = add_edge(bi, EdgeKind::UnconditionalJump, Some(t), EdgeClassification::ForwardJump, Some(tf), Some(tb));
							adj[bi].push(id);
							jump_candidates.push((id, bi, tb));
						}
						Some(tf) => {
							let id = add_edge(
								bi,
								EdgeKind::UnconditionalJump,
								Some(t),
								EdgeClassification::CrossFunctionIllegal { target_function: tf },
								Some(tf),
								None,
							);
							diagnostics.push(iced_x86::control_flow::Diagnostic {
								code: DiagnosticCode::CrossFunctionTarget,
								message: format!("oracle cross {t:X} -> {tf}"),
								at: last.ip,
								edge_id: Some(id),
							});
						}
						None => {
							add_edge(bi, EdgeKind::UnconditionalJump, Some(t), EdgeClassification::OutsideImage, None, None);
						}
					}
				}
				FlowControl::ConditionalBranch => {
					let t = last.target.unwrap();
					match locate_function(t, specs) {
						Some(tf) if tf == index => {
							let tb = block_at(t).unwrap();
							let id = add_edge(bi, EdgeKind::ConditionalTaken, Some(t), EdgeClassification::ForwardJump, Some(tf), Some(tb));
							adj[bi].push(id);
							jump_candidates.push((id, bi, tb));
						}
						Some(tf) => {
							let id = add_edge(
								bi,
								EdgeKind::ConditionalTaken,
								Some(t),
								EdgeClassification::CrossFunctionIllegal { target_function: tf },
								Some(tf),
								None,
							);
							diagnostics.push(iced_x86::control_flow::Diagnostic {
								code: DiagnosticCode::CrossFunctionTarget,
								message: format!("oracle cond cross {t:X} -> {tf}"),
								at: last.ip,
								edge_id: Some(id),
							});
						}
						None => {
							add_edge(bi, EdgeKind::ConditionalTaken, Some(t), EdgeClassification::OutsideImage, None, None);
						}
					}
					if let Some(tb) = block_at(last.next_ip) {
						let id = add_edge(bi, EdgeKind::Fallthrough, Some(last.next_ip), EdgeClassification::Fallthrough, Some(index), Some(tb));
						adj[bi].push(id);
					} else {
						add_edge(bi, EdgeKind::Fallthrough, None, EdgeClassification::Fallthrough, None, None);
					}
				}
				FlowControl::IndirectBranch | FlowControl::IndirectCall => {
					add_edge(bi, EdgeKind::Indirect, None, EdgeClassification::Indirect, None, None);
				}
				FlowControl::Call => {
					add_edge(bi, EdgeKind::Call, last.target, EdgeClassification::Call, last.target.and_then(|t| locate_function(t, specs)), None);
				}
				FlowControl::Interrupt => {
					add_edge(bi, EdgeKind::Interrupt, None, EdgeClassification::Interrupt, None, None);
				}
				_ => {
					if let Some(tb) = block_at(last.next_ip) {
						let id = add_edge(bi, EdgeKind::Fallthrough, Some(last.next_ip), EdgeClassification::Fallthrough, Some(index), Some(tb));
						adj[bi].push(id);
					}
				}
			}
		}

		// Reachability-based loop decision.
		let mut loop_headers: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
		let mut back_of: std::collections::BTreeMap<usize, u32> = std::collections::BTreeMap::new();
		for &(_eid, u, v) in &jump_candidates {
			if reaches(&edges, &adj, v, u) {
				loop_headers.insert(v);
			}
		}
		for (id, h) in loop_headers.iter().enumerate() {
			back_of.insert(*h, id as u32);
		}
		for &(eid, _u, v) in &jump_candidates {
			if reaches(&edges, &adj, v, edges[eid].from_block) {
				edges[eid].classification = EdgeClassification::LoopBackEdge { loop_id: back_of[&v] };
			}
		}

		// Roles.
		let mut loops = Vec::new();
		for header in loop_headers {
			let lid = back_of[&header];
			blocks[header].role = BlockRole::LoopHeader { loop_id: lid };
			let mut back_ids = Vec::new();
			let mut back_addrs = Vec::new();
			for &(eid, u, v) in &jump_candidates {
				if v == header && matches!(edges[eid].classification, EdgeClassification::LoopBackEdge { .. }) {
					back_ids.push(eid);
					back_addrs.push(insns[*groups[u].last().unwrap()].ip);
				}
			}
			loops.push(iced_x86::control_flow::LoopInfo {
				id: lid,
				header_block: header,
				header_address: blocks[header].start,
				back_edge_ids: back_ids,
				back_edge_addresses: back_addrs,
			});
		}
		for b in &mut blocks {
			if b.role == BlockRole::Ordinary && b.terminator == TerminatorKind::Return {
				b.role = BlockRole::Return;
			}
		}
		if blocks[0].role == BlockRole::Ordinary {
			blocks[0].role = BlockRole::Entry;
		}

		// Duplicate targets.
		let mut groups_map: std::collections::BTreeMap<u64, Vec<usize>> = std::collections::BTreeMap::new();
		for e in &edges {
			if matches!(e.kind, EdgeKind::ConditionalTaken | EdgeKind::UnconditionalJump) {
				if let Some(t) = e.target {
					groups_map.entry(t).or_default().push(e.id);
				}
			}
		}
		let duplicate_targets = groups_map
			.into_iter()
			.filter(|(_, ids)| ids.len() >= 2)
			.map(|(address, incoming_edge_ids)| iced_x86::control_flow::DuplicateTarget { block: block_at(address), address, incoming_edge_ids })
			.collect();

		reports.push(iced_x86::control_flow::FunctionReport {
			index,
			name: spec.name.clone(),
			start: spec.start,
			end: spec.end,
			blocks,
			edges,
			loops,
			duplicate_targets,
			diagnostics,
			instruction_count: insns.len(),
		});
	}

	let mut summary = iced_x86::control_flow::ReportSummary::default();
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
	iced_x86::control_flow::ControlFlowReport { bitness: 64, base_ip: base, byte_len: bytes.len(), functions: reports, summary }
}

#[test]
fn fixture_artifact_is_the_generated_76_byte_binary() {
	assert_eq!(FIXTURE.len(), 76);
	let layout = include_str!("../../../../tools/uid405/samples/control-flow-layout.json");
	assert!(layout.contains("\"byteLength\": 76"));
	assert!(layout.contains("\"f_loop\""));
	assert!(layout.contains("\"f_cross_bad\""));
	// Key branch bytes as generated and verified with objdump.
	let hex = FIXTURE;
	assert_eq!(&hex[0x15..0x17], &[0xEB, 0xF7]); // jmp 0x100e at 0x1015
	assert_eq!(&hex[0x2B..0x2D], &[0xEB, 0x00]); // jmp 0x102d at 0x102b
	assert_eq!(&hex[0x44..0x49], &[0xE9, 0xE9, 0xFF, 0xFF, 0xFF]); // jmp 0x1032
}

#[test]
fn production_graph_matches_independent_reachability_oracle() {
	let specs = specs();
	let prod = analyze_bytes(64, FIXTURE, BASE_IP, &specs).expect("full fixture analyzes");
	let oracle = oracle_report(FIXTURE, BASE_IP, &specs);
	assert_eq!(prod.functions.len(), oracle.functions.len());
	for (p, o) in prod.functions.iter().zip(oracle.functions.iter()) {
		assert_eq!(p.name, o.name);
		assert_eq!(p.start, o.start);
		assert_eq!(p.end, o.end);
		assert_eq!(p.instruction_count, o.instruction_count);
		assert_eq!(p.blocks, o.blocks, "block graph differs in {}", p.name);
		assert_eq!(p.edges, o.edges, "edge classification differs in {}", p.name);
		assert_eq!(p.loops, o.loops, "loop graph differs in {}", p.name);
		assert_eq!(p.duplicate_targets, o.duplicate_targets, "duplicate targets differ in {}", p.name);
		// Diagnostic prose is implementation wording; code/address/edge are the contract.
		let p_diag: Vec<_> = p.diagnostics.iter().map(|d| (d.code, d.at, d.edge_id)).collect();
		let o_diag: Vec<_> = o.diagnostics.iter().map(|d| (d.code, d.at, d.edge_id)).collect();
		assert_eq!(p_diag, o_diag, "diagnostics differ in {}", p.name);
	}
	assert_eq!(prod.summary, oracle.summary);
}

#[test]
fn canonical_manifest_pins_every_classification_boundary() {
	let r = analyze_bytes(64, FIXTURE, BASE_IP, &specs()).unwrap();
	assert_eq!(
		r.summary,
		iced_x86::control_flow::ReportSummary {
			function_count: 4,
			block_count: 10,
			instruction_count: 31,
			loop_count: 1,
			loop_back_edge_count: 1,
			forward_jump_count: 3,
			unconditional_forward_jump_count: 1,
			cross_function_count: 1,
			return_block_count: 4,
			duplicate_target_count: 1,
		}
	);

	let f0 = &r.functions[0];
	assert_eq!(f0.name, "f_loop");
	assert_eq!(
		f0.blocks.iter().map(|b| (b.start, b.end, b.instruction_count, b.role)).collect::<Vec<_>>(),
		vec![
			(0x1000, 0x100E, 4, BlockRole::Entry),
			(0x100E, 0x1015, 3, BlockRole::LoopHeader { loop_id: 0 }),
			(0x1015, 0x1017, 1, BlockRole::Ordinary),
			(0x1017, 0x101B, 3, BlockRole::Return),
		]
	);
	assert_eq!(
		f0.loops,
		vec![iced_x86::control_flow::LoopInfo {
			id: 0,
			header_block: 1,
			header_address: 0x100E,
			back_edge_ids: vec![3],
			back_edge_addresses: vec![0x1015],
		}]
	);
	assert_eq!(f0.edges[3].classification, EdgeClassification::LoopBackEdge { loop_id: 0 });
	// The conditional exit is a forward edge, not a loop.
	assert_eq!(f0.edges[1].classification, EdgeClassification::ForwardJump);

	let f1 = &r.functions[1];
	assert_eq!(
		f1.blocks.iter().map(|b| (b.start, b.end, b.role)).collect::<Vec<_>>(),
		vec![(0x101B, 0x1026, BlockRole::Entry), (0x1026, 0x102D, BlockRole::Ordinary), (0x102D, 0x1032, BlockRole::Return),]
	);
	// Both the conditional je and the unconditional jmp land on the join.
	assert_eq!(f1.edges[0].classification, EdgeClassification::ForwardJump);
	assert_eq!(f1.edges[2].classification, EdgeClassification::ForwardJump);
	assert_eq!(f1.edges[2].kind, EdgeKind::UnconditionalJump);
	assert_eq!(
		f1.duplicate_targets,
		vec![iced_x86::control_flow::DuplicateTarget { address: 0x102D, block: Some(2), incoming_edge_ids: vec![0, 2] }]
	);

	let f2 = &r.functions[2];
	assert_eq!(f2.blocks.len(), 1);
	assert_eq!(f2.blocks[0].start, 0x1032);
	assert_eq!(f2.blocks[0].role, BlockRole::Return);
	assert_eq!(f2.forward_jump_count(), 0);
	assert_eq!(f2.loop_back_edge_count(), 0);

	let f3 = &r.functions[3];
	assert_eq!(f3.edges[0].classification, EdgeClassification::CrossFunctionIllegal { target_function: 2 });
	assert_eq!(f3.edges[0].target, Some(0x1032));
	assert_eq!(f3.edges[0].target_function, Some(2));
	assert_eq!(f3.edges[0].target_block, None);
	assert_eq!(f3.diagnostics[0].code, DiagnosticCode::CrossFunctionTarget);
	assert_eq!(f3.diagnostics[0].at, 0x1044);
	// The trailing return block is still a return classification.
	assert_eq!(f3.blocks[1].role, BlockRole::Return);
}

#[test]
fn adjacent_empty_straight_return_and_self_loop() {
	// Empty input with an empty function table.
	let empty = analyze_bytes(64, &[], BASE_IP, &[]).unwrap();
	assert_eq!(empty.summary, Default::default());
	assert!(empty.to_json().contains("\"functionCount\":0"));
	let mut s = ControlFlowSession::new(64, BASE_IP, vec![]);
	assert_eq!(*s.process().unwrap(), SessionState::Complete);
	assert!(s.confirmed().is_empty());

	// Pure straight-line code: one entry block, no jump/loop/return.
	let straight = [0x90u8, 0x90];
	let spec = FunctionSpec::new("plain", 0x1000, 0x1002);
	let r = analyze_bytes(64, &straight, BASE_IP, &[spec.clone()]).unwrap();
	assert_eq!(r.summary.block_count, 1);
	assert_eq!(r.functions[0].blocks[0].role, BlockRole::Entry);
	assert_eq!(r.summary.loop_count + r.summary.forward_jump_count + r.summary.return_block_count, 0);

	// A lone ret is a return block, not a jump or loop.
	let ret = [0xC3u8];
	let spec = FunctionSpec::new("retonly", 0x1000, 0x1001);
	let r = analyze_bytes(64, &ret, BASE_IP, &[spec]).unwrap();
	assert_eq!(r.functions[0].blocks[0].role, BlockRole::Return);
	assert_eq!(r.summary.return_block_count, 1);
	assert_eq!(r.summary.loop_count, 0);
	assert_eq!(r.summary.forward_jump_count, 0);

	// Self backward jump closes a loop at the entry block.
	let selfjmp = [0xEBu8, 0xFE];
	let spec = FunctionSpec::new("selfloop", 0x1000, 0x1002);
	let r = analyze_bytes(64, &selfjmp, BASE_IP, &[spec]).unwrap();
	assert_eq!(r.summary.loop_count, 1);
	assert_eq!(r.summary.loop_back_edge_count, 1);
	assert_eq!(r.functions[0].blocks[0].role, BlockRole::LoopHeader { loop_id: 0 });
	assert_eq!(r.functions[0].edges[0].classification, EdgeClassification::LoopBackEdge { loop_id: 0 });

	// Forward jump over a nop into a ret: forward, no loop, return present.
	let fwd = [0xEBu8, 0x01, 0x90, 0xC3];
	let spec = FunctionSpec::new("fwdover", 0x1000, 0x1004);
	let r = analyze_bytes(64, &fwd, BASE_IP, &[spec]).unwrap();
	assert_eq!(r.summary.forward_jump_count, 1);
	assert_eq!(r.summary.loop_count, 0);
	assert_eq!(r.summary.return_block_count, 1);
	assert_eq!(r.functions[0].edges[0].classification, EdgeClassification::ForwardJump);

	// A truncated function window (a jump opcode with its displacement missing)
	// is a typed error, not a lost prefix.
	let spec = FunctionSpec::new("cut", 0x1000, 0x1004);
	let err = analyze_function(64, &[0xEB], &spec, &[spec.clone()]).unwrap_err();
	assert!(matches!(err, iced_x86::control_flow::FlowError::Truncated { .. }));
}

#[test]
fn illegal_suffix_keeps_confirmed_prefix_and_retry_does_not_reclassify() {
	let canonical = analyze_bytes(64, FIXTURE, BASE_IP, &specs()).unwrap();
	let mut session = ControlFlowSession::from_bytes(64, BASE_IP, FIXTURE, specs());
	let state = session.process().unwrap();
	assert!(matches!(state, SessionState::Blocked(_)));
	assert_eq!(session.confirmed().len(), 3);
	assert_eq!(session.confirmed().iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), vec!["f_loop", "f_forward", "f_straight"]);
	for i in 0..3 {
		assert_eq!(session.confirmed()[i], canonical.functions[i]);
	}
	// The blocked function's graph is available as pending diagnostics.
	let pending = session.pending_function().expect("illegal function pending");
	assert!(pending.has_cross_function_illegal());
	assert_eq!(pending.edges[0].classification, EdgeClassification::CrossFunctionIllegal { target_function: 2 });
	assert_eq!(session.graphs_built(), 4);

	let snap1 = session.snapshot();
	for _ in 0..5 {
		let st = session.retry().unwrap();
		assert!(matches!(st, SessionState::Blocked(_)), "sticky illegal state must not flip to complete");
	}
	let snap2 = session.snapshot();
	assert_eq!(snap1, snap2, "repeated reads must return identical state");
	assert_eq!(session.graphs_built(), 4, "retry must not rebuild confirmed/blocked graphs");
	// Reading the prefix through the report view stays stable.
	let loops: usize = session.confirmed().iter().map(|f| f.loops.len()).sum();
	assert_eq!(loops, 1);
}

#[test]
fn every_truncation_cut_keeps_exact_confirmed_prefix() {
	let canonical = analyze_bytes(64, FIXTURE, BASE_IP, &specs()).unwrap();
	let specs = specs();
	for cut in 0..=FIXTURE.len() {
		let mut session = ControlFlowSession::from_bytes(64, BASE_IP, &FIXTURE[..cut], specs.clone());
		session.process().unwrap();
		session.retry().unwrap();

		let mut coverage_k = 0usize;
		for s in &specs {
			let end_off = (s.end - BASE_IP) as usize;
			if cut >= end_off {
				coverage_k += 1;
			} else {
				break;
			}
		}
		// At the full cut the last function is present but illegal, so it is
		// the unconfirmed suffix rather than a confirmed report.
		let expected_confirmed = if cut == FIXTURE.len() { 3 } else { coverage_k };
		assert_eq!(session.confirmed().len(), expected_confirmed, "cut={cut}: confirmed count mismatch");
		for (i, f) in session.confirmed().iter().enumerate() {
			assert_eq!(*f, canonical.functions[i], "cut={cut} function {i} differs from canonical graph");
		}
		if cut < FIXTURE.len() {
			assert!(
				matches!(session.state(), SessionState::Blocked(iced_x86::control_flow::BlockReason::Truncated { .. })),
				"cut={cut} should block on truncation, got {:?}",
				session.state()
			);
		} else {
			assert!(matches!(session.state(), SessionState::Blocked(iced_x86::control_flow::BlockReason::IllegalTarget { .. })));
		}
		// Idempotent retry at every cut.
		let before = session.snapshot();
		session.retry().unwrap();
		assert_eq!(session.snapshot(), before, "cut={cut} retry changed snapshot");
		assert_eq!(session.graphs_built() as usize, session.confirmed().len() + usize::from(cut == FIXTURE.len()));
	}
}

#[test]
fn good_prefix_reaches_complete_and_chunked_feed_matches_whole() {
	let good_len = (specs_first_three()[2].end - BASE_IP) as usize; // 0x3B = 59
	assert_eq!(good_len, 59);
	let good = &FIXTURE[..good_len];
	let specs3 = specs_first_three();
	let canonical3 = analyze_bytes(64, good, BASE_IP, &specs3).unwrap();

	let mut whole = ControlFlowSession::from_bytes(64, BASE_IP, good, specs3.clone());
	assert!(matches!(*whole.process().unwrap(), SessionState::Complete));
	assert_eq!(whole.confirmed(), &canonical3.functions[..]);

	// One-byte chunks, processing after every chunk.
	let mut chunked = ControlFlowSession::new(64, BASE_IP, specs3.clone());
	for chunk in good.chunks(1) {
		chunked.feed(chunk);
		chunked.process().unwrap();
	}
	assert!(matches!(*chunked.state(), SessionState::Complete));
	assert_eq!(chunked.confirmed(), &canonical3.functions[..]);
	assert_eq!(chunked.graphs_built(), 3);

	// Arbitrary chunk sizes over the full bad fixture.
	let mut chunked_bad = ControlFlowSession::new(64, BASE_IP, specs());
	for chunk in FIXTURE.chunks(7) {
		chunked_bad.feed(chunk);
		chunked_bad.process().unwrap();
	}
	assert_eq!(chunked_bad.confirmed().len(), 3);
	let mut whole_bad = ControlFlowSession::from_bytes(64, BASE_IP, FIXTURE, specs());
	whole_bad.process().unwrap();
	assert_eq!(chunked_bad.confirmed(), whole_bad.confirmed());
}

#[test]
fn truncated_tail_can_be_extended_and_prefix_is_not_reclassified() {
	// Only the first byte of f_cross_bad is present (cut at 60).
	let mut session = ControlFlowSession::from_bytes(64, BASE_IP, &FIXTURE[..60], specs());
	session.process().unwrap();
	assert_eq!(session.confirmed().len(), 3);
	assert!(matches!(session.state(), SessionState::Blocked(iced_x86::control_flow::BlockReason::Truncated { .. })));
	let prefix_snapshot = session.snapshot();
	assert_eq!(session.graphs_built(), 3);

	// Supply the missing suffix; the blocked function is built once and the
	// three confirmed functions stay cached and equal.
	session.feed(&FIXTURE[60..]);
	session.process().unwrap();
	assert_eq!(session.confirmed().len(), 3);
	assert_eq!(session.confirmed(), prefix_snapshot.confirmed);
	assert_eq!(session.graphs_built(), 4);
	assert!(matches!(session.state(), SessionState::Blocked(iced_x86::control_flow::BlockReason::IllegalTarget { .. })));

	// Another retry changes nothing.
	let snap = session.snapshot();
	session.retry().unwrap();
	assert_eq!(session.snapshot(), snap);
	assert_eq!(session.graphs_built(), 4);
}

#[test]
fn plain_decoder_stream_matches_graph_instruction_counts() {
	// The unchanged public Decoder must decode the whole fixed image linearly
	// and agree with the graph's instruction accounting.
	let mut dec = Decoder::with_ip(64, FIXTURE, BASE_IP, DecoderOptions::NONE);
	let mut count = 0usize;
	let mut invalid = 0usize;
	while dec.can_decode() {
		let ins = dec.decode();
		if dec.last_error() != iced_x86::DecoderError::None {
			invalid += 1;
		}
		assert!(!ins.is_invalid());
		count += 1;
	}
	assert_eq!(invalid, 0);
	assert_eq!(count, 31);
	let report = analyze_bytes(64, FIXTURE, BASE_IP, &specs()).unwrap();
	assert_eq!(report.summary.instruction_count, count);
	let per_block: usize = report.functions.iter().flat_map(|f| f.blocks.iter()).map(|b| b.instruction_count).sum();
	assert_eq!(per_block, count);
}
