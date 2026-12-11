//! UID405 control-flow report CLI.
//!
//! Modes:
//!
//!   control_flow_report selftest [--json PATH]
//!       Runs the fixed 76-byte multi-function fixture through the public
//!       report/session API and checks the canonical block-graph manifest and
//!       the prefix-retention lifecycle.  Prints one `[PASS]`/`[FAIL]` line
//!       per check and exits non-zero if any check fails.  With `--json PATH`
//!       it writes the same results as machine-readable JSON.
//!
//!   control_flow_report report [--out PATH]
//!       Prints the full classified report as JSON (or writes it to PATH).
//!
//! The independent reachability oracle and the exhaustive truncation-cut
//! matrix live in `tests/uid405_control_flow.rs` (`cargo test --test
//! uid405_control_flow`).  This example is the fast, human-visible acceptance
//! entry used by `tools/uid405/run_acceptance.py`.

use std::env;
use std::fs;
use std::process::exit;

use iced_x86::control_flow::{analyze_bytes, BlockRole, ControlFlowSession, EdgeClassification, FunctionSpec, SessionState};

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

struct Check {
	name: String,
	ok: bool,
	detail: String,
}

impl Check {
	fn record(checks: &mut Vec<Check>, name: &str, ok: bool, detail: impl Into<String>) {
		let detail = detail.into();
		println!("[{}] {name}{}", if ok { "PASS" } else { "FAIL" }, if detail.is_empty() { String::new() } else { format!(" -- {detail}") });
		checks.push(Check { name: name.to_string(), ok, detail });
	}
}

fn run_selftest(json_path: Option<&str>) -> i32 {
	let mut checks = Vec::new();
	let specs = specs();

	let report = match analyze_bytes(64, FIXTURE, BASE_IP, &specs) {
		Ok(r) => {
			Check::record(&mut checks, "fixed fixture decodes and analyzes", true, format!("{} bytes", FIXTURE.len()));
			r
		}
		Err(e) => {
			Check::record(&mut checks, "fixed fixture decodes and analyzes", false, e.to_string());
			return finish(checks, json_path);
		}
	};

	let s = &report.summary;
	Check::record(
		&mut checks,
		"summary matches independent block graph manifest",
		s.function_count == 4
			&& s.block_count == 10
			&& s.instruction_count == 31
			&& s.loop_count == 1
			&& s.loop_back_edge_count == 1
			&& s.forward_jump_count == 3
			&& s.unconditional_forward_jump_count == 1
			&& s.cross_function_count == 1
			&& s.return_block_count == 4
			&& s.duplicate_target_count == 1,
		format!("{s:?}"),
	);

	let f0 = &report.functions[0];
	let f0_blocks: Vec<(u64, u64, usize, String)> =
		f0.blocks.iter().map(|b| (b.start, b.end, b.instruction_count, format!("{:?}", b.role))).collect();
	Check::record(
		&mut checks,
		"f_loop spans/roles (back edge 0x1015 -> header 0x100e)",
		f0_blocks
			== vec![
				(0x1000, 0x100E, 4, format!("{:?}", BlockRole::Entry)),
				(0x100E, 0x1015, 3, format!("{:?}", BlockRole::LoopHeader { loop_id: 0 })),
				(0x1015, 0x1017, 1, format!("{:?}", BlockRole::Ordinary)),
				(0x1017, 0x101B, 3, format!("{:?}", BlockRole::Return)),
			],
		format!("{f0_blocks:?}"),
	);
	Check::record(
		&mut checks,
		"unconditional backward jmp is the single loop back edge",
		f0.edges[3].classification == EdgeClassification::LoopBackEdge { loop_id: 0 }
			&& f0.loops.len() == 1
			&& f0.loops[0].back_edge_addresses == vec![0x1015],
		format!("edge3={:?} loops={:?}", f0.edges[3].classification, f0.loops),
	);
	Check::record(
		&mut checks,
		"conditional forward exit is not counted as a loop",
		f0.edges[1].classification == EdgeClassification::ForwardJump,
		format!("{:?}", f0.edges[1].classification),
	);

	let f1 = &report.functions[1];
	Check::record(
		&mut checks,
		"f_forward: je and unconditional jmp are forward jumps to duplicate join",
		f1.edges[0].classification == EdgeClassification::ForwardJump
			&& f1.edges[2].classification == EdgeClassification::ForwardJump
			&& f1.duplicate_targets.len() == 1
			&& f1.duplicate_targets[0].address == 0x102D
			&& f1.duplicate_targets[0].incoming_edge_ids == vec![0, 2],
		format!("edges={:?} dup={:?}", f1.edges.iter().map(|e| e.classification).collect::<Vec<_>>(), f1.duplicate_targets),
	);

	let f2 = &report.functions[2];
	Check::record(
		&mut checks,
		"f_straight is one return block with no jumps or loops",
		f2.blocks.len() == 1 && f2.blocks[0].role == BlockRole::Return && f2.forward_jump_count() == 0 && f2.loop_back_edge_count() == 0,
		format!("blocks={:?}", f2.blocks),
	);

	let f3 = &report.functions[3];
	Check::record(
		&mut checks,
		"illegal cross-function jmp 0x1044 -> f_straight 0x1032 is classified, not looped",
		f3.edges[0].classification == EdgeClassification::CrossFunctionIllegal { target_function: 2 }
			&& f3.edges[0].target_block.is_none()
			&& f3.diagnostics[0].at == 0x1044
			&& f3.blocks[1].role == BlockRole::Return,
		format!("edge0={:?} diag={:?}", f3.edges[0].classification, f3.diagnostics),
	);

	// Lifecycle: illegal suffix blocks only the last function; prefix readable;
	// retries do not rebuild classification.
	let mut session = ControlFlowSession::from_bytes(64, BASE_IP, FIXTURE, specs.clone());
	let state = session.process().unwrap().clone();
	let prefix_ok = matches!(state, SessionState::Blocked(_))
		&& session.confirmed().len() == 3
		&& session.confirmed().iter().map(|f| f.name.as_str()).collect::<Vec<_>>() == vec!["f_loop", "f_forward", "f_straight"]
		&& session.graphs_built() == 4;
	Check::record(
		&mut checks,
		"session keeps confirmed 3-function prefix after illegal target",
		prefix_ok,
		format!("state={state:?} confirmed={} graphs={}", session.confirmed().len(), session.graphs_built()),
	);
	let snap = session.snapshot();
	for _ in 0..3 {
		session.retry().unwrap();
	}
	Check::record(
		&mut checks,
		"retry reads cached prefix without reclassifying (graphs_built stays 4)",
		session.snapshot() == snap && session.graphs_built() == 4,
		format!("graphs={}", session.graphs_built()),
	);

	// Truncation at the last byte before the final function completes.
	let mut cut = ControlFlowSession::from_bytes(64, BASE_IP, &FIXTURE[..60], specs.clone());
	cut.process().unwrap();
	Check::record(
		&mut checks,
		"truncated stream preserves the same verified prefix",
		cut.confirmed().len() == 3
			&& matches!(cut.state(), SessionState::Blocked(iced_x86::control_flow::BlockReason::Truncated { .. }))
			&& cut.graphs_built() == 3,
		format!("confirmed={} state={:?}", cut.confirmed().len(), cut.state()),
	);
	cut.feed(&FIXTURE[60..]);
	cut.process().unwrap();
	Check::record(
		&mut checks,
		"extended retry classifies only the completed suffix and stays blocked on illegal target",
		cut.confirmed().len() == 3
			&& cut.graphs_built() == 4
			&& matches!(cut.state(), SessionState::Blocked(iced_x86::control_flow::BlockReason::IllegalTarget { .. })),
		format!("graphs={} state={:?}", cut.graphs_built(), cut.state()),
	);

	let passed = checks.iter().filter(|c| c.ok).count();
	let total = checks.len();
	println!("\nUID405 control-flow selftest: {passed}/{total} checks passed");
	if let Some(path) = json_path {
		write_json_report(path, &checks, &report);
	}
	if passed == total {
		println!("UID405 SELFTEST PASS");
		0
	} else {
		println!("UID405 SELFTEST FAIL");
		1
	}
}

fn write_json_report(path: &str, checks: &[Check], report: &iced_x86::control_flow::ControlFlowReport) {
	let ok = checks.iter().all(|c| c.ok);
	let checks_json = checks
		.iter()
		.map(|c| format!("{{\"name\":{},\"ok\":{},\"detail\":{}}}", json_escape(&c.name), c.ok, json_escape(&c.detail)))
		.collect::<Vec<_>>()
		.join(",");
	let combined =
		format!("{{\n  \"ok\": {ok},\n  \"checks\": [{checks_json}],\n  \"report\": {report}\n}}\n", report = report.to_json().trim_end(),);
	fs::write(path, combined).expect("write json report");
}

fn json_escape(s: &str) -> String {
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

fn finish(checks: Vec<Check>, json_path: Option<&str>) -> i32 {
	if let Some(path) = json_path {
		let ok = checks.iter().all(|c| c.ok);
		let body = format!(
			"{{\n  \"ok\": {ok},\n  \"checks\": [{checks_json}]\n}}\n",
			checks_json = checks
				.iter()
				.map(|c| format!("{{\"name\":{},\"ok\":{},\"detail\":{}}}", json_escape(&c.name), c.ok, json_escape(&c.detail)))
				.collect::<Vec<_>>()
				.join(",")
		);
		let _ = fs::write(path, body);
	}
	let passed = checks.iter().filter(|c| c.ok).count();
	println!("\nUID405 control-flow selftest: {passed}/{}. checks passed", checks.len());
	1
}

fn main() {
	let args: Vec<String> = env::args().skip(1).collect();
	let mut mode = "selftest".to_string();
	let mut json_path: Option<String> = None;
	let mut out_path: Option<String> = None;
	let mut i = 0;
	while i < args.len() {
		match args[i].as_str() {
			"selftest" | "--selftest" => mode = "selftest".into(),
			"report" => mode = "report".into(),
			"--json" => {
				i += 1;
				json_path = args.get(i).cloned();
			}
			"--out" => {
				i += 1;
				out_path = args.get(i).cloned();
			}
			other => {
				eprintln!("unknown argument: {other}");
				eprintln!("usage: control_flow_report [selftest|report] [--json PATH] [--out PATH]");
				exit(2);
			}
		}
		i += 1;
	}

	match mode.as_str() {
		"selftest" => exit(run_selftest(json_path.as_deref())),
		"report" => {
			let report = analyze_bytes(64, FIXTURE, BASE_IP, &specs()).expect("fixture must analyze");
			let text = report.to_json();
			if let Some(path) = out_path {
				fs::write(&path, text).expect("write report");
				println!("wrote report to {path}");
			} else {
				print!("{text}");
			}
			exit(0);
		}
		_ => exit(2),
	}
}
