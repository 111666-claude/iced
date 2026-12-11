#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
UID405 acceptance driver for the graph-based control-flow report.

Runs both core gates end to end using only the Rust implementation in
src/rust/iced-x86:

  Gate 1 (functional + compatibility):
    * tools/uid405/build_fixture.py deterministically regenerates the fixed
      76-byte multi-function binary (loop back edge, forward jumps, duplicate
      target, illegal cross-function target, return blocks);
    * `cargo test --test uid405_control_flow` runs the production classifier
      against an independent reachability-based block-graph oracle plus a
      hand-written canonical manifest (exact block spans, edge classes and
      counters), adjacent empty/straight/return/self-loop/forward cases and
      the unchanged Decoder instruction count;
    * the `control_flow_report` example `selftest` prints 12 manifest/lifecycle
      checks and writes samples/selftest.result.json.

  Gate 2 (state lifecycle):
    * the same Rust suite exhaustively feeds every truncation cut 0..=76 and
      verifies the confirmed prefix is byte-identical to the canonical graph,
      retry snapshots are stable and graph-build counters do not move;
    * chunked one-byte / 7-byte feeds and a truncate-then-extend resume are
      covered; the CLI selftest repeats the illegal-suffix retry check.

Stdlib only. Exit code 0 iff every stage and every check passes.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CRATE_MANIFEST = ROOT / "src/rust/iced-x86/Cargo.toml"
BUILDER = ROOT / "tools/uid405/build_fixture.py"
SAMPLES = ROOT / "tools/uid405/samples"
SELFTEST_JSON = SAMPLES / "selftest.result.json"
REPORT_PATH = ROOT / "tools/uid405/acceptance-report.json"

checks: list[dict] = []


def record(name: str, ok: bool, detail: str = "") -> bool:
    checks.append({"name": name, "ok": bool(ok), "detail": detail[:1200]})
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""), flush=True)
    return ok


def tail(text: str | None, n: int = 1600) -> str:
    return (text or "")[-n:].strip()


def find_cargo() -> str:
    cargo = shutil.which("cargo")
    if cargo:
        return cargo
    for candidate in (Path.home() / ".cargo/bin/cargo", Path("/usr/bin/cargo"), Path("/usr/local/bin/cargo")):
        if candidate.exists():
            return str(candidate)
    raise SystemExit("cargo not found on PATH or in ~/.cargo/bin")


def run(cmd: list[str], timeout: int = 900) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(
        cmd,
        cwd=str(ROOT),
        timeout=timeout,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=os.environ.copy(),
    )


def finish(ok: bool, started: float, extra: dict | None = None) -> int:
    passed = sum(1 for c in checks if c["ok"])
    report = {
        "uid": 405,
        "ok": ok,
        "passed": passed,
        "total": len(checks),
        "elapsedSeconds": round(time.time() - started, 2),
        "checks": checks,
        **(extra or {}),
    }
    REPORT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\nuid405 acceptance: {passed}/{len(checks)} checks passed in {report['elapsedSeconds']}s")
    print(f"report: {REPORT_PATH}")
    return 0 if ok and passed == len(checks) else 1


def main() -> int:
    started = time.time()
    all_ok = True
    cargo = find_cargo()

    # 0) Regenerate the fixed fixture deterministically and verify its hash.
    p = run([sys.executable, "-I", str(BUILDER)], timeout=120)
    all_ok &= record("fixture generator runs", p.returncode == 0, tail(p.stdout))
    layout_path = SAMPLES / "control-flow-layout.json"
    if p.returncode == 0 and layout_path.exists():
        layout = json.loads(layout_path.read_text(encoding="utf-8"))
        blob = (SAMPLES / "control-flow-fixture.bin").read_bytes()
        import hashlib

        sha = hashlib.sha256(blob).hexdigest()
        all_ok &= record(
            "fixture bytes match layout manifest (76 bytes, sha256)",
            len(blob) == layout["byteLength"] == 76 and sha == layout["sha256"],
            f"len={len(blob)} sha={sha[:16]}...",
        )
    else:
        all_ok = False

    # 1) Gate 1 + Gate 2: the Rust acceptance suite (oracle + lifecycle matrix).
    p = run(
        [cargo, "test", "--manifest-path", str(CRATE_MANIFEST), "--test", "uid405_control_flow", "--", "--test-threads=1"],
        timeout=1800,
    )
    out = p.stdout or ""
    test_ok = p.returncode == 0 and "test result: ok." in out and "9 passed" in out
    all_ok &= record(
        "cargo test uid405_control_flow (9 oracle/canonical/lifecycle tests)",
        test_ok,
        tail(out, 2400) if not test_ok else "9/9 passed",
    )

    # 2) The standalone CLI selftest (same manifest + lifecycle through public API).
    if SELFTEST_JSON.exists():
        SELFTEST_JSON.unlink()
    p = run(
        [
            cargo,
            "run",
            "--manifest-path",
            str(CRATE_MANIFEST),
            "--example",
            "control_flow_report",
            "--",
            "selftest",
            "--json",
            str(SELFTEST_JSON),
        ],
        timeout=1800,
    )
    cli_ok = p.returncode == 0 and "UID405 SELFTEST PASS" in (p.stdout or "")
    all_ok &= record("control_flow_report example selftest (12 checks)", cli_ok, tail(p.stdout, 2000))

    cli_summary: dict | None = None
    if SELFTEST_JSON.exists():
        try:
            cli_doc = json.loads(SELFTEST_JSON.read_text(encoding="utf-8"))
            cli_checks = cli_doc.get("checks", [])
            cli_summary = cli_doc.get("report", {}).get("summary")
            all_ok &= record(
                "selftest.result.json is valid and all checks ok",
                cli_doc.get("ok") is True and len(cli_checks) == 12 and all(c["ok"] for c in cli_checks),
                f"checks={len(cli_checks)} summary={cli_summary}",
            )
            if cli_summary:
                expected = {
                    "functionCount": 4,
                    "blockCount": 10,
                    "instructionCount": 31,
                    "loopCount": 1,
                    "loopBackEdgeCount": 1,
                    "forwardJumpCount": 3,
                    "unconditionalForwardJumpCount": 1,
                    "crossFunctionCount": 1,
                    "returnBlockCount": 4,
                    "duplicateTargetCount": 1,
                }
                all_ok &= record("JSON report summary equals canonical manifest", cli_summary == expected, json.dumps(cli_summary, ensure_ascii=False))
        except json.JSONDecodeError as e:
            all_ok &= record("selftest.result.json parses", False, str(e))

    return finish(all_ok, started, extra={"cliSummary": cli_summary})


if __name__ == "__main__":
    sys.exit(main())
