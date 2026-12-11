#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
uid401 acceptance driver for the bounded, resumable control-flow block scanner.

Runs the two core acceptance gates end-to-end against the C# implementation:

  Gate 1 (functional + compatibility):
    * fixed small binaries under tools/uid401/samples are regenerated deterministically;
    * an INDEPENDENT oracle (tools/uid401/oracle, using the published Iced 1.21 NuGet
      decoder with its own HashSet-leader reference partition) writes expected.manifest.json;
    * the scanner CLI `verify`s every block start/end, instruction count, terminator,
      branch endpoint and truncated flag against that manifest, plus whole-region decode
      equality with the unchanged Decoder API and branch-start alignment;
    * cancel/resume is exercised through the CLI JSON protocol in separate processes,
      including a boundary where a prefix branch targets a leader inside the suffix;
      rejoined prefix+suffix blocks must equal one uninterrupted scan.
    * the in-repo xUnit suite (TestUID401_*) is executed.

  Gate 2 (bounded runtime quality):
    * fixed deterministic 8 MiB high-density code is scanned;
    * scanner-owned block auxiliary capacity (leader bitmap) must be <= 2 MiB
      (measured exactly: 1 MiB for 8 MiB at one bit per byte).

Stdlib only. Exit code 0 iff every check passes.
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
CLI_PROJ = ROOT / "src/csharp/Intel/BlockScan.Cli/BlockScan.Cli.csproj"
CLI_DLL = ROOT / "src/csharp/Intel/BlockScan.Cli/bin/Debug/net10.0/blockscan.dll"
ORACLE_PROJ = ROOT / "tools/uid401/oracle/Oracle.csproj"
SAMPLES = ROOT / "tools/uid401/samples"
REPORT_PATH = ROOT / "tools/uid401/acceptance-report.json"
LIMIT = 2 * 1024 * 1024
BENCH_BYTES = 8 * 1024 * 1024

checks: list[dict] = []


def record(name: str, ok: bool, detail: str = "") -> bool:
    checks.append({"name": name, "ok": bool(ok), "detail": detail})
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))
    return ok


def run(cmd: list[str], *, cwd: Path = ROOT, timeout: int = 600, capture: bool = True) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd))
    return subprocess.run(
        cmd, cwd=str(cwd), timeout=timeout,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
        text=True, env=os.environ.copy(),
    )


def dotnet() -> str:
    dn = shutil.which("dotnet")
    if not dn:
        raise SystemExit("dotnet SDK not found on PATH")
    return dn


def cli_json(*args: str) -> dict:
    proc = run([dotnet(), str(CLI_DLL), *args], timeout=300)
    if proc.returncode != 0:
        raise RuntimeError(f"CLI failed ({proc.returncode}): {' '.join(args)}\n{proc.stdout[-4000:]}")
    return json.loads(proc.stdout)


def block_key(b: dict) -> tuple:
    return (
        b["region"], b["index"], b["start"], b["end"], b["instructionCount"],
        b["terminator"], b.get("branchKind"), b.get("branchTarget"),
        b.get("branchRegion"), b.get("branchOffset"), b["truncatedTail"],
    )


def main() -> int:
    started = time.time()
    dn = dotnet()
    all_ok = True

    # --- Build the scanner CLI (and the in-repo Iced library). ---
    p = run([dn, "build", str(CLI_PROJ), "-c", "Debug", "--nologo"], timeout=600)
    all_ok &= record("build BlockScan.Cli", p.returncode == 0, _tail(p.stdout))
    if p.returncode != 0:
        return finish(False, started)

    # --- Regenerate the fixed small fixtures deterministically. ---
    p = run([dn, str(CLI_DLL), "gen-samples", "--out-dir", str(SAMPLES)], timeout=120)
    all_ok &= record("generate fixed small samples", p.returncode == 0, _tail(p.stdout))

    manifest = SAMPLES / "input.manifest.json"
    expected = SAMPLES / "expected.manifest.json"

    # --- Build + run the independent oracle (published Iced 1.21, own reference partition). ---
    p = run([dn, "run", "--project", str(ORACLE_PROJ), "-c", "Debug", "--",
             "--manifest", str(manifest), "--out", str(expected)], timeout=600)
    all_ok &= record("independent oracle manifest", p.returncode == 0 and expected.exists(), _tail(p.stdout))
    if p.returncode != 0:
        return finish(False, started)
    oracle = json.loads(expected.read_text(encoding="utf-8"))
    all_ok &= record("oracle block count is 14", oracle["blocks"] and len(oracle["blocks"]) == 14,
                     f"count={len(oracle['blocks'])} generator={oracle.get('generator')}")

    # --- Gate 1a: verify scanner vs independent manifest + internal consistency. ---
    verify_out = SAMPLES / "verify.result.json"
    p = run([dn, str(CLI_DLL), "verify", "--manifest", str(manifest),
             "--expected", str(expected), "--out", str(verify_out)], timeout=300)
    v = json.loads(verify_out.read_text(encoding="utf-8"))
    all_ok &= record("verify exit code 0", p.returncode == 0, _tail(p.stdout))
    all_ok &= record("manifest block start/end/count/terminator/branches match",
                     v["status"] == "verified" and not v["mismatches"],
                     "; ".join(v["mismatches"][:5]))
    all_ok &= record("whole-region decode identical to Decoder API", v.get("decodeConsistent") is True)
    all_ok &= record("branch endpoints align with block starts", v.get("branchEndpointsConsistent") is True)

    # --- Gate 1b: cancel/resume through separate processes, multiple cancel points. ---
    full = cli_json("scan", "--manifest", str(manifest))
    all_ok &= record("full scan reports 14 blocks", full["blockCount"] == 14, f"count={full['blockCount']}")
    for cancel_at in (1, 4, 5, 8, 10, 13):
        prefix_path = SAMPLES / f".prefix-{cancel_at}.json"
        suffix_path = SAMPLES / f".suffix-{cancel_at}.json"
        p1 = run([dn, str(CLI_DLL), "scan", "--manifest", str(manifest),
                  "--cancel-after-blocks", str(cancel_at), "--out", str(prefix_path)], timeout=300)
        pref = json.loads(prefix_path.read_text(encoding="utf-8")) if prefix_path.exists() else {}
        cp = pref.get("checkpoint")
        p2 = run([dn, str(CLI_DLL), "scan", "--manifest", str(manifest),
                  "--resume", cp or "", "--out", str(suffix_path)], timeout=300)
        suff = json.loads(suffix_path.read_text(encoding="utf-8")) if suffix_path.exists() else {}
        joined = pref.get("blocks", []) + suff.get("blocks", [])
        same = [block_key(b) for b in joined] == [block_key(b) for b in full["blocks"]]
        ok = p1.returncode == 0 and p2.returncode == 0 and pref.get("status") == "canceled" and bool(cp) and same
        all_ok &= record(f"cancel/resume join after {cancel_at} blocks (cp={cp})", ok,
                          f"prefix={len(pref.get('blocks', []))} suffix={len(suff.get('blocks', []))} joined={len(joined)}")
        for tmp in (prefix_path, suffix_path):
            try: tmp.unlink()
            except OSError: pass

    cr = cli_json("scan", "--manifest", str(manifest), "--cancel-resume-check")
    all_ok &= record("in-process cancel/resume consistency check",
                      cr.get("resumeConsistent") is True and not cr.get("mismatches"),
                      "; ".join(cr.get("mismatches", [])[:3]))

    # --- In-repo xUnit gate suite (TestUID401_*). ---
    p = run([dn, "test", str(ROOT / "src/csharp/Intel/Iced.UnitTests/Iced.UnitTests.csproj"),
             "-c", "Debug", "--filter", "FullyQualifiedName~UID401", "--nologo"], timeout=900)
    tail = _tail(p.stdout)
    passed = "Passed!" in p.stdout or "Passed:" in p.stdout
    all_ok &= record("xUnit TestUID401 suite", p.returncode == 0 and passed, tail[-500:])

    # --- Gate 2: 8 MiB high-density bounded scan. ---
    bench_path = SAMPLES / "bench-8m.result.json"
    sample8m = SAMPLES / "high-density-8m.bin"
    p = run([dn, str(CLI_DLL), "bench", "--bytes", str(BENCH_BYTES),
             "--out", str(bench_path), "--write-sample", str(sample8m)], timeout=600)
    b = json.loads(bench_path.read_text(encoding="utf-8")) if bench_path.exists() else {}
    all_ok &= record("8MiB scan exit code 0", p.returncode == 0, _tail(p.stdout))
    aux = b.get("auxiliaryCapacityBytes", -1)
    all_ok &= record(f"block auxiliary capacity <= 2MiB (measured {aux} bytes)",
                     b.get("auxiliaryGatePass") is True and 0 <= aux <= LIMIT,
                     f"aux={aux} limit={LIMIT} blocks={b.get('blockCount')}")
    all_ok &= record("8MiB deterministic block/instruction counts",
                      b.get("countsMatchExpected") is True,
                      f"blocks={b.get('blockCount')} insn={b.get('instructionCount')} elapsed={b.get('elapsedMilliseconds')}ms")
    if sample8m.exists():
        all_ok &= record("fixed 8MiB workload artifact present", sample8m.stat().st_size == BENCH_BYTES,
                         f"size={sample8m.stat().st_size}")

    return finish(all_ok, started, extra={"bench": b, "oracleBlocks": len(oracle["blocks"])})


def finish(ok: bool, started: float, extra: dict | None = None) -> int:
    report = {
        "ok": ok,
        "elapsedSeconds": round(time.time() - started, 2),
        "limitBytes": LIMIT,
        "checks": checks,
        **(extra or {}),
    }
    REPORT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    passed = sum(1 for c in checks if c["ok"])
    print(f"\nuid401 acceptance: {passed}/{len(checks)} checks passed in {report['elapsedSeconds']}s")
    print(f"report: {REPORT_PATH}")
    return 0 if ok else 1


def _tail(text: str | None, n: int = 1200) -> str:
    if not text:
        return ""
    return text[-n:].strip()


if __name__ == "__main__":
    sys.exit(main())
