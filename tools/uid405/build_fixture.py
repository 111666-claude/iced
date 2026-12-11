#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Deterministic generator for the UID405 control-flow report fixed binary.

The fixture is a single x86-64 image loaded at BASE_IP.  It contains exactly
the structures the loop-classification boundary must handle:

  f_loop       : straight setup, a conditional forward exit, and an
                 UNCONDITIONAL backward jmp (the real loop back-edge).
  f_forward    : a conditional forward je and an UNCONDITIONAL forward jmp
                 targeting the SAME join block (duplicate target).
  f_straight   : straight-line instructions ending in ret (return block only).
  f_cross_bad  : an UNCONDITIONAL near jmp whose target is f_straight, i.e. a
                 legal encoding but an ILLEGAL cross-function control target
                 for an intra-procedural block graph.

The script is a tiny label-aware encoder for the handful of instructions in
the fixture; it is not an oracle.  The independent block-graph oracle lives in
the Rust acceptance test (tests/uid405_control_flow.rs) and in the
control_flow_report example.

Stdlib only.  Run: python3 tools/uid405/build_fixture.py
"""
from __future__ import annotations

import json
from pathlib import Path

BASE_IP = 0x1000
HERE = Path(__file__).resolve().parent
SAMPLES = HERE / "samples"

# Item stream.  ("func", name) opens a function range at the current offset.
# ("label", name) marks an address.  ("bytes", "hex ...") emits raw bytes.
# ("jcc8", opcode_byte, label) / ("jmp8", opcode_byte, label): short branch.
# ("jmp32", opcode_byte, label): near branch with a signed rel32.
ITEMS: list[tuple] = [
    ("func", "f_loop"),
    ("bytes", "55"),                    # push rbp
    ("bytes", "48 89 E5"),             # mov rbp, rsp
    ("bytes", "B8 00 00 00 00"),       # mov eax, 0
    ("bytes", "B9 05 00 00 00"),       # mov ecx, 5
    ("label", "h_loop"),
    ("bytes", "83 C0 01"),              # add eax, 1
    ("bytes", "39 C8"),                 # cmp eax, ecx
    ("jcc8", "7D", "f0_exit"),          # jge f0_exit (conditional forward)
    ("jmp8", "EB", "h_loop"),           # jmp h_loop (UNCONDITIONAL BACK EDGE)
    ("label", "f0_exit"),
    ("bytes", "89 C8"),                 # mov eax, ecx
    ("bytes", "5D"),                    # pop rbp
    ("bytes", "C3"),                    # ret

    ("func", "f_forward"),
    ("bytes", "55"),                    # push rbp
    ("bytes", "B8 01 00 00 00"),        # mov eax, 1
    ("bytes", "83 F8 01"),             # cmp eax, 1
    ("jcc8", "74", "f1_join"),          # je f1_join
    ("bytes", "B8 02 00 00 00"),        # mov eax, 2
    ("jmp8", "EB", "f1_join"),          # jmp f1_join (unconditional FORWARD,
                                        # same target as the je above)
    ("label", "f1_join"),
    ("bytes", "83 C0 03"),              # add eax, 3
    ("bytes", "5D"),                    # pop rbp
    ("bytes", "C3"),                    # ret

    ("func", "f_straight"),
    ("bytes", "B8 34 12 00 00"),        # mov eax, 0x1234
    ("bytes", "01 C0"),                 # add eax, eax
    ("bytes", "90"),                    # nop
    ("bytes", "C3"),                    # ret

    ("func", "f_cross_bad"),
    ("bytes", "55"),                    # push rbp
    ("bytes", "48 89 E5"),             # mov rbp, rsp
    ("bytes", "B8 07 00 00 00"),       # mov eax, 7
    ("jmp32", "E9", "f_straight"),     # jmp near f_straight (ILLEGAL cross-fn)
    ("bytes", "90"),                    # nop (unreachable after the jmp)
    ("bytes", "5D"),                    # pop rbp
    ("bytes", "C3"),                    # ret
]


def encode() -> tuple[bytearray, dict[str, int], list[dict]]:
    # Pass 1: layout.
    offset = 0
    labels: dict[str, int] = {}
    func_starts: list[tuple[str, int]] = []
    sizes: list[int] = []
    for item in ITEMS:
        kind = item[0]
        if kind == "func":
            func_starts.append((item[1], offset))
            sizes.append(0)
        elif kind == "label":
            labels[item[1]] = offset
            sizes.append(0)
        elif kind == "bytes":
            n = len(bytes.fromhex(item[1]))
            sizes.append(n)
            offset += n
        elif kind in ("jcc8", "jmp8"):
            sizes.append(2)
            offset += 2
        elif kind == "jmp32":
            sizes.append(5)
            offset += 5
        else:
            raise ValueError(f"unknown item {item!r}")
    total = offset

    # Function ranges run from their directive to the next function start.
    functions: list[dict] = []
    for i, (name, start_off) in enumerate(func_starts):
        end_off = func_starts[i + 1][1] if i + 1 < len(func_starts) else total
        functions.append({
            "name": name,
            "start": BASE_IP + start_off,
            "end": BASE_IP + end_off,
            "startOffset": start_off,
            "endOffset": end_off,
        })

    # Pass 2: emit with relocations.  Branch targets may name either a label
    # or a function directive (the illegal cross-function jump targets the
    # start of f_straight).
    targets = dict(labels)
    targets.update({name: start_off for name, start_off in func_starts})
    out = bytearray()
    cursor = 0
    for item, size in zip(ITEMS, sizes):
        kind = item[0]
        if kind in ("func", "label"):
            continue
        if kind == "bytes":
            out.extend(bytes.fromhex(item[1]))
        elif kind in ("jcc8", "jmp8"):
            opcode = int(item[1], 16)
            target_off = targets[item[2]]
            rel = target_off - (cursor + 2)
            if not -128 <= rel <= 127:
                raise ValueError(f"short branch to {item[2]} out of range: {rel}")
            out.append(opcode)
            out.append(rel & 0xFF)
        elif kind == "jmp32":
            opcode = int(item[1], 16)
            target_off = targets[item[2]]
            rel = target_off - (cursor + 5)
            if not -(1 << 31) <= rel < (1 << 31):
                raise ValueError("rel32 out of range")
            out.append(opcode)
            out.extend((rel & 0xFFFFFFFF).to_bytes(4, "little", signed=False))
        cursor += size
    assert len(out) == total, (len(out), total)

    label_ips = {name: BASE_IP + off for name, off in labels.items()}
    return out, label_ips, functions


def main() -> int:
    SAMPLES.mkdir(parents=True, exist_ok=True)
    blob, labels, functions = encode()

    (SAMPLES / "control-flow-fixture.bin").write_bytes(blob)
    (SAMPLES / "control-flow-fixture.hex").write_text(
        "".join(f"{b:02X} " for b in blob).strip() + "\n", encoding="utf-8"
    )
    layout = {
        "baseIp": BASE_IP,
        "bitness": 64,
        "byteLength": len(blob),
        "functions": functions,
        "labels": labels,
        "sha256": __import__("hashlib").sha256(blob).hexdigest(),
    }
    (SAMPLES / "control-flow-layout.json").write_text(
        json.dumps(layout, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"wrote {len(blob)} bytes to {SAMPLES / 'control-flow-fixture.bin'}")
    for fn in functions:
        print(f"  {fn['name']:12s} 0x{fn['start']:04X}-0x{fn['end']:04X}")
    for name, ip in labels.items():
        print(f"  label {name:12s} 0x{ip:04X}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
