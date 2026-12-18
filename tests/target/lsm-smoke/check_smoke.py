#!/usr/bin/env python3
"""Kiểm output JSON của kis_lsm_smoke cho một ABI (Phase 0 S3).

  check_smoke.py --abi aarch64|arm-eabi < output    # exit 1 nếu có ô FAIL

Không tin cờ "pass" của loader: tính lại từng điều kiện. Ô có event phải báo đúng ABI
của caller (helper của ô) — ô arm-eabi mà event báo aarch64 là FAIL.
"""
from __future__ import annotations

import argparse
import json
import sys

RULE_ID = "S3-SMOKE-EXEC"
POLICY_VERSION = 1
DENIED_EXIT = 42
EPERM = 1

# case -> (exit mong đợi, số event, decision, hook_ret)
EXPECT = {
    "baseline": (0, 0, None, None),
    "audit": (0, 1, "would_deny", 0),
    "deny": (DENIED_EXIT, 1, "deny", -EPERM),
    "neg_unarmed": (0, 0, None, None),
    "neg_system_binary": (0, 0, None, None),
}


def parse(text: str) -> list[dict]:
    """Chỉ lấy dòng JSON (helper/target in dòng thường xen kẽ)."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            out.append(json.loads(line))
    return out


def check(records: list[dict], abi: str) -> tuple[list[dict], list[str]]:
    """Trả (các ô đã kiểm, lỗi). Mỗi ô: {case, exit, events, abi_event, decision, hook_ret, ok}."""
    errs: list[str] = []
    cases = {r["case"]: r for r in records if "case" in r}
    summary = next((r for r in records if "summary" in r), None)
    rows = []
    for name, (want_exit, want_n, want_dec, want_ret) in EXPECT.items():
        r = cases.get(name)
        if r is None:
            errs.append(f"{abi}/{name}: thiếu kết quả")
            continue
        e = r.get("event") or {}
        bad = []
        if r.get("abi") != abi:
            bad.append(f"abi ô {r.get('abi')}")
        if r.get("exit") != want_exit:
            bad.append(f"exit {r.get('exit')} != {want_exit}")
        if r.get("events") != want_n:
            bad.append(f"events {r.get('events')} != {want_n}")
        if r.get("invalid_events"):
            bad.append(f"invalid_events {r.get('invalid_events')}")
        if want_n:
            if e.get("abi") != abi:
                bad.append(f"event abi {e.get('abi')} != {abi} (ABI caller tại bprm_check)")
            if e.get("decision") != want_dec:
                bad.append(f"decision {e.get('decision')} != {want_dec}")
            if e.get("hook_ret") != want_ret:
                bad.append(f"hook_ret {e.get('hook_ret')} != {want_ret}")
            if e.get("previous_ret") != 0:
                bad.append(f"previous_ret {e.get('previous_ret')}")
            if e.get("rule_id") != RULE_ID or e.get("policy_version") != POLICY_VERSION:
                bad.append("thiếu rule_id/policy_version")
        errs += [f"{abi}/{name}: {b}" for b in bad]
        rows.append({"case": name, "exit": r.get("exit"), "events": r.get("events"),
                     "abi_event": e.get("abi"), "decision": e.get("decision"),
                     "hook_ret": e.get("hook_ret"), "ok": not bad})
    if summary is None:
        errs.append(f"{abi}: thiếu summary")
    else:
        if summary.get("abi") != abi or summary.get("stage") != "done":
            errs.append(f"{abi}: loader dừng ở '{summary.get('stage')}' (error {summary.get('error')})")
        if summary.get("lost_events") != 0:
            errs.append(f"{abi}: lost_events {summary.get('lost_events')}")
    return rows, errs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--abi", required=True, choices=["aarch64", "arm-eabi"])
    a = ap.parse_args(argv)
    try:
        records = parse(sys.stdin.read())
    except json.JSONDecodeError as ex:
        print(f"  FAIL  {a.abi}: output JSON hỏng: {ex}")
        return 1
    rows, errs = check(records, a.abi)
    for r in rows:
        ev = f"abi={r['abi_event']} {r['decision']} hook_ret={r['hook_ret']}" if r["events"] else "-"
        print(f"  {'PASS' if r['ok'] else 'FAIL'}  {a.abi:8} {r['case']:17} exit={r['exit']} "
              f"events={r['events']} {ev}")
    for e in errs:
        print(f"  FAIL  {e}")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
