#!/usr/bin/env python3
"""Hoàn thiện và kiểm tra capabilities.json (Phase 0 S4, AC-ENV-004, docs/02 §6).

  capabilities.py finalize RAW --report target-report.json --out F   # exit 1 nếu có lỗi
  capabilities.py validate F [--report target-report.json]           # exit 1 nếu có lỗi
  capabilities.py diff NEW --against OLD                             # exit 1 nếu khác năng lực
  capabilities.py promote [SRC] [--to DEST] [--report R]             # make capabilities

RAW là output JSON của `kis_agent probe`. finalize đối chiếu với target-report.json
(release, bản build kernel, BTF), gắn capability cho từng hook, suy ra `operations` và
tính AC-ENV-004. validate TÍNH LẠI mọi thứ từ dữ liệu, không tin trạng thái ghi sẵn.
target-report.json giữ AC-ENV-004 ở mức tĩnh (partial); kết luận runtime nằm ở đây.

Test target chỉ ghi build/evidence/capabilities.json và `diff` phần năng lực (hooks,
fired, features, operations, checks) với bản đã commit, bỏ qua trường thay đổi mỗi lần
chạy (generated_at, boot_id, pid, elapsed, hits, detail...). Cập nhật bản commit là
việc chủ động: `promote` (SRC mặc định build/evidence/capabilities.json, DEST mặc định
target/<kernel.release>/capabilities.json) validate SRC trước, lỗi thì không ghi DEST.
"""
from __future__ import annotations

import argparse
import copy
import datetime as _dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from target_report import REQUIRED_HOOKS  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "schemas" / "capabilities.schema.json"

DEFERRED = {"kernel_read_file", "kernel_load_data"}
FEATURES = ["ringbuf", "task_storage", "inode_storage", "iter_task", "raw_tp"]

OPERATIONS: dict[str, list[str]] = {
    "process.exec": ["bprm_check_security"],
    "file.open": ["file_open"],
    "file.read": ["file_open"],
    "file.write": ["file_open"],
    "network.connect": ["socket_connect"],
    "network.bind": ["socket_bind"],
    "network.listen": ["socket_listen"],
    "network.sendmsg": ["socket_sendmsg"],
    "memory.executable": ["mmap_file", "file_mprotect"],
    "kernel.module_load": ["kernel_read_file", "kernel_load_data"],
    "process.signal": ["task_kill"],
    "process.ptrace": ["ptrace_access_check"],
    "bpf.access": ["bpf"],
    "lineage.task_alloc": ["task_alloc"],
    "kernel.module_unload": [],
}


def hook_ok(h: dict) -> bool:
    """Hook đạt cho AC-ENV-004: attach được và đã bắn (hoặc deferred_phase4 hợp lệ)."""
    if not h.get("attach_ok"):
        return False
    if h["hook"] in DEFERRED:
        return h.get("fired") in (True, "deferred_phase4")
    return h.get("fired") is True


def compute_operations(hooks: list[dict]) -> dict:
    by = {h["hook"]: h for h in hooks}
    ops = {}
    for op, names in OPERATIONS.items():
        if not names:
            ops[op] = {"hooks": [], "capability": "audit_only", "trigger_verified": False,
                       "reason": "không có hook LSM phù hợp (docs/03 §3)"}
            continue
        missing = [n for n in names if not by.get(n, {}).get("attach_ok")]
        entry = {"hooks": names, "capability": "audit_only" if missing else "lsm",
                 "trigger_verified": all(by.get(n, {}).get("fired") is True for n in names)}
        if missing:
            entry["reason"] = f"hook không attach được: {', '.join(missing)}"
        elif not entry["trigger_verified"]:
            pend = [n for n in names if by[n].get("fired") != True]  # noqa: E712
            entry["reason"] = f"đã attach; chưa kích hoạt thật: {', '.join(pend)} (Phase 4)"
        ops[op] = entry
    return ops


def compute_checks(caps: dict) -> list[dict]:
    hooks = caps["hooks"]
    names = [h["hook"] for h in hooks]
    attached = [h for h in hooks if h.get("attach_ok")]
    fired = [h for h in hooks if h.get("fired") is True]
    deferred = [h["hook"] for h in hooks if h.get("fired") == "deferred_phase4"]
    bad_hooks = [h["hook"] for h in hooks if not hook_ok(h)]
    missing = [n for n in REQUIRED_HOOKS if n not in names]
    bad_feat = [f for f in FEATURES if not caps["features"].get(f, {}).get("ok")]
    ok = not (bad_hooks or missing or bad_feat)
    detail = (f"{len(attached)}/{len(REQUIRED_HOOKS)} hook attach, {len(fired)} bắn thật, "
              f"deferred_phase4: {', '.join(deferred) or '-'}; "
              f"tính năng {len(FEATURES) - len(bad_feat)}/{len(FEATURES)}")
    if not ok:
        detail += (f"; lỗi hook: {', '.join(bad_hooks + missing) or '-'}"
                   f"; lỗi tính năng: {', '.join(bad_feat) or '-'}")
    return [{"id": "AC-ENV-004", "status": "pass" if ok else "fail", "detail": detail}]


def report_mismatch(caps_kernel: dict, btf_sha: str, report: dict) -> list[str]:
    errs = []
    if caps_kernel["release"] != report["kernel"]["release"]:
        errs.append(f"kernel.release {caps_kernel['release']} khác report {report['kernel']['release']}")
    if caps_kernel["version"] != report["kernel"]["version"]:
        errs.append(f"kernel.version '{caps_kernel['version']}' khác bản build trong report "
                    f"'{report['kernel']['version']}' — chạy lại collect-target.sh")
    if btf_sha != report["btf"]["sha256"]:
        errs.append("agent.btf_sha256 khác BTF trong report — build lại")
    return errs


def finalize(raw: dict, report: dict) -> tuple[dict, list[str]]:
    errs = report_mismatch(raw["kernel"], raw["agent"]["btf_sha256"], report)
    caps = {
        "capabilities_version": 1,
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "kernel": raw["kernel"],
        "agent": {**raw["agent"], "elapsed_ms": raw["elapsed_ms"],
                  "load_mode": {"hooks": raw["hooks_load"], "features": raw["features_load"]}},
        "report_ref": {"release": report["kernel"]["release"],
                       "version": report["kernel"]["version"],
                       "boot_id": report["kernel"]["boot_id"],
                       "btf_sha256": report["btf"]["sha256"]},
        "hooks": [{**h, "capability": "lsm" if h.get("attach_ok") else "audit_only"}
                  for h in raw["hooks"]],
        "features": raw["features"],
    }
    caps["operations"] = compute_operations(caps["hooks"])
    caps["checks"] = compute_checks(caps)
    return caps, errs


def validate(caps: dict, report: dict | None = None) -> list[str]:
    """Lỗi của capabilities; rỗng = hợp lệ VÀ AC-ENV-004 pass."""
    import jsonschema

    v = jsonschema.Draft202012Validator(json.loads(SCHEMA.read_text()))
    errs = [f"schema: {'/'.join(map(str, e.path)) or '(gốc)'}: {e.message}"
            for e in v.iter_errors(caps)]
    if errs:
        return errs

    names = [h["hook"] for h in caps["hooks"]]
    if sorted(names) != sorted(REQUIRED_HOOKS) or len(set(names)) != len(names):
        errs.append(f"hooks: phải đúng {len(REQUIRED_HOOKS)} hook bắt buộc, mỗi hook một lần")
    for h in caps["hooks"]:
        want = "lsm" if h["attach_ok"] else "audit_only"
        if h["capability"] != want:
            errs.append(f"hooks.{h['hook']}: capability {h['capability']} không khớp attach_ok")
        if h["attach_ok"] and "fired" not in h:
            errs.append(f"hooks.{h['hook']}: attach_ok nhưng thiếu fired")
        if h.get("fired") == "deferred_phase4" and h["hook"] not in DEFERRED:
            errs.append(f"hooks.{h['hook']}: deferred_phase4 chỉ dành cho {', '.join(sorted(DEFERRED))}")
    if caps["operations"] != compute_operations(caps["hooks"]):
        errs.append("operations: không khớp kết quả suy ra từ hooks")
    fresh = compute_checks(caps)
    for c in fresh:
        if c["status"] == "fail":
            errs.append(f"{c['id']} fail: {c['detail']}")
    if [(c["id"], c["status"]) for c in fresh] != [(c["id"], c["status"]) for c in caps["checks"]]:
        errs.append("checks: trạng thái ghi trong file không khớp kết quả tính lại")
    if report is not None:
        errs += report_mismatch(caps["kernel"], caps["agent"]["btf_sha256"], report)
        if caps["report_ref"]["btf_sha256"] != report["btf"]["sha256"]:
            errs.append("report_ref: BTF khác target-report.json hiện tại")
    return errs


def capability_view(caps: dict) -> dict:
    """Phần năng lực của capabilities.json; bỏ mọi trường thay đổi giữa các lần chạy."""
    return {
        "hooks": {h["hook"]: {k: h.get(k) for k in ("attach_ok", "fired", "capability")}
                  for h in caps["hooks"]},
        "features": {f: v.get("ok") for f, v in caps["features"].items()},
        "operations": caps["operations"],
        "checks": {c["id"]: c["status"] for c in caps["checks"]},
    }


def _diff(path: str, new, old, out: list[str]) -> None:
    if isinstance(new, dict) and isinstance(old, dict):
        for k in sorted(new.keys() | old.keys()):
            p = f"{path}.{k}"
            if k not in old:
                out.append(f"{p}: thừa (không có trong bản commit)")
            elif k not in new:
                out.append(f"{p}: thiếu (có trong bản commit)")
            else:
                _diff(p, new[k], old[k], out)
    elif new != old:
        out.append(f"{path}: {old!r} -> {new!r}")


def capability_diff(new: dict, old: dict) -> list[str]:
    """Khác biệt năng lực new so với old (bản commit); rỗng = cùng năng lực."""
    out: list[str] = []
    a, b = capability_view(new), capability_view(old)
    for sec in a:
        _diff(sec, a[sec], b[sec], out)
    return out


def promote(src: Path, dest: Path | None, report_path: Path | None) -> int:
    caps = json.loads(src.read_text())
    tdir = ROOT / "target" / caps["kernel"]["release"]
    dest = dest or tdir / "capabilities.json"
    report_path = report_path or tdir / "target-report.json"
    errs = validate(caps, json.loads(report_path.read_text()))
    if errs:
        for e in errs:
            print(f"  FAIL  {e}", file=sys.stderr)
        print(f"không promote: {src} không hợp lệ, giữ nguyên {dest}", file=sys.stderr)
        return 1
    if dest.is_file():
        diff = capability_diff(caps, json.loads(dest.read_text()))
        for d in diff:
            print(f"  ĐỔI  {d}")
        print(f"năng lực {'đổi ' + str(len(diff)) + ' mục' if diff else 'không đổi'}; "
              f"ghi {dest}")
    else:
        print(f"tạo mới {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(src.read_text())
    return 0


def print_table(caps: dict) -> None:
    for h in caps["hooks"]:
        print(f"  {'PASS' if hook_ok(h) else 'FAIL':5} {h['hook']:20} attach={h['attach_ok']!s:5} "
              f"fired={h.get('fired', '-')!s:16} {h.get('trigger', h.get('stage', ''))}")
    for f in FEATURES:
        ft = caps["features"].get(f, {})
        print(f"  {'PASS' if ft.get('ok') else 'FAIL':5} {f:20} {ft.get('detail', 'thiếu')}")
    for c in caps["checks"]:
        print(f"  {c['status'].upper():5} {c['id']:20} {c['detail']}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("finalize")
    f.add_argument("raw")
    f.add_argument("--report", required=True)
    f.add_argument("--out", required=True)
    v = sub.add_parser("validate")
    v.add_argument("caps")
    v.add_argument("--report")
    d = sub.add_parser("diff")
    d.add_argument("new")
    d.add_argument("--against", required=True)
    p = sub.add_parser("promote")
    p.add_argument("src", nargs="?", default=str(ROOT / "build" / "evidence" / "capabilities.json"))
    p.add_argument("--to")
    p.add_argument("--report")
    a = ap.parse_args(argv)

    if a.cmd == "promote":
        return promote(Path(a.src), Path(a.to) if a.to else None,
                       Path(a.report) if a.report else None)
    if a.cmd == "diff":
        diff = capability_diff(json.loads(Path(a.new).read_text()),
                               json.loads(Path(a.against).read_text()))
        for line in diff:
            print(f"  FAIL  {line}", file=sys.stderr)
        return 1 if diff else 0
    if a.cmd == "finalize":
        report = json.loads(Path(a.report).read_text())
        caps, errs = finalize(json.loads(Path(a.raw).read_text()), report)
        Path(a.out).write_text(json.dumps(caps, indent=2, ensure_ascii=False) + "\n")
        errs += validate(caps, report)
        print_table(caps)
    else:
        caps = json.loads(Path(a.caps).read_text())
        report = json.loads(Path(a.report).read_text()) if a.report else None
        errs = validate(caps, report)
        if not any(e.startswith("schema:") for e in errs):
            print_table(caps)
    for e in errs:
        print(f"  FAIL  {e}", file=sys.stderr)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
