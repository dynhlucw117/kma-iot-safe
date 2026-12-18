#!/usr/bin/env python3
"""Gom và kiểm tra target-report.json (Phase 0 S1, docs/09 §2).

  target_report.py build    --guest-env F --btf F --config F --config-source S
                            --btf-funcs F --router-url U --router-code N
                            --expect-kernel R --fw-root P --git-rev G
                            --out REPORT --hooks-out HOOKS
  target_report.py validate REPORT        # exit 1 nếu có lỗi
  target_report.py check-btf DIR          # vmlinux.btf cục bộ khớp report? (build-bpf)

`build` chỉ dùng stdlib; `validate` cần jsonschema (.venv).
Các check được TÍNH LẠI từ dữ liệu khi validate, không tin trạng thái ghi sẵn.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "schemas" / "target-report.schema.json"

REQUIRED_CONFIG = [
    "CONFIG_BPF", "CONFIG_BPF_SYSCALL", "CONFIG_BPF_JIT", "CONFIG_BPF_LSM",
    "CONFIG_ARM64", "CONFIG_COMPAT", "CONFIG_SECURITY", "CONFIG_SECURITYFS",
    "CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS", "CONFIG_DEBUG_INFO_BTF",
    "CONFIG_FTRACE", "CONFIG_TRACEPOINTS", "CONFIG_BPF_EVENTS",
    "CONFIG_SECURITY_NETWORK", "CONFIG_BPF_LSM_TASK_STORAGE",
]
NOT_IN_KERNEL = {"CONFIG_BPF_LSM_TASK_STORAGE"}

REQUIRED_HOOKS = [
    "bprm_check_security", "file_open", "socket_connect", "socket_bind",
    "socket_listen", "socket_sendmsg", "mmap_file", "file_mprotect",
    "kernel_read_file", "kernel_load_data", "task_kill", "ptrace_access_check",
    "bpf", "task_alloc",
]
OPTIONAL_HOOKS = ["file_permission", "sb_mount", "sb_umount"]
BTF_SYMBOLS = [
    "bpf_task_storage_get", "bpf_inode_storage_get", "bpf_ringbuf_reserve",
    "bpf_iter_task",
]

EM_ARM, EM_AARCH64 = 40, 183
FUNC_RE = re.compile(r"^\[\d+\] FUNC '([^']+)'")


def parse_guest_env(text: str) -> dict[str, str]:
    env: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def decode_elf(hexstr: str) -> dict:
    """Giải mã ELF header (52 byte đầu) -> class/endian/machine/abi."""
    unknown = {"class": 0, "endian": "unknown", "machine": 0, "abi": "unknown"}
    try:
        b = bytes.fromhex(hexstr)
    except ValueError:
        return unknown
    if len(b) < 20 or b[:4] != b"\x7fELF":
        return unknown
    cls = {1: 32, 2: 64}.get(b[4], 0)
    endian = {1: "little", 2: "big"}.get(b[5], "unknown")
    order = "little" if endian == "little" else "big"
    machine = int.from_bytes(b[18:20], order)
    if machine == EM_AARCH64 and cls == 64:
        abi = "aarch64"
    elif machine == EM_ARM and cls == 32:
        if len(b) < 40:
            abi = "unknown"
        else:
            flags = int.from_bytes(b[36:40], order)
            abi = "arm-eabi" if (flags >> 24) else "arm-oabi"
    else:
        abi = "other"
    return {"class": cls, "endian": endian, "machine": machine, "abi": abi}


def instances(env: dict[str, str]) -> list[dict]:
    out = []
    for i in range(int(env.get("proc.count", "0") or 0)):
        p = f"proc.{i}."
        out.append({
            "pid_snapshot": int(env[p + "pid"]),
            "ppid": int(env.get(p + "ppid", "0") or 0),
            "comm": env.get(p + "comm", ""),
            "exe": env.get(p + "exe", ""),
            "root": env.get(p + "root", ""),
            "starttime": int(env.get(p + "starttime", "0") or 0),
            "boot_id": env.get("boot_id", ""),
            "cmdline": env.get(p + "cmdline", "").strip(),
            "exe_sha256": env.get(p + "exe_sha256", ""),
            "elf": decode_elf(env.get(p + "elf_hex", "")),
        })
    return out


def service_paths(fw_root: str) -> dict[str, str]:
    fw_root = fw_root.rstrip("/")
    return {"httpd": f"{fw_root}/bin/httpd"}


def classify(insts: list[dict], fw_root: str) -> dict[str, list]:
    """Gán service ID theo executable identity (đường exe thật), không theo comm.
    Ứng viên trùng tên (dhttpd, ...) vào `excluded` kèm lý do (AGENTS.md quy tắc 25/26)."""
    paths = service_paths(fw_root)
    svc: dict[str, list] = {**{sid: [] for sid in paths}, "excluded": []}
    for inst in insts:
        for sid, path in paths.items():
            if inst["exe"] == path:
                svc[sid].append(inst)
                break
        else:
            svc["excluded"].append({**inst, "reason":
                f"exe '{inst['exe']}' không khớp identity đã xác minh "
                f"({', '.join(paths.values())})"})
    return svc


def parse_config(text: str) -> dict[str, str]:
    vals: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"^(CONFIG_[A-Z0-9_]+)=(.*)$", line)
        if m:
            vals[m.group(1)] = m.group(2)
    req = {}
    for opt in REQUIRED_CONFIG:
        v = vals.get(opt)
        if v in ("y", "m"):
            req[opt] = v
        elif opt in NOT_IN_KERNEL:
            req[opt] = "not_in_kernel"
        else:
            req[opt] = "missing"
    return req


def btf_funcs(text: str) -> dict[str, str]:
    """{tên FUNC: dòng bpftool} từ output `bpftool btf dump file`."""
    out = {}
    for line in text.splitlines():
        m = FUNC_RE.match(line)
        if m:
            out[m.group(1)] = line.strip()
    return out


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_checks(r: dict) -> list[dict]:
    def chk(cid: str, ok: bool, detail: str, partial: bool = False) -> dict:
        status = "fail" if not ok else ("partial" if partial else "pass")
        return {"id": cid, "status": status, "detail": detail}

    exp = r["collector"]["expect_kernel"]
    k = r["kernel"]
    svcs = [i for sid, v in r["services"].items() if sid != "excluded" for i in v]
    abis = sorted({i["elf"]["abi"] for i in svcs})
    compat_ok = bool(svcs) and abis == ["arm-eabi"] and all(
        i["elf"]["endian"] == "little" for i in svcs)
    c1 = chk("AC-ENV-001",
             k["release"] == exp and k["machine"] == "aarch64" and compat_ok,
             f"release={k['release']} (cần {exp}), machine={k['machine']}, "
             f"ABI dịch vụ đang chạy={abis or 'không có'}")

    b = r["btf"]
    btf_ok = b["present"] and b["sha256"] != "" and b["sha256"] == b["guest_sha256"]
    c2 = chk("AC-ENV-002", btf_ok,
             f"present={b['present']}, sha host={b['sha256'][:12]} guest={b['guest_sha256'][:12]}")

    c3 = chk("AC-ENV-003", r["lsm"]["has_bpf"] and "bpf" in r["lsm"]["active"],
             f"lsm={','.join(r['lsm']['active']) or '(rỗng)'}")

    cfg = r["config"]["required"]
    bad_cfg = [o for o, v in cfg.items() if v == "missing"]
    bad_hooks = [h for h in REQUIRED_HOOKS if not r["lsm_hooks_btf"].get(h)]
    trace = r["tracing"]
    bad_trace = [e for e in ("raw_syscalls:sys_enter", "raw_syscalls:sys_exit")
                 if not trace.get(e)]
    syms = [s for s, ok in r["btf_symbols"].items() if ok]
    c4 = chk("AC-ENV-004", not (bad_cfg or bad_hooks or bad_trace),
             f"tĩnh: config thiếu={bad_cfg or '-'}, hook BTF thiếu={bad_hooks or '-'}, "
             f"raw_syscalls thiếu={bad_trace or '-'}, symbol={syms}; "
             f"load/attach + map type runtime: Phase 0 S4", partial=True)

    code = r["router_web"]["http_code"]
    nh = len(r["services"]["httpd"])
    c5 = chk("AC-ENV-005", nh >= 1 and 200 <= code < 400,
             f"httpd={nh} instance, router {r['router_web']['url']} -> {code}")

    c6 = chk("AC-HOST-006",
             b["source"] == "guest:/sys/kernel/btf/vmlinux" and btf_ok,
             f"BTF lấy từ {b['source']} qua scripts/guest.sh pull")
    return [c1, c2, c3, c4, c5, c6]


def build(a: argparse.Namespace) -> int:
    env = parse_guest_env(Path(a.guest_env).read_text())
    if env.get("collect.status") != "ok":
        print("guest-env không hoàn chỉnh (thiếu collect.status=ok)", file=sys.stderr)
        return 1
    btf_path, cfg_path = Path(a.btf), Path(a.config)
    funcs = btf_funcs(Path(a.btf_funcs).read_text())
    hooks = {h: f"bpf_lsm_{h}" in funcs for h in REQUIRED_HOOKS + OPTIONAL_HOOKS}
    mounted = [k.split(".", 1)[1] for k, v in env.items()
               if k.startswith("mount.") and v == "mounted"]

    report = {
        "report_version": 1,
        "collector": {
            "git_rev": a.git_rev,
            "collected_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "expect_kernel": a.expect_kernel,
            "firmware_root": a.fw_root,
            "mounted_by_collector": mounted,
        },
        "kernel": {
            "release": env.get("uname.r", ""), "machine": env.get("uname.m", ""),
            "version": env.get("uname.v", ""), "uname": env.get("uname.a", ""),
            "boot_id": env.get("boot_id", ""),
        },
        "btf": {
            "present": env.get("btf.present") == "1" and btf_path.is_file(),
            "file": btf_path.name,
            "sha256": sha256_file(btf_path) if btf_path.is_file() else "",
            "guest_sha256": env.get("btf.sha256", ""),
            "size": btf_path.stat().st_size if btf_path.is_file() else 0,
            "source": "guest:/sys/kernel/btf/vmlinux",
        },
        "config": {
            "source": a.config_source, "file": cfg_path.name,
            "sha256": sha256_file(cfg_path),
            "required": parse_config(cfg_path.read_text()),
        },
        "lsm": {
            "active": [x for x in env.get("lsm", "").split(",") if x],
            "has_bpf": "bpf" in env.get("lsm", "").split(","),
        },
        "tracing": {k.split(".", 1)[1]: v == "1"
                    for k, v in env.items() if k.startswith("tracing.")},
        "bpffs": {"mounted": env.get("bpffs.mounted") == "1"},
        "sysctl": {k.split(".", 1)[1]: v
                   for k, v in env.items() if k.startswith("sysctl.")},
        "lsm_hooks_btf": hooks,
        "btf_symbols": {s: s in funcs for s in BTF_SYMBOLS},
        "services": classify(instances(env), a.fw_root),
        "router_web": {"url": a.router_url, "http_code": int(a.router_code or 0)},
    }
    if a.config_source == "guest:/proc/config.gz" and \
            env.get("config_gz.sha256") != report["config"]["sha256"]:
        print("kernel.config kéo về lệch sha với /proc/config.gz trong guest", file=sys.stderr)
        return 1
    report["checks"] = compute_checks(report)

    Path(a.out).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    lines = [f"# bpf_lsm_* trong BTF guest ({report['btf']['sha256']})"]
    for h in REQUIRED_HOOKS + OPTIONAL_HOOKS:
        tag = "required" if h in REQUIRED_HOOKS else "optional"
        name = f"bpf_lsm_{h}"
        lines.append(f"{'present' if name in funcs else 'MISSING'}\t{tag}\t{name}\t{funcs.get(name, '')}")
    for s in BTF_SYMBOLS:
        lines.append(f"{'present' if s in funcs else 'MISSING'}\tsymbol\t{s}\t{funcs.get(s, '')}")
    Path(a.hooks_out).write_text("\n".join(lines) + "\n")
    return 0


def validate(report: dict, report_dir: Path | None = None) -> list[str]:
    """Trả về danh sách lỗi; rỗng = hợp lệ."""
    import jsonschema

    v = jsonschema.Draft202012Validator(json.loads(SCHEMA.read_text()))
    errs = [f"schema: {'/'.join(map(str, e.path)) or '(gốc)'}: {e.message}"
            for e in v.iter_errors(report)]
    if errs:
        return errs

    paths = service_paths(report["collector"]["firmware_root"])
    for sid in paths:
        for inst in report["services"][sid]:
            if inst["exe"] != paths[sid]:
                errs.append(f"services.{sid}: exe '{inst['exe']}' không phải {paths[sid]}")

    if report_dir is not None:
        for key in ("btf", "config"):
            f = report_dir / report[key]["file"]
            if not f.is_file():
                if key != "btf":
                    errs.append(f"{key}: thiếu file {f}")
            elif sha256_file(f) != report[key]["sha256"]:
                errs.append(f"{key}: sha256 file {f.name} lệch với report")

    fresh = compute_checks(report)
    for c in fresh:
        if c["status"] == "fail":
            errs.append(f"{c['id']} fail: {c['detail']}")
    if [(c["id"], c["status"]) for c in fresh] != \
            [(c["id"], c["status"]) for c in report["checks"]]:
        errs.append("checks: trạng thái ghi trong report không khớp kết quả tính lại")
    return errs


def check_btf(report_dir: Path) -> list[str]:
    """vmlinux.btf cục bộ phải đúng BTF guest đã ghi trong target-report.json; rỗng = dùng được."""
    rp = report_dir / "target-report.json"
    if not rp.is_file():
        return [f"thiếu {rp}"]
    want = json.loads(rp.read_text())["btf"]
    f = report_dir / want["file"]
    if not f.is_file():
        return [f"thiếu {f} (không commit vào git, phải thu từ guest)"]
    got = sha256_file(f)
    if got != want["sha256"]:
        return [f"sha256 {f.name} {got[:12]}… lệch với report {want['sha256'][:12]}…"]
    return []


def print_table(report: dict) -> None:
    for c in compute_checks(report):
        print(f"  {c['status'].upper():8} {c['id']:12} {c['detail']}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    for opt in ("guest-env", "btf", "config", "config-source", "btf-funcs",
                "router-url", "router-code", "expect-kernel", "fw-root",
                "git-rev", "out", "hooks-out"):
        b.add_argument(f"--{opt}", required=True)
    vp = sub.add_parser("validate")
    vp.add_argument("report")
    cp = sub.add_parser("check-btf")
    cp.add_argument("dir")
    a = ap.parse_args(argv)

    if a.cmd == "build":
        return build(a)
    if a.cmd == "check-btf":
        errs = check_btf(Path(a.dir))
        for e in errs:
            print(e)
        return 1 if errs else 0
    path = Path(a.report)
    report = json.loads(path.read_text())
    errs = validate(report, path.parent)
    if not any(e.startswith("schema:") for e in errs):
        print_table(report)
    for e in errs:
        print(f"  FAIL     {e}", file=sys.stderr)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
