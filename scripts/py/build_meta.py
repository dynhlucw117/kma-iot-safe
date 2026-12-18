#!/usr/bin/env python3
"""Ghi và kiểm tra build/metadata.json (Phase 0 S2, FR-DEV-004).

  build_meta.py write --out F --git-rev G --kernel-release R --btf F --btf-source S
                      --report REPORT --deps DIR --clang C --cc-a64 C --cc-a32 C
                      --bpftool B [--pahole P] --artifact KIND:PATH ...
  build_meta.py check METADATA [--report REPORT --stamp STAMP]   # exit 1 nếu có lỗi

Kiểu artifact được xác nhận bằng output `file -b` (helper/agent phải "statically linked").
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from target_report import sha256_file  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "schemas" / "build-metadata.schema.json"

FILE_EXPECT = {
    "agent": ["ELF 64-bit LSB", "ARM aarch64", "statically linked"],
    "helper64": ["ELF 64-bit LSB", "ARM aarch64", "statically linked"],
    "test_loader": ["ELF 64-bit LSB", "ARM aarch64", "statically linked"],
    "helper32": ["ELF 32-bit LSB", "ARM, EABI5", "statically linked"],
    "bpf": ["ELF 64-bit LSB relocatable", "eBPF"],
}
DEPS_LIBS = ("libbpf.a", "libelf.a", "libz.a")


def check_file_desc(kind: str, desc: str) -> list[str]:
    if kind not in FILE_EXPECT:
        return [f"loại artifact lạ '{kind}'"]
    return [f"{kind}: thiếu '{need}' trong `file`: {desc}"
            for need in FILE_EXPECT[kind] if need not in desc]


def file_desc(path: Path) -> str:
    return subprocess.run(["file", "-b", str(path)], check=True,
                          capture_output=True, text=True).stdout.strip()


def tool_version(cmd: list[str]) -> str:
    out = subprocess.run(cmd, check=True, capture_output=True, text=True)
    lines = (out.stdout or out.stderr).strip().splitlines()
    if not lines:
        raise RuntimeError(f"không đọc được version: {' '.join(cmd)}")
    return lines[0].strip()


def libbpf_version(deps: Path) -> str:
    pc = (deps / "lib" / "pkgconfig" / "libbpf.pc").read_text()
    m = re.search(r"^Version:\s*(\S+)", pc, re.M)
    if not m:
        raise RuntimeError("libbpf.pc không có Version:")
    return m.group(1)


def rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path)


def write(a: argparse.Namespace) -> int:
    deps = Path(a.deps)
    report = json.loads(Path(a.report).read_text())
    artifacts = []
    for spec in a.artifact:
        kind, _, p = spec.partition(":")
        path = Path(p)
        artifacts.append({"path": rel(path), "kind": kind,
                          "sha256": sha256_file(path), "file": file_desc(path)})
    meta = {
        "metadata_version": 1,
        "built_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "git_rev": a.git_rev,
        "kernel_release": a.kernel_release,
        "btf": {"sha256": sha256_file(Path(a.btf)), "source": a.btf_source,
                "report_sha256": report["btf"]["sha256"]},
        "toolchain": {
            "clang": tool_version([a.clang, "--version"]),
            "gcc_aarch64": tool_version([a.cc_a64, "--version"]),
            "gcc_arm32": tool_version([a.cc_a32, "--version"]),
            "pahole": tool_version([a.pahole, "--version"]),
            "bpftool": tool_version([a.bpftool, "version"]),
        },
        "libbpf": {"version": libbpf_version(deps), "deps_dir": str(deps),
                   "sha256": {lib: sha256_file(deps / "lib" / lib) for lib in DEPS_LIBS}},
        "artifacts": artifacts,
    }
    Path(a.out).write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n")
    return 0


def validate(meta: dict, report: dict | None = None, stamp_sha: str | None = None,
             root: Path | None = None) -> list[str]:
    """Lỗi của metadata; rỗng = hợp lệ. `root` != None thì kiểm cả file artifact trên đĩa."""
    import jsonschema

    v = jsonschema.Draft202012Validator(json.loads(SCHEMA.read_text()))
    errs = [f"schema: {'/'.join(map(str, e.path)) or '(gốc)'}: {e.message}"
            for e in v.iter_errors(meta)]
    if errs:
        return errs

    btf = meta["btf"]
    if btf["sha256"] != btf["report_sha256"]:
        errs.append(f"btf: sha256 build {btf['sha256'][:12]}… lệch report {btf['report_sha256'][:12]}…")
    if report is not None:
        if report["btf"]["sha256"] != btf["report_sha256"]:
            errs.append("btf: target-report.json đã đổi sau lần build — build lại")
        if report["kernel"]["release"] != meta["kernel_release"]:
            errs.append(f"kernel_release {meta['kernel_release']} khác report {report['kernel']['release']}")
    if stamp_sha is not None and stamp_sha != btf["sha256"]:
        errs.append("btf: vmlinux.h được sinh từ BTF khác BTF ghi trong metadata")

    kinds = {a["kind"] for a in meta["artifacts"]}
    for k in FILE_EXPECT:
        if k not in kinds:
            errs.append(f"artifacts: thiếu loại {k}")
    for art in meta["artifacts"]:
        errs += check_file_desc(art["kind"], art["file"])
        if root is not None:
            p = root / art["path"]
            if not p.is_file():
                errs.append(f"artifacts: thiếu file {art['path']}")
            elif sha256_file(p) != art["sha256"]:
                errs.append(f"artifacts: sha256 {art['path']} lệch metadata")
    return errs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("write")
    for opt in ("out", "git-rev", "kernel-release", "btf", "btf-source", "report", "deps",
                "clang", "cc-a64", "cc-a32", "bpftool"):
        w.add_argument(f"--{opt}", required=True)
    w.add_argument("--pahole", default="pahole")
    w.add_argument("--artifact", action="append", required=True, metavar="KIND:PATH")
    c = sub.add_parser("check")
    c.add_argument("metadata")
    c.add_argument("--report")
    c.add_argument("--stamp")
    a = ap.parse_args(argv)

    if a.cmd == "write":
        return write(a)
    meta = json.loads(Path(a.metadata).read_text())
    report = json.loads(Path(a.report).read_text()) if a.report else None
    stamp = Path(a.stamp).read_text().strip() if a.stamp else None
    errs = validate(meta, report, stamp, ROOT)
    for e in errs:
        print(f"  FAIL     {e}", file=sys.stderr)
    if not errs:
        for art in meta["artifacts"]:
            print(f"  PASS     {art['kind']:9} {art['path']}")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
