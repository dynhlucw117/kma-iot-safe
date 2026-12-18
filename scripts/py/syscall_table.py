#!/usr/bin/env python3
"""Bảng số syscall theo ABI của task, sinh từ header kernel đích (Phase 0 S5, quy tắc 17).

  syscall_table.py gen --src KERNEL_SRC --release R --cc CC --out target/<R>/syscalls.json
  syscall_table.py check FILE                         # exit 1 nếu có lỗi
  syscall_table.py header FILE --out build/include/kis_syscalls.h

Không viết tay số syscall. `gen` chạy `CC -E -dM` (preprocessor của chính cross-compiler
AArch64) trên header của source kernel đích rồi resolve macro:
  arm-eabi : arch/arm64/include/asm/unistd32.h (bảng compat của arm64), cận
             __NR_compat_syscalls và hai syscall riêng ARM __ARM_NR_compat_* từ
             arch/arm64/include/asm/unistd.h
  aarch64  : arch/arm64/include/uapi/asm/unistd.h -> asm-generic/unistd.h, để các
             __ARCH_WANT_* của arm64 được áp đúng; cận __NR_syscalls
TIF_32BIT (bit ABI compat trong thread_info.flags) cũng lấy từ asm/thread_info.h.
Kết quả được commit ở target/<release>/syscalls.json (như target-report.json) để bản clone
mới build được mà không cần source kernel; `header` sinh header C cho BPF và agent.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ABIS = ("arm-eabi", "aarch64")
NOT_SYSCALL = {"syscalls", "compat_syscalls", "arch_specific_syscall"}
NET = ["socket", "bind", "connect", "listen", "accept", "accept4", "sendto", "sendmsg",
       "sendmmsg"]
REQUIRED = {"arm-eabi": ["execve", "execveat", "getppid", "exit", "exit_group",
                         "open", "creat", "openat", "openat2"] + NET,
            "aarch64": ["execve", "execveat", "getppid", "exit", "exit_group",
                        "openat", "openat2"] + NET}
DEFINE = re.compile(r"^#define\s+(\w+)\s+(.+?)\s*$")
TIF = re.compile(r"^#define\s+TIF_32BIT\s+(\d+)\b", re.M)


class GenError(Exception):
    pass


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def cpp_macros(cc: str, args: list[str]) -> tuple[dict[str, str], list[str]]:
    cmd = [cc, "-E", "-dM", "-x", "c", *args]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise GenError(f"{' '.join(cmd)}: {r.stderr.strip()[:400]}")
    macros = {}
    for line in r.stdout.splitlines():
        m = DEFINE.match(line)
        if m and "(" not in m.group(1):
            macros[m.group(1)] = m.group(2)
    return macros, cmd


def resolve(name: str, macros: dict[str, str], depth: int = 0) -> int:
    """Giá trị nguyên của macro: chỉ cho phép số, tên macro khác, + - và ngoặc."""
    if depth > 16:
        raise GenError(f"macro {name} lồng quá sâu")

    def ev(node):
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.Name):
            if node.id not in macros:
                raise GenError(f"{name}: không resolve được {node.id}")
            return resolve(node.id, macros, depth + 1)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)):
            a, b = ev(node.left), ev(node.right)
            return a + b if isinstance(node.op, ast.Add) else a - b
        raise GenError(f"{name}: biểu thức không hỗ trợ '{macros[name]}'")

    try:
        tree = ast.parse(macros[name].replace("UL", "").replace("U", ""), mode="eval")
    except SyntaxError as e:
        raise GenError(f"{name}: '{macros[name]}' không parse được") from e
    return ev(tree)


def nr_table(macros: dict[str, str], prefix: str = "__NR_") -> dict[int, str]:
    table: dict[int, str] = {}
    for m in macros:
        if not m.startswith(prefix):
            continue
        name = m[len(prefix):]
        if name in NOT_SYSCALL:
            continue
        nr = resolve(m, macros)
        if nr in table and table[nr] != name:
            raise GenError(f"trùng số {nr}: {table[nr]} và {name}")
        table[nr] = name
    return table


def kernel_version(src: Path) -> str:
    mk = (src / "Makefile").read_text()
    get = lambda k: re.search(rf"^{k}\s*=\s*(\S*)", mk, re.M)  # noqa: E731
    parts = [get(k) for k in ("VERSION", "PATCHLEVEL", "SUBLEVEL")]
    if not all(parts):
        raise GenError(f"{src}/Makefile không có VERSION/PATCHLEVEL/SUBLEVEL")
    return ".".join(p.group(1) for p in parts)


def generate(src: Path, release: str, cc: str) -> dict:
    want = release.split("-", 1)[0]
    ver = kernel_version(src)
    if ver != want:
        raise GenError(f"source {src} là {ver}, kernel đích {release} cần {want}")
    a64 = src / "arch/arm64/include"
    h32 = a64 / "asm/unistd32.h"
    h_asm = a64 / "asm/unistd.h"
    h_uapi = a64 / "uapi/asm/unistd.h"
    h_gen = src / "include/uapi/asm-generic/unistd.h"
    h_ti = a64 / "asm/thread_info.h"
    for h in (h32, h_asm, h_uapi, h_gen, h_ti):
        if not h.is_file():
            raise GenError(f"thiếu header {h}")

    m32, cmd32 = cpp_macros(cc, [str(h32)])
    compat = nr_table(m32)
    marm, cmdarm = cpp_macros(cc, ["-D__KERNEL__", "-DCONFIG_COMPAT", f"-I{a64}",
                                   f"-I{a64}/uapi", f"-I{src}/include",
                                   f"-I{src}/include/uapi", str(h_asm)])
    bound32 = resolve("__NR_compat_syscalls", marm)
    for m in marm:
        if m.startswith("__ARM_NR_compat_"):
            compat[resolve(m, marm)] = m[len("__ARM_NR_compat_"):]
    m64, cmd64 = cpp_macros(cc, [f"-I{a64}/uapi", f"-I{src}/include/uapi",
                                 "-include", "asm/unistd.h", "/dev/null"])
    native = nr_table(m64)
    bound64 = resolve("__NR_syscalls", m64)
    tif = TIF.search(h_ti.read_text())
    if not tif:
        raise GenError(f"không thấy TIF_32BIT trong {h_ti}")

    rel = lambda p: str(p.relative_to(src))  # noqa: E731
    return {
        "syscall_table_version": 1,
        "kernel_release": release,
        "source": {
            "kernel_version": ver,
            "headers": {rel(h): sha256(h) for h in (h32, h_asm, h_uapi, h_gen, h_ti)},
            "method": [" ".join(c).replace(str(src) + "/", "$KMA_KERNEL_SRC/")
                       for c in (cmd32, cmdarm, cmd64)],
        },
        "tif_32bit": int(tif.group(1)),
        "bounds": {"arm-eabi": bound32, "aarch64": bound64},
        "tables": {
            "arm-eabi": {str(k): v for k, v in sorted(compat.items())},
            "aarch64": {str(k): v for k, v in sorted(native.items())},
        },
    }


def check(t: dict) -> list[str]:
    errs = []
    for k in ("kernel_release", "source", "tif_32bit", "bounds", "tables"):
        if k not in t:
            errs.append(f"thiếu trường {k}")
    if errs:
        return errs
    if not (0 < t["tif_32bit"] < 64):
        errs.append(f"tif_32bit {t['tif_32bit']} ngoài [1, 63]")
    for abi in ABIS:
        tab = t["tables"].get(abi)
        bound = t["bounds"].get(abi)
        if not tab or not isinstance(bound, int):
            errs.append(f"{abi}: thiếu bảng hoặc cận")
            continue
        names = list(tab.values())
        dup = sorted({n for n in names if names.count(n) > 1})
        if dup:
            errs.append(f"{abi}: tên trùng số: {', '.join(dup)}")
        for nr in map(int, tab):
            if nr >= bound and not (abi == "arm-eabi" and 0xF0000 <= nr < 0xF0800):
                errs.append(f"{abi}: số {nr} ({tab[str(nr)]}) vượt cận {bound}")
        for n in REQUIRED[abi]:
            if n not in names:
                errs.append(f"{abi}: thiếu syscall bắt buộc {n}")
    return errs


def nr_of(t: dict, abi: str, name: str) -> int:
    return next(int(k) for k, v in t["tables"][abi].items() if v == name)


def c_header(t: dict) -> str:
    out = ["/* SINH TỰ ĐỘNG bởi scripts/py/syscall_table.py từ target/"
           f"{t['kernel_release']}/syscalls.json — không sửa tay.", " * Nguồn: " +
           ", ".join(f"{h} ({s[:12]}…)" for h, s in t["source"]["headers"].items()) + " */",
           "#ifndef KIS_SYSCALLS_H", "#define KIS_SYSCALLS_H", "",
           f"#define KIS_TIF_32BIT {t['tif_32bit']}"]
    for abi, tag in (("arm-eabi", "A32"), ("aarch64", "A64")):
        for n in REQUIRED[abi]:
            out.append(f"#define KIS_NR_{tag}_{n} {nr_of(t, abi, n)}")
    out += ["", "#ifndef __bpf__", "struct kis_sys_name { unsigned int nr; const char *name; };"]
    for abi, ident in (("arm-eabi", "kis_sys_arm_eabi"), ("aarch64", "kis_sys_aarch64")):
        rows = sorted((int(k), v) for k, v in t["tables"][abi].items())
        out.append(f"static const struct kis_sys_name {ident}[] = {{")
        out += [f"\t{{ {nr}, \"{name}\" }}," for nr, name in rows]
        out.append("};")
    out += ["#endif", "", "#endif", ""]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gen")
    g.add_argument("--src", required=True)
    g.add_argument("--release", required=True)
    g.add_argument("--cc", required=True)
    g.add_argument("--out", required=True)
    c = sub.add_parser("check")
    c.add_argument("file")
    h = sub.add_parser("header")
    h.add_argument("file")
    h.add_argument("--out", required=True)
    a = ap.parse_args(argv)

    try:
        if a.cmd == "gen":
            t = generate(Path(a.src), a.release, a.cc)
        else:
            t = json.loads(Path(a.file).read_text())
    except (GenError, OSError, json.JSONDecodeError) as e:
        print(f"  FAIL  {e}", file=sys.stderr)
        return 1
    errs = check(t)
    for e in errs:
        print(f"  FAIL  {e}", file=sys.stderr)
    if errs:
        return 1
    if a.cmd == "gen":
        Path(a.out).write_text(json.dumps(t, indent=1, ensure_ascii=False) + "\n")
    elif a.cmd == "header":
        Path(a.out).write_text(c_header(t))
    print(f"  OK    arm-eabi {len(t['tables']['arm-eabi'])} syscall (cận {t['bounds']['arm-eabi']}), "
          f"aarch64 {len(t['tables']['aarch64'])} (cận {t['bounds']['aarch64']}), "
          f"TIF_32BIT={t['tif_32bit']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
