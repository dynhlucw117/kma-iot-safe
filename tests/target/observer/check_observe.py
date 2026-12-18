#!/usr/bin/env python3
"""Kiểm event JSONL của `kis_agent observe` (Phase 0 S5, Phase 1).

  check_observe.py CASE FILE.jsonl [--helper PATH]    # exit 1 nếu có điều kiện FAIL
  check_observe.py long-args                           # in 10 tham số dài dùng cho ca argv

CASE: exec32 | exec64 | argv32 | argv64 | none | httpd | max5 (S5, httpd/max5 chạy với
`--syscalls all`); sel32 | sel64 | all32 | all64 | loss | health | httpd-default (Phase 1
S1: bộ chọn syscall, exit/exit_group, metric định kỳ, mất event đo được); exec32fw (Phase 1
S2: exit criterion — busybox ARM32 của firmware exec /bin/true); fileops32 | fileops64 | fw32 |
fileops-unsel (P1-S3: quan sát file, dev/inode image sau exec; cần --stat FILE gồm các dòng
"<path> <st_dev thập phân> <ino>" do `kis_exec_helper64 stat` chụp trong guest); netops32 |
netops64 | net-unsel | httpd-net (P1-S4: quan sát mạng; netops cần --port P là port
listen do helper in ra từ getsockname — nguồn độc lập để kiểm thứ tự byte của lport).
httpd-default ở bộ lọc lineage (P2-S3 gộp S4: start-agent chạy --service httpd) kiểm thêm
service_id/tracking_state/seed/census và root_tgid thuộc --pids (pidof httpd chụp trong guest).
Không tin cờ hay bộ đếm của agent: mọi kết luận được tính lại từ event. Kiểm chung cho
mọi ca: JSON + schemas/event.schema.json, timestamp parse được, sequence liên tục, event
mở/đóng agent_health, mọi event syscall thuộc tgid đã watch (không rò), tên syscall khớp
bảng của CHÍNH ABI trong event (target/<release>/syscalls.json), architecture khớp abi,
events_emitted khớp số event đếm lại, ringbuf_lost = 0 (trừ ca loss: phải > 0).
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCHEMA = ROOT / "schemas" / "event.schema.json"
ARCH = {"arm-eabi": "arm", "aarch64": "aarch64"}
EXECVE = {"arm-eabi": 11, "aarch64": 221}
# Kết thúc tiến trình: glibc gọi exit_group, uClibc của firmware (busybox ARM32) gọi exit
EXIT_NR = {"arm-eabi": {"exit": 1, "exit_group": 248}, "aarch64": {"exit": 93, "exit_group": 94}}
GETPPID = {"arm-eabi": 64, "aarch64": 173}
# Số lần getppid helper `burst` gọi ở từng ca (khớp tests/target/p1-s1-select.sh)
SEL_BURST, ALL_BURST, LOSS_BURST = 100, 50, 20000
HEALTH_INTERVAL_S, HEALTH_DURATION_S = 10, 25
# Nhóm open theo bảng của từng ABI (open/creat chỉ có ở arm-eabi)
FILE_OPS = {"arm-eabi": {"open": 5, "creat": 8, "openat": 322, "openat2": 437},
            "aarch64": {"openat": 56, "openat2": 437}}
# access (theo O_ACCMODE/O_PATH) phải khớp f_mode do nhân resolve khi open thành công
F_MODE_OF_ACCESS = {"read": ["read"], "write": ["write"], "read_write": ["read", "write"],
                    "path": ["path"]}
O_CREAT, O_TRUNC, O_PATH, O_CLOEXEC = 0o100, 0o1000, 0o10000000, 0o2000000
# Nhóm mạng theo bảng của từng ABI
NET_OPS = {"arm-eabi": {"socket": 281, "bind": 282, "connect": 283, "listen": 284, "accept": 285,
                        "sendto": 290, "sendmsg": 296, "accept4": 366, "sendmmsg": 374},
           "aarch64": {"socket": 198, "bind": 200, "listen": 201, "accept": 202, "connect": 203,
                       "sendto": 206, "sendmsg": 211, "accept4": 242, "sendmmsg": 269}}
NET_OPERATION = {"bind": "network.bind", "connect": "network.connect", "listen": "network.listen",
                 "sendto": "network.sendmsg", "sendmsg": "network.sendmsg",
                 "sendmmsg": "network.sendmsg", "socket": None, "accept": None, "accept4": None}
SENDS = {"sendto", "sendmsg", "sendmmsg"}
PROTO_OF_TYPE = {"stream": "tcp", "dgram": "udp"}

# Giới hạn thu exec (docs/03 §2.4) — phải khớp bpf/include/kis_observe.h
ARGC, ARG, ARGS = 8, 128, 512
LONG_ARGS = [chr(ord("a") + i) * 200 for i in range(10)]
# Syscall mạng/IO mà httpd phải phát khi phục vụ request (tên theo bảng arm-eabi)
HTTPD_ACCEPT = {"accept", "accept4"}
HTTPD_IO = {"recv", "recvfrom", "read", "send", "sendto", "write", "writev", "sendfile64"}


def expected_capture(argv: list[str]) -> tuple[list[str], bool]:
    """Mô phỏng đúng vòng thu argv của bpf/observe.bpf.c: ≤ 8 tham số, mỗi lần đọc tối đa
    min(128, 512 - off) byte kể cả NUL; chạm giới hạn (n == room) hoặc hết ngân sách hoặc
    còn argv[8] -> truncated."""
    out, off, trunc = [], 0, False
    for a in argv[:ARGC]:
        if off >= ARGS:
            trunc = True
            break
        room = min(ARG, ARGS - off)
        b = a.encode()
        n = min(len(b) + 1, room)
        if n >= room:
            trunc = True
        out.append(b[:n - 1].decode("latin-1"))
        off += n
    else:
        if len(argv) > ARGC:
            trunc = True
    return out, trunc


def default_syscalls() -> set[str]:
    """Tập mặc định của bộ chọn, đọc từ macro KIS_OBS_SYSCALLS_DEFAULT (nguồn duy nhất)."""
    text = (ROOT / "bpf" / "include" / "kis_observe.h").read_text()
    m = re.search(r"#define KIS_OBS_SYSCALLS_DEFAULT((?:[^\n]*\\\n)*[^\n]*)", text)
    if not m:
        raise ValueError("thiếu KIS_OBS_SYSCALLS_DEFAULT trong kis_observe.h")
    return set("".join(re.findall(r'"([^"]*)"', m.group(1))).split(","))


def load_table(release: str) -> dict:
    t = json.loads((ROOT / "target" / release / "syscalls.json").read_text())
    return {abi: {int(k): v for k, v in tab.items()} for abi, tab in t["tables"].items()}


def parse(text: str) -> tuple[list[dict], list[str]]:
    events, errs = [], []
    for i, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError as e:
            errs.append(f"dòng {i}: JSON hỏng ({e.msg})")
    return events, errs


class Checker:
    def __init__(self) -> None:
        self.results: list[tuple[bool, str]] = []
        self.infos: list[str] = []      # số liệu chỉ ghi lại, không phải điều kiện PASS/FAIL

    def info(self, msg: str) -> None:
        self.infos.append(msg)

    def ok(self, cond: bool, msg: str) -> bool:
        self.results.append((bool(cond), msg))
        return bool(cond)

    @property
    def failed(self) -> list[str]:
        return [m for ok, m in self.results if not ok]


def syscalls(events: list[dict]) -> list[dict]:
    return [e for e in events if e.get("event_type") == "syscall"]


def lifecycle(events: list[dict]) -> list[dict]:
    """Event vòng đời (P2-S3): process.exit của leader có nhãn, chỉ ở bộ lọc lineage."""
    return [e for e in events if e.get("event_type") == "lifecycle"]


def decisions(events: list[dict]) -> list[dict]:
    return [e for e in events if e.get("event_type") == "policy_decision"]


def execs(events: list[dict]) -> list[dict]:
    return [e for e in syscalls(events) if e.get("operation") == "process.exec"]


def health(events: list[dict], status: str) -> list[dict]:
    return [e for e in events if e.get("event_type") == "agent_health" and e.get("status") == status]


def check_common(c: Checker, events: list[dict], parse_errs: list[str],
                 expect_loss: bool = False) -> set[int]:
    import jsonschema

    c.ok(not parse_errs, "mọi dòng là JSON hợp lệ" + (f" ({parse_errs[0]})" if parse_errs else ""))
    v = jsonschema.Draft202012Validator(json.loads(SCHEMA.read_text()))
    bad = [(e.get("sequence"), err.message) for e in events for err in v.iter_errors(e)]
    c.ok(not bad, f"{len(events)} event đạt schemas/event.schema.json"
         + (f" (sequence {bad[0][0]}: {bad[0][1]})" if bad else ""))
    ts_bad = 0
    for e in events:
        try:
            _dt.datetime.fromisoformat(e["timestamp"])
        except (KeyError, TypeError, ValueError):
            ts_bad += 1
    c.ok(ts_bad == 0, f"timestamp parse được ({ts_bad} lỗi)")
    seq = [e.get("sequence") for e in events]
    c.ok(seq == list(range(len(events))), "sequence liên tục từ 0")

    if not c.ok(len(events) >= 2 and events[0].get("status") == "started"
                and events[-1].get("status") == "stopped",
                "mở bằng agent_health started, đóng bằng agent_health stopped"):
        return set()
    watch = {w["tgid"] for w in events[0].get("watch", [])}
    sc = syscalls(events)
    if events[0].get("filter") == "lineage":
        # Phase 2: không có danh sách tgid; mọi event phải thuộc lineage một dịch vụ đã resolve
        # (service null chỉ hợp lệ với nhãn incomplete của seed)
        svcs = {s["service_id"] for s in events[0].get("services", []) if s.get("resolved")}

        def src(e: dict) -> str | None:
            return (e["process"].get("lineage") or {}).get("source")

        leak = sorted({e["process"]["tgid"] for e in sc + lifecycle(events)
                       if not e["process"].get("lineage")
                       or e.get("tracking_state") not in ("complete", "incomplete")
                       or (e.get("service_id") not in svcs
                           and not (e.get("service_id") is None and src(e) == "incomplete"))})
        c.ok(not leak, f"mọi event syscall thuộc lineage dịch vụ đã resolve {sorted(svcs)}"
             + (f" — rò tgid {leak}" if leak else ""))
        bad = [e["sequence"] for e in sc if e["process"].get("lineage")
               and (e.get("tracking_state") == "incomplete") != (src(e) == "incomplete")]
        c.ok(not bad, "tracking_state=incomplete khi và chỉ khi lineage.source=incomplete"
             + (f" — sai {bad[:3]}" if bad else ""))
    else:
        leak = sorted({e["process"]["tgid"] for e in sc} - watch)
        c.ok(not lifecycle(events), f"bộ lọc watch không phát event lifecycle ({len(lifecycle(events))})")
        c.ok(not leak, f"mọi event syscall thuộc tgid đã watch {sorted(watch)}"
             + (f" — rò tgid {leak}" if leak else ""))

    release = events[0].get("kernel_release")
    table = load_table(release)
    wrong = [(e["abi"], e["syscall"]["id"], e["syscall"]["name"]) for e in sc
             if table.get(e.get("abi"), {}).get(e["syscall"]["id"], "unknown") != e["syscall"]["name"]]
    c.ok(not wrong, "tên syscall khớp bảng của chính ABI trong event"
         + (f" — sai {wrong[:3]}" if wrong else ""))
    arch = [e["sequence"] for e in sc if ARCH.get(e.get("abi")) != e.get("architecture")]
    c.ok(not arch, "architecture khớp abi (arm ↔ arm-eabi)")

    m = events[-1].get("metrics") or {}
    # Phase 3: event policy_decision cũng đến từ BPF (cùng ringbuf)
    n = len(sc) + len(lifecycle(events)) + len(decisions(events))
    c.ok(m.get("events_emitted") == n,
         f"events_emitted={m.get('events_emitted')} khớp {n} event syscall + lifecycle + quyết định đếm lại")
    if not expect_loss:
        c.ok(m.get("ringbuf_lost") == 0, f"ringbuf_lost={m.get('ringbuf_lost')} (AC-OBS-005)")
    return watch


def exec_event(events: list[dict], abi: str, path: str) -> dict | None:
    return next((e for e in execs(events) if e["abi"] == abi
                 and (e.get("target") or {}).get("path") == path), None)


def check_exec(c: Checker, events: list[dict], abi: str, helper: str) -> None:
    sc = syscalls(events)
    e = exec_event(events, abi, "/bin/true")
    if not c.ok(e is not None, f"có event process.exec abi={abi} cho /bin/true"):
        return
    s = e["syscall"]
    c.ok(s["id"] == EXECVE[abi] and s["name"] == "execve",
         f"syscall id={s['id']} name={s['name']} (cần {EXECVE[abi]} execve theo bảng {abi})")
    c.ok(e.get("operation") == "process.exec", "operation=process.exec")
    c.ok(s.get("argv") == ["true"] and s.get("args_truncated") is False,
         f"argv={s.get('argv')} giải mã đúng theo ABI, không truncated")
    c.ok(s.get("return_value") is None, "event exec tại entry có return_value=null")
    if abi == "arm-eabi":
        c.ok(e.get("architecture") == "arm", "architecture=arm")
        # execv đầu tiên của con: agent AArch64 exec helper ELF32
        first = exec_event(events, "aarch64", helper)
        if c.ok(first is not None and first["syscall"]["id"] == EXECVE["aarch64"],
                f"exec helper32 tại entry báo aarch64 id=221 ({helper})"):
            i = sc.index(first)
            ex = next((x for x in sc[i + 1:] if x["process"]["pid"] == first["process"]["pid"]
                       and x["syscall"]["phase"] == "exit"), None)
            c.ok(ex is not None and ex["abi"] == "aarch64" and ex["syscall"]["id"] == 221
                 and ex["syscall"]["return_value"] == 0,
                 "exit của execve đó vẫn mang ABI entry aarch64 (quy tắc 18, AC-OBS-006)")
            after = [x for x in sc[sc.index(ex) + 1:] if x["process"]["pid"] == first["process"]["pid"]] \
                if ex else []
            c.ok(after and all(x["abi"] == "arm-eabi" for x in after),
                 f"sau exec mọi syscall của task là arm-eabi ({len(after)} event)")
    else:
        c.ok(not [x for x in sc if x["abi"] != "aarch64"], "không có event arm-eabi ở ca native")


def check_argv(c: Checker, events: list[dict], abi: str) -> None:
    want, trunc = expected_capture(["true"] + LONG_ARGS)
    e = next((x for x in execs(events) if x["abi"] == abi
              and (x["syscall"].get("argv") or [None])[0] == "true"), None)
    if not c.ok(e is not None, f"có event exec abi={abi} với argv dài"):
        return
    s = e["syscall"]
    c.ok(s["argv"] == want, f"argv cắt đúng giới hạn: {[len(a) for a in s['argv']]} "
         f"(cần {[len(a) for a in want]}, 8×{ARG}/{ARGS} byte)")
    c.ok(s["args_truncated"] is trunc is True, "args_truncated=true (AC-OBS-003)")
    c.ok(s.get("command") == " ".join(want), f"command dài {len(s.get('command') or '')} khớp argv")


def check_none(c: Checker, events: list[dict], watch: set[int]) -> None:
    c.ok(watch == {2147483647}, f"chỉ watch tgid không tồn tại ({sorted(watch)})")
    c.ok(not syscalls(events), f"0 event syscall từ tiến trình không theo dõi "
         f"({len(syscalls(events))}) (AC-OBS-004)")


def check_httpd(c: Checker, events: list[dict], watch: set[int]) -> None:
    sc = [e for e in syscalls(events) if e["process"]["tgid"] in watch]
    c.ok(bool(watch) and events[0].get("target_exe", "").endswith("/bin/httpd"),
         f"--exe httpd resolve được {len(watch)} instance")
    arm = [e for e in sc if e["abi"] == "arm-eabi"]
    c.ok(arm and len(arm) == len(sc), f"{len(arm)}/{len(sc)} event từ httpd là arm-eabi")
    names = {e["syscall"]["name"] for e in arm}
    c.ok(names & HTTPD_ACCEPT, f"có accept từ task ARM32 của httpd ({sorted(names & HTTPD_ACCEPT)})")
    c.ok(names & HTTPD_IO, f"có syscall IO phục vụ request ({sorted(names & HTTPD_IO)})")


def check_sel(c: Checker, events: list[dict], abi: str) -> None:
    """--syscalls default: chỉ syscall đã chọn (+ execve/execveat luôn quan sát), không có
    getppid của burst, exit/exit_group phát tại entry với exit code."""
    sc, allowed = syscalls(events), default_syscalls() | {"execve", "execveat"}
    c.ok(events[0].get("syscalls") == "default", f"agent chạy bộ chọn default ({events[0].get('syscalls')})")
    c.ok(exec_event(events, abi, "/bin/true") is not None,
         f"có process.exec abi={abi} cho /bin/true (exec luôn được quan sát)")
    gp = [e for e in sc if e["syscall"]["name"] == "getppid"]
    c.ok(not gp, f"không có event getppid dù helper gọi {SEL_BURST} lần ({len(gp)})")
    extra = sorted({e["syscall"]["name"] for e in sc} - allowed)
    c.ok(not extra, "mọi event syscall thuộc tập default" + (f" — ngoài tập: {extra}" if extra else ""))
    ex = [e for e in sc if e["syscall"]["name"] in EXIT_NR[abi] and e["abi"] == abi]
    if c.ok(ex, f"có exit/exit_group abi={abi}"):
        s = ex[-1]["syscall"]
        want = EXIT_NR[abi][s["name"]]
        c.ok(s["id"] == want and s["phase"] == "enter" and s["return_value"] is None
             and s.get("exit_code") == 0,
             f"{s['name']} id={s['id']} (cần {want}) phát tại entry, return_value=null, "
             f"exit_code={s.get('exit_code')}")
    m = events[-1].get("metrics") or {}
    n_exit = sum(1 for e in sc if e["syscall"].get("exit_code") is not None)
    c.ok(m.get("events_proc_exit") == n_exit, f"events_proc_exit={m.get('events_proc_exit')} khớp {n_exit}")
    c.ok(m.get("exit_without_entry") == 0,
         f"exit_without_entry={m.get('exit_without_entry')}: syscall không chọn không bị đếm thiếu entry")


def check_all(c: Checker, events: list[dict], abi: str) -> None:
    gp = [e for e in syscalls(events) if e["abi"] == abi and e["syscall"]["name"] == "getppid"]
    c.ok(events[0].get("syscalls") == "all", f"agent chạy bộ chọn all ({events[0].get('syscalls')})")
    c.ok(len(gp) >= ALL_BURST, f"{len(gp)} event getppid abi={abi} (cần ≥ {ALL_BURST})")
    c.ok(gp and all(e["syscall"]["id"] == GETPPID[abi] for e in gp),
         f"getppid id={GETPPID[abi]} theo bảng {abi}")
    c.ok(gp and all(e["syscall"]["return_value"] == e["process"]["ppid"] for e in gp),
         "return_value của getppid = ppid trong event")


def check_loss(c: Checker, events: list[dict]) -> None:
    m, start = events[-1].get("metrics") or {}, events[0]
    lost, emitted = m.get("ringbuf_lost", 0), m.get("events_emitted", 0)
    c.ok(start.get("ringbuf_bytes") == 4096, f"ringbuf thu nhỏ còn {start.get('ringbuf_bytes')} byte")
    c.ok(lost > 0, f"ringbuf_lost={lost} > 0: mất event được đếm (AC-OBS-005)")
    c.ok(emitted + lost >= LOSS_BURST,
         f"emitted {emitted} + lost {lost} ≥ {LOSS_BURST} getppid: không mất event âm thầm")


def check_health(c: Checker, events: list[dict]) -> None:
    run = health(events, "running")
    want = HEALTH_DURATION_S // HEALTH_INTERVAL_S
    c.ok(events[0].get("health_interval_s") == HEALTH_INTERVAL_S,
         f"agent nhận --health-interval {events[0].get('health_interval_s')}")
    c.ok(abs(len(run) - want) <= 1, f"{len(run)} event running trong {HEALTH_DURATION_S} s (cần {want} ±1)")
    keys = {"ringbuf_lost", "exit_without_entry", "read_err", "events_emitted"}
    c.ok(run and all(keys <= set((e.get("metrics") or {})) for e in run),
         "mỗi event running có metrics mất event (FR-OBS-009)")
    gaps = [(b["monotonic_ns"] - a["monotonic_ns"]) / 1e9 for a, b in zip(run, run[1:])]
    c.ok(all(abs(g - HEALTH_INTERVAL_S) <= 3 for g in gaps),
         f"khoảng cách giữa các event running {[round(g, 1) for g in gaps]} s ≈ {HEALTH_INTERVAL_S}")


def check_httpd_default(c: Checker, events: list[dict], watch: set[int],
                        pids: set[int] | None = None) -> None:
    if events[0].get("filter") == "lineage":
        sc = check_httpd_lineage(c, events, pids or set())
    else:
        sc = [e for e in syscalls(events) if e["process"]["tgid"] in watch]
        c.ok(bool(watch) and events[0].get("target_exe", "").endswith("/bin/httpd"),
             f"--exe httpd resolve được {len(watch)} instance")
    c.ok(events[0].get("syscalls") == "default", "httpd quan sát với bộ chọn default")
    arm = [e for e in sc if e["abi"] == "arm-eabi"]
    c.ok(arm and len(arm) == len(sc), f"{len(arm)}/{len(sc)} event từ httpd là arm-eabi")
    names = {e["syscall"]["name"] for e in arm}
    c.ok(names & HTTPD_ACCEPT, f"có accept từ task ARM32 của httpd ({sorted(names & HTTPD_ACCEPT)})")
    c.ok(not names & HTTPD_IO, f"không có syscall IO ngoài tập default ({sorted(names & HTTPD_IO)})")
    extra = sorted(names - default_syscalls() - {"execve", "execveat"})
    c.ok(not extra, "mọi event httpd thuộc tập default" + (f" — ngoài tập: {extra}" if extra else ""))


def check_httpd_lineage(c: Checker, events: list[dict], pids: set[int]) -> list[dict]:
    """Gộp S4 (P2-S3): start-agent chạy bộ lọc lineage với httpd từ config/services.json. httpd có
    trước agent nên được seed; firmware tự restart httpd thì instance mới là live. pids: pidof
    httpd chụp trong guest (nguồn độc lập) — root_tgid phải thuộc tập này (AC-OBS-002)."""
    svc = [s for s in events[0].get("services", []) if s.get("service_id") == "httpd"]
    c.ok(len(svc) == 1 and svc[0].get("resolved") and svc[0].get("exe") == "/bin/httpd",
         f"--service httpd (config/services.json) resolve được ({svc})")
    sc = syscalls(events)
    c.ok(sc and all(e.get("service_id") == "httpd" and e.get("tracking_state") == "complete" for e in sc),
         f"{len(sc)} event syscall đều service_id=httpd, tracking_state=complete (AC-OBS-002)")
    src = sorted({(e["process"].get("lineage") or {}).get("source") for e in sc})
    c.ok(set(src) <= {"seeded", "live"}, f"nguồn nhãn httpd: {src} (seeded; live nếu firmware tự restart)")
    roots = sorted({e["process"].get("root_tgid") for e in sc})
    c.ok(roots and set(roots) <= pids, f"root_tgid {roots} thuộc pidof httpd {sorted(pids)}")
    bad = [e["sequence"] for e in sc if not e["process"].get("start_ns")
           or ((e["process"]["lineage"]["depth"] == 0)
               and e["process"]["start_ns"] != e["process"]["lineage"]["root_start_ns"])]
    c.ok(not bad, "mọi event có start_ns; gốc có start_ns = root_start_ns" + (f" — sai {bad[:3]}" if bad else ""))
    seeded = health(events, "seeded")
    sd = (seeded[0].get("seed") or {}) if seeded else {}
    c.ok(sd.get("converged") and sd.get("error") is None and sd.get("roots", 0) >= 1,
         f"seed hội tụ, {sd.get('roots')} gốc httpd seeded")
    cen = [((e.get("census") or {}).get("by_service") or {}).get("httpd", {}).get("procs", 0)
           for e in health(events, "running")]
    c.ok(cen and min(cen) >= 1, f"census: httpd có nhãn ở mọi health running ({sorted(set(cen))} tiến trình)")
    return sc


def check_exec32fw(c: Checker, events: list[dict]) -> None:
    """Exit criterion Phase 1: agent AArch64 spawn /bin/sh (busybox ARM32 firmware) với
    `sh -s`, stdin `exec /bin/true` -> sh (task arm-eabi) exec /bin/true."""
    sc = syscalls(events)
    sh = exec_event(events, "aarch64", "/bin/sh")
    if c.ok(sh is not None, "agent AArch64 exec /bin/sh của firmware: abi=aarch64"):
        c.ok(sh["syscall"]["id"] == EXECVE["aarch64"] and sh["syscall"]["argv"] == ["/bin/sh", "-s"],
             f"exec /bin/sh id={sh['syscall']['id']} argv={sh['syscall']['argv']} (cần 221, [/bin/sh, -s])")
        pid = sh["process"]["pid"]
        ex = next((x for x in sc[sc.index(sh) + 1:] if x["process"]["pid"] == pid
                   and x["syscall"]["phase"] == "exit" and x["syscall"]["name"] == "execve"), None)
        c.ok(ex is not None and ex["abi"] == "aarch64" and ex["syscall"]["return_value"] == 0,
             "exit của exec /bin/sh thành công, vẫn mang ABI entry aarch64 (quy tắc 18)")
    fw = [e for e in execs(events) if (e.get("target") or {}).get("path") == "/bin/true"]
    c.ok(len(fw) == 1, f"đúng một process.exec cho /bin/true ({len(fw)}) (AC-OBS-001)")
    if not fw:
        return
    e, s = fw[0], fw[0]["syscall"]
    c.ok(e["abi"] == "arm-eabi" and e["architecture"] == "arm",
         f"exec /bin/true do task arm-eabi gọi (abi={e['abi']})")
    c.ok(e["process"]["comm"] == "sh", f"task gọi là busybox sh của firmware (comm={e['process']['comm']})")
    c.ok(s["id"] == EXECVE["arm-eabi"] and s["name"] == "execve",
         f"syscall id={s['id']} {s['name']} theo bảng arm-eabi (cần 11 execve)")
    c.ok(s.get("argv") == ["/bin/true"] and s.get("args_truncated") is False,
         f"argv={s.get('argv')} đọc qua con trỏ 32-bit, không truncated")
    ends = [x for x in sc if x["abi"] == "arm-eabi" and x["syscall"]["name"] in EXIT_NR["arm-eabi"]]
    c.ok(ends and ends[-1]["syscall"].get("exit_code") == 0,
         "/bin/true (ARM32) kết thúc với exit_code=0")
    c.ok(events[-1].get("child_exit") == 0, f"tiến trình con exit {events[-1].get('child_exit')}")


def load_stat(path: str) -> dict:
    """Dòng "<path> <st_dev> <ino>" (`kis_exec_helper64 stat` trong guest) -> basename ->
    ("maj:min", ino). st_dev mã hoá kiểu userspace; os.major/minor giải mã đúng cách đó, còn
    event mang s_dev của nhân — so hai bên là kiểm phép đổi dev của agent (quy tắc 22)."""
    out = {}
    for line in Path(path).read_text().splitlines():
        parts = line.split()
        if len(parts) == 3:
            d = int(parts[1])
            out[os.path.basename(parts[0])] = (f"{os.major(d)}:{os.minor(d)}", int(parts[2]))
    return out


def files(events: list[dict]) -> list[dict]:
    return [e for e in syscalls(events) if (e.get("operation") or "").startswith("file.")]


def expected_file_op(flags: int) -> str:
    """Quy ước docs/03 §2.8: O_PATH -> file.open; có quyền ghi (O_WRONLY/O_RDWR hoặc
    O_CREAT/O_TRUNC) -> file.write; chỉ đọc -> file.read."""
    if flags & O_PATH:
        return "file.open"
    if flags & 3 or flags & (O_CREAT | O_TRUNC):
        return "file.write"
    return "file.read"


def check_file_invariants(c: Checker, events: list[dict]) -> None:
    """Bất biến cho MỌI event file trong log."""
    fe = files(events)
    c.ok(fe, f"có {len(fe)} event file")
    bad = [(e["abi"], e["syscall"]["name"], e["syscall"]["id"]) for e in fe
           if FILE_OPS.get(e["abi"], {}).get(e["syscall"]["name"]) != e["syscall"]["id"]]
    c.ok(not bad, "event file chỉ từ nhóm open, số theo bảng của chính ABI" + (f" — sai {bad[:3]}" if bad else ""))
    wrong_op = [e["sequence"] for e in fe if e["operation"] != expected_file_op(e["target"]["flags"])]
    c.ok(not wrong_op, "operation theo flags user (write nếu O_WRONLY/O_RDWR/O_CREAT/O_TRUNC)"
         + (f" — sai ở sequence {wrong_op[:3]}" if wrong_op else ""))
    ok_fe = [e for e in fe if e["syscall"]["return_value"] >= 0]
    mism = [(e["sequence"], e["target"]["access"], e["target"].get("f_mode")) for e in ok_fe
            if e["target"].get("f_mode") != F_MODE_OF_ACCESS[e["target"]["access"]]]
    c.ok(not mism, "open thành công: f_mode của nhân khớp access theo flags"
         + (f" — lệch {mism[:3]}" if mism else ""))
    under = [e["sequence"] for e in fe if "write" in (e["target"].get("f_mode") or [])
             and e["operation"] != "file.write"]
    c.ok(not under, "f_mode có write thì operation luôn là file.write (không báo thiếu ghi)")
    nofile = [e["sequence"] for e in ok_fe if e["target"].get("inode") is None
              and "fd_lookup" not in (e.get("extraction_error") or "")]
    c.ok(not nofile, "open thành công có dev/inode (hoặc extraction_error=fd_lookup)")
    failfile = [e["sequence"] for e in fe if e["syscall"]["return_value"] < 0
                and (e["target"].get("inode") is not None or e["target"].get("f_mode"))]
    c.ok(not failfile, "open thất bại không có dev/inode/f_mode")
    long_ = [e["sequence"] for e in fe if len(e["target"].get("path") or "") > 255]
    c.ok(not long_, "path ≤ 255 ký tự")


def exec_image(events: list[dict], abi: str, image_abi: str) -> list[dict]:
    return [e for e in syscalls(events) if e["syscall"]["phase"] == "exit"
            and e["syscall"]["name"] in ("execve", "execveat") and e["abi"] == abi
            and (e.get("target") or {}).get("image_abi") == image_abi]


def check_image(c: Checker, events: list[dict], abi: str, image_abi: str, st: tuple, what: str) -> None:
    """AC-OBS-006: exit của exec thành công mang ABI entry, image_abi sau exec, dev/ino
    của exe_file khớp stat."""
    im = exec_image(events, abi, image_abi)
    if c.ok(im, f"exec {what}: event exit abi={abi}, target.image_abi={image_abi}"):
        t = im[0]["target"]
        c.ok(im[0]["syscall"]["return_value"] == 0 and im[0].get("operation") is None,
             "event exit exec: return_value=0, operation=null (một process.exec/exec)")
        c.ok((t.get("dev"), t.get("inode")) == st,
             f"dev/ino image {t.get('dev')}/{t.get('inode')} khớp stat {st[0]}/{st[1]}")


def check_fileops(c: Checker, events: list[dict], abi: str, st: dict, helper: str) -> None:
    check_file_invariants(c, events)
    fe = [e for e in files(events) if e["abi"] == abi]
    ids = FILE_OPS[abi]

    def one(label, pred):
        hit = [e for e in fe if pred(e)]
        c.ok(len(hit) == 1, f"[{label}] đúng một event ({len(hit)})")
        return hit[0] if len(hit) == 1 else None

    def base(e):
        return os.path.basename(e["target"].get("path") or "")

    def is_(name, acc, extra=lambda e: True):
        return lambda e: base(e) == name and e["target"]["access"] == acc \
            and e["syscall"]["name"] == "openat" and extra(e)

    w = one("w", is_("w.txt", "write", lambda e: e["target"]["flags"] & O_CREAT))
    if w:
        t = w["target"]
        c.ok(w["syscall"]["id"] == ids["openat"] and w["operation"] == "file.write"
             and t["f_mode"] == ["write"] and t["dfd"] == -100 and t["mode"] == 0o640
             and {"O_WRONLY", "O_CREAT", "O_TRUNC"} <= set(t["flags_decoded"]),
             f"[w] openat({ids['openat']}) file.write, f_mode=[write], dfd=-100, mode=0640, "
             f"flags {t['flags_decoded']}")
        c.ok((t["dev"], t["inode"]) == st.get("w.txt"),
             f"[w] dev/ino {t['dev']}/{t['inode']} khớp stat {st.get('w.txt')} (s_dev -> maj:min)")
    rw = one("rw", is_("w.txt", "read_write"))
    if rw:
        c.ok(rw["operation"] == "file.write" and rw["target"]["f_mode"] == ["read", "write"]
             and (rw["target"]["dev"], rw["target"]["inode"]) == st.get("w.txt"),
             "[rw] O_RDWR -> file.write, access=read_write, f_mode=[read,write], cùng inode")
    r = one("r", is_("w.txt", "read"))
    if r:
        c.ok(r["operation"] == "file.read" and r["target"]["f_mode"] == ["read"],
             "[r] O_RDONLY -> file.read, f_mode=[read]")
    pa = one("path", is_("w.txt", "path"))
    if pa:
        c.ok(pa["operation"] == "file.open" and pa["target"]["f_mode"] == ["path"],
             f"[path] O_PATH -> file.open, f_mode={pa['target']['f_mode']}")
    en = one("enoent", lambda e: base(e) == "khong-ton-tai")
    if en:
        c.ok(en["syscall"]["return_value"] == -2 and en["target"]["inode"] is None
             and en.get("extraction_error") is None,
             f"[enoent] ret={en['syscall']['return_value']}, không dev/ino, không extraction_error")
    a2 = one("at2", lambda e: e["syscall"]["name"] == "openat2" and e["syscall"]["return_value"] >= 0)
    if a2:
        c.ok(a2["syscall"]["id"] == ids["openat2"] and base(a2) == "w.txt"
             and a2["operation"] == "file.read" and "O_CLOEXEC" in a2["target"]["flags_decoded"]
             and a2["target"]["f_mode"] == ["read"],
             "[at2] openat2(437) flags đọc từ open_how: O_RDONLY|O_CLOEXEC, f_mode=[read]")
    lg = one("long", lambda e: (e["target"].get("path") or "").endswith("x" * 40))
    if lg:
        c.ok(len(lg["target"]["path"]) == 255 and "path_truncated" in (lg.get("extraction_error") or "")
             and lg["syscall"]["return_value"] < 0,
             f"[long] path cắt còn {len(lg['target']['path'])} ký tự, extraction_error={lg.get('extraction_error')}")
    bd = one("bad", lambda e: e["syscall"]["name"] == "openat" and e["syscall"]["return_value"] == -14)
    if bd:
        c.ok(bd["target"]["path"] is None and "read_user" in (bd.get("extraction_error") or "")
             and not bd["target"].get("path_retry"),
             "[bad] con trỏ 0x1: ret=-14, path=null, extraction_error=read_user (cả hai lần đọc lỗi)")
    ab = one("at2bad", lambda e: e["syscall"]["name"] == "openat2" and base(e) == "w.txt"
             and e["syscall"]["return_value"] == -14)
    if ab:
        c.ok(ab.get("extraction_error") == "read_open_how" and ab["target"]["path"],
             f"[at2bad] path hợp lệ + open_how 0x1: CHỈ read_open_how ({ab.get('extraction_error')}), "
             "path vẫn có (cờ tách khỏi read_user)")
    a2b = one("at2both", lambda e: e["syscall"]["name"] == "openat2" and e["target"]["path"] is None)
    if a2b:
        errs = set((a2b.get("extraction_error") or "").split(","))
        c.ok(a2b["syscall"]["return_value"] == -14 and {"read_user", "read_open_how"} <= errs
             and not a2b["target"].get("path_retry"),
             f"[at2both] path trang chưa chạm + open_how lỗi: cả read_user và read_open_how ({sorted(errs)}); "
             "nhân copy open_how trước getname nên path không đọc lại được")
    rt = one("retry", lambda e: base(e) == "retry.txt" and e["target"]["access"] == "read")
    if rt:
        c.ok(rt["target"].get("path_retry") is True and rt["syscall"]["return_value"] >= 0
             and rt.get("extraction_error") is None,
             f"[retry] path đọc lại tại exit: path_retry={rt['target'].get('path_retry')}, ret={rt['syscall']['return_value']}")
    rc = one("rcreat", lambda e: base(e) == "rc.txt")
    if rc:
        c.ok(rc["operation"] == "file.write" and rc["target"]["access"] == "read"
             and rc["target"]["f_mode"] == ["read"],
             "[rcreat] O_RDONLY|O_CREAT -> file.write theo flags, f_mode=[read] (lệch có chủ đích, docs/04)")
    if abi == "arm-eabi":
        o5 = one("open5", lambda e: e["syscall"]["name"] == "open" and base(e) == "w.txt")
        if o5:
            c.ok(o5["syscall"]["id"] == 5 and o5["target"]["dfd"] is None and o5["operation"] == "file.read",
                 "[open5] open(5) arm-eabi, dfd=null, file.read")
        c8 = one("creat8", lambda e: e["syscall"]["name"] == "creat")
        if c8:
            t = c8["target"]
            c.ok(c8["syscall"]["id"] == 8 and base(c8) == "c.txt" and c8["operation"] == "file.write"
                 and {"O_WRONLY", "O_CREAT", "O_TRUNC"} <= set(t["flags_decoded"])
                 and t["mode"] == 0o600 and t["f_mode"] == ["write"] and t["dfd"] is None
                 and (t["dev"], t["inode"]) == st.get("c.txt"),
                 "[creat8] creat(8): flags ngầm O_WRONLY|O_CREAT|O_TRUNC, mode=0600, khớp stat")
    m = events[-1].get("metrics") or {}
    c.ok(m.get("path_retry_ok", 0) >= 1, f"metric path_retry_ok={m.get('path_retry_ok')} ≥ 1")
    c.ok(m.get("pend_miss") == 0 and m.get("fd_err") == 0,
         f"pend_miss={m.get('pend_miss')}, fd_err={m.get('fd_err')}")
    c.ok(m.get("events_file") == len(files(events)), f"events_file={m.get('events_file')} khớp")
    check_image(c, events, "aarch64", abi, st.get(os.path.basename(helper), ("?", -1)),
                f"agent -> {os.path.basename(helper)}")


def check_fw32(c: Checker, events: list[dict], st: dict) -> None:
    """busybox ARM32 của firmware: ld.so của uClibc mở thư viện bằng open(5)."""
    check_file_invariants(c, events)
    lib = [e for e in files(events) if e["abi"] == "arm-eabi" and e["syscall"]["name"] == "open"
           and e["syscall"]["return_value"] >= 0 and (e["target"]["path"] or "").startswith("/lib/")]
    if c.ok(lib, f"busybox ARM32 mở thư viện bằng open(5): {[e['target']['path'] for e in lib][:3]}"):
        c.ok(all(e["syscall"]["id"] == 5 and e["operation"] == "file.read"
                 and e["target"]["f_mode"] == ["read"] and e["target"]["inode"] is not None
                 and e["target"]["dfd"] is None for e in lib),
             "open(5) thư viện: file.read, f_mode=[read], có dev/inode, dfd=null")
    bb = st.get("busybox", ("?", -1))
    check_image(c, events, "aarch64", "arm-eabi", bb, "agent -> /bin/sh (busybox ARM32)")
    check_image(c, events, "arm-eabi", "arm-eabi", bb, "sh -> /bin/true (busybox ARM32)")


def check_unsel(c: Checker, events: list[dict]) -> None:
    c.ok(events[0].get("syscalls") == "execve", f"bộ chọn chỉ execve ({events[0].get('syscalls')})")
    c.ok(not files(events), f"0 event file khi nhóm open không được chọn ({len(files(events))})")
    m = events[-1].get("metrics") or {}
    c.ok(m.get("events_file") == 0 and m.get("pend_miss") == 0,
         f"events_file={m.get('events_file')}, pend_miss={m.get('pend_miss')}")
    c.ok(execs(events), "exec vẫn được quan sát (không qua bộ chọn)")


# ------------------------------------------------------------------ mạng (P1-S4)
def nets(events: list[dict]) -> list[dict]:
    return [e for e in syscalls(events)
            if e["syscall"]["name"] in NET_OPS.get(e.get("abi"), {})]


def check_net_invariants(c: Checker, events: list[dict]) -> None:
    ne = nets(events)
    c.ok(ne, f"có {len(ne)} event mạng")
    bad = [(e["abi"], e["syscall"]["name"], e["syscall"]["id"]) for e in ne
           if NET_OPS[e["abi"]][e["syscall"]["name"]] != e["syscall"]["id"]]
    c.ok(not bad, "event mạng: số theo bảng của chính ABI" + (f" — sai {bad[:3]}" if bad else ""))
    wrong = [e["sequence"] for e in ne if e.get("operation") != NET_OPERATION[e["syscall"]["name"]]]
    c.ok(not wrong, "operation khớp syscall (socket/accept: null; send*: network.sendmsg)"
         + (f" — sai {wrong[:3]}" if wrong else ""))
    nodest = [e["sequence"] for e in ne if e["syscall"]["name"] in SENDS
              and e["target"].get("daddr") is None and e["target"].get("path") is None
              and not e.get("extraction_error")]
    c.ok(not nodest, "không có event gửi nào thiếu đích (gửi trên socket đã connect chỉ được đếm)")
    proto = [e["sequence"] for e in ne if (e["target"].get("socket") or {}).get("family") in ("inet", "inet6")
             and PROTO_OF_TYPE.get(e["target"]["socket"]["type"]) not in (None, e["target"]["socket"]["protocol"])]
    c.ok(not proto, "socket do nhân resolve: protocol khớp type (stream↔tcp, dgram↔udp)")


def check_netops(c: Checker, events: list[dict], abi: str, port: int) -> None:
    check_net_invariants(c, events)
    ne = [e for e in nets(events) if e["abi"] == abi]
    ids = NET_OPS[abi]

    def name(n):
        return [e for e in ne if e["syscall"]["name"] == n]

    def t(e):
        return e["target"]

    def sk(e):
        return t(e).get("socket") or {}

    c.ok(all(e["syscall"]["id"] == ids[e["syscall"]["name"]] for e in ne),
         f"mọi event mạng của {abi} mang số theo bảng {abi} (socket={ids['socket']}, connect={ids['connect']})")
    so = name("socket")
    c.ok(so and t(so[0])["family"] == "inet" and t(so[0])["sock_type"] == "stream"
         and sk(so[0]).get("protocol") == "tcp" and so[0]["operation"] is None,
         "[sock] socket(AF_INET, SOCK_STREAM): family=inet, sock_type=stream, socket.protocol=tcp, operation=null")
    conn = name("connect")
    ref = [e for e in conn if t(e).get("dport") == 1 and not t(e).get("addr_retry")]
    c.ok(len(ref) == 1 and ref[0]["syscall"]["return_value"] == -111 and t(ref[0])["daddr"] == "127.0.0.1",
         "[refused] connect 127.0.0.1:1 -> -111, daddr/dport từ sockaddr (sin_port network order)")
    bd = name("bind")
    lst = name("listen")
    if c.ok(len(bd) == 1 and len(lst) == 1, "[bind0/listen] đúng một bind và một listen"):
        c.ok(t(bd[0])["dport"] == 0 and sk(bd[0]).get("lport") == port,
             f"[bind0] user khai port 0, nhân chọn lport={sk(bd[0]).get('lport')} = port helper {port}")
        c.ok(t(lst[0])["backlog"] == 7 and sk(lst[0]).get("lport") == port and sk(lst[0]).get("laddr") == "127.0.0.1",
             f"[listen] backlog=7, socket.lport={sk(lst[0]).get('lport')} (skc_num HOST order) = {port}")
    cli = [e for e in conn if t(e).get("dport") == port and e["syscall"]["return_value"] == 0]
    acc = name("accept") + name("accept4")
    if c.ok(len(cli) == 2 and len(acc) == 2, f"[cli/acc] 2 client connect tới {port} và accept + accept4 ({len(cli)}/{len(acc)})"):
        c.ok(all(sk(e).get("rport") == port for e in cli),
             f"[cli] socket.rport của client = {port} (skc_dport NETWORK order đã ntohs)")
        c.ok(sorted(sk(e).get("rport") for e in acc) == sorted(sk(e).get("lport") for e in cli),
             f"[acc] rport của accept {sorted(sk(e).get('rport') for e in acc)} = lport của client "
             f"{sorted(sk(e).get('lport') for e in cli)} (peer do nhân resolve)")
        c.ok(all(sk(e).get("lport") == port and sk(e).get("raddr") == "127.0.0.1"
                 and e["operation"] is None and t(e)["fd"] == t(lst[0])["fd"] for e in acc),
             "[acc] lport = port listen, raddr=127.0.0.1, fd tham số = fd listen, operation=null")
    snd = {e["syscall"]["name"]: e for e in ne if e["syscall"]["name"] in SENDS and t(e).get("family") == "inet"}
    for n, want in (("sendto", 47002), ("sendmsg", 47003), ("sendmmsg", 47004)):
        e = snd.get(n)
        c.ok(e is not None and t(e)["daddr"] == "127.0.0.1" and t(e)["dport"] == want
             and e["operation"] == "network.sendmsg" and sk(e).get("protocol") == "udp",
             f"[{n}] đích 127.0.0.1:{want}" + (" (msghdr theo ABI: compat con trỏ 32-bit, namelen offset 4)"
                                               if n != "sendto" else ""))
    mm = snd.get("sendmmsg")
    if mm:
        c.ok(t(mm)["vlen"] == 2 and t(mm)["addrs_truncated"] is True,
             "[sendmmsg] vlen=2, addrs_truncated=true (chỉ thu đích của message đầu)")
    leak = [e["sequence"] for e in ne if t(e).get("dport") == 47006 and e["syscall"]["name"] in SENDS]
    m = events[-1].get("metrics") or {}
    want_nodest = 2 if abi == "aarch64" else 1
    c.ok(not leak and m.get("send_nodest", 0) >= want_nodest,
         f"[nodest] gửi trên UDP đã connect (47006) không sinh event; send_nodest={m.get('send_nodest')} "
         f"≥ {want_nodest} ({'send()->sendto(NULL) + sendmsg' if abi == 'aarch64' else 'sendmsg; send() là syscall send riêng, không chọn'})")
    v6 = [e for e in ne if t(e).get("family") == "inet6" and e["syscall"]["name"] == "sendto"]
    c.ok(len(v6) == 1 and t(v6[0])["daddr"] == "::1" and t(v6[0])["dport"] == 47007,
         "[v6] sendto [::1]:47007: family=inet6, sin6_port network order")
    ux = [e for e in conn if t(e).get("family") == "unix"]
    c.ok(any(t(e)["path"] == "/tmp/kis-khong-ton-tai.sock" and t(e)["abstract"] is False
             and e["syscall"]["return_value"] == -2 for e in ux)
         and any(t(e)["path"] == "@kis-abstract" and t(e)["abstract"] is True for e in ux),
         "[unix] path thường và abstract (@kis-abstract) giải mã đúng")
    bad = [e for e in conn if e["syscall"]["return_value"] == -14]
    c.ok(len(bad) == 1 and "read_user" in (bad[0].get("extraction_error") or "") and t(bad[0])["family"] is None,
         "[bad] sockaddr 0x1: -14, read_user, không giải mã family")
    f17 = [e for e in conn if t(e).get("family_nr") == 17]
    c.ok(len(f17) == 1 and f17[0]["syscall"]["return_value"] == -97 and t(f17[0])["daddr"] is None
         and t(f17[0])["family"] == "packet",
         "[fam17] family 17 lên socket inet: -97, chỉ có family, không giải mã địa chỉ")
    rt = [e for e in conn if t(e).get("addr_retry")]
    c.ok(len(rt) == 1 and t(rt[0])["daddr"] == "127.0.0.1" and t(rt[0])["dport"] == 1
         and rt[0].get("extraction_error") is None and m.get("addr_retry_ok", 0) >= 1,
         f"[retry] sockaddr trong trang chưa chạm đọc lại tại exit: addr_retry, addr_retry_ok={m.get('addr_retry_ok')}")
    c.ok(m.get("pend_miss") == 0, f"pend_miss={m.get('pend_miss')}")
    c.ok(m.get("events_net") == len(nets(events)), f"events_net={m.get('events_net')} khớp {len(nets(events))}")


def check_net_unsel(c: Checker, events: list[dict]) -> None:
    c.ok(events[0].get("syscalls") == "execve", f"bộ chọn chỉ execve ({events[0].get('syscalls')})")
    m = events[-1].get("metrics") or {}
    c.ok(not nets(events) and m.get("events_net") == 0 and m.get("send_nodest") == 0,
         f"0 event mạng, send_nodest=0 khi nhóm mạng không được chọn ({len(nets(events))})")


def check_httpd_net(c: Checker, events: list[dict], watch: set[int]) -> None:
    acc = [e for e in nets(events) if e["process"]["tgid"] in watch and e["syscall"]["name"] in ("accept", "accept4")]
    c.ok(bool(watch) and events[0].get("target_exe", "").endswith("/bin/httpd"),
         f"--exe httpd resolve được {len(watch)} instance")
    if c.ok(acc, f"httpd accept {len(acc)} kết nối"):
        sk = [e["target"].get("socket") or {} for e in acc]
        c.ok(all(e["abi"] == "arm-eabi" and e["syscall"]["id"] == NET_OPS["arm-eabi"][e["syscall"]["name"]]
                 for e in acc), "accept của httpd từ task arm-eabi, số theo bảng ARM EABI")
        c.ok(all(s.get("protocol") == "tcp" and s.get("raddr") and s.get("rport", 0) > 0 and s.get("lport", 0) > 0
                 for s in sk),
             f"peer do nhân resolve: {sorted({(str(s.get('raddr')), s.get('lport') or 0) for s in sk})}")
        c.ok(len({s.get("lport") for s in sk}) == 1, "mọi accept trên cùng port listen của httpd")


def check_max(c: Checker, events: list[dict], n: int) -> None:
    sc, stop = syscalls(events), events[-1]
    c.ok(events[0].get("max_events") == n, f"agent nhận --max-events {n}")
    c.ok(len(sc) == n, f"đúng {n} event syscall được in ({len(sc)})")
    c.ok(stop.get("reason") == "max_events", f"dừng với reason={stop.get('reason')} (cần max_events)")
    c.ok((stop.get("metrics") or {}).get("events_over_limit", 0) >= 1,
         "event vượt ngưỡng được đếm (events_over_limit ≥ 1), không in")


def check(case: str, text: str, helper: str = "", stat: dict | None = None,
          port: int = 0, pids: set[int] | None = None) -> Checker:
    c = Checker()
    events, perr = parse(text)
    watch = check_common(c, events, perr, expect_loss=case == "loss")
    if not events or c.failed and not watch and case != "none":
        return c
    if case == "exec32":
        check_exec(c, events, "arm-eabi", helper)
    elif case == "exec64":
        check_exec(c, events, "aarch64", helper)
    elif case == "argv32":
        check_argv(c, events, "arm-eabi")
    elif case == "argv64":
        check_argv(c, events, "aarch64")
    elif case == "none":
        check_none(c, events, watch)
    elif case == "httpd":
        check_httpd(c, events, watch)
    elif case == "max5":
        check_max(c, events, 5)
    elif case in ("sel32", "sel64"):
        check_sel(c, events, "arm-eabi" if case == "sel32" else "aarch64")
    elif case in ("all32", "all64"):
        check_all(c, events, "arm-eabi" if case == "all32" else "aarch64")
    elif case == "loss":
        check_loss(c, events)
    elif case == "health":
        check_none(c, events, watch)
        check_health(c, events)
    elif case == "httpd-default":
        check_httpd_default(c, events, watch, pids)
    elif case == "exec32fw":
        check_exec32fw(c, events)
    elif case in ("fileops32", "fileops64"):
        check_fileops(c, events, "arm-eabi" if case == "fileops32" else "aarch64", stat or {}, helper)
    elif case == "fw32":
        check_fw32(c, events, stat or {})
    elif case == "fileops-unsel":
        check_unsel(c, events)
    elif case in ("netops32", "netops64"):
        check_netops(c, events, "arm-eabi" if case == "netops32" else "aarch64", port)
    elif case == "net-unsel":
        check_net_unsel(c, events)
    elif case == "httpd-net":
        check_httpd_net(c, events, watch)
    else:
        c.ok(False, f"ca không biết: {case}")
    return c


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("case")
    ap.add_argument("file", nargs="?")
    ap.add_argument("--helper", default="")
    ap.add_argument("--stat", help="file '<path> <st_dev> <ino>' chụp trong guest (ca P1-S3)")
    ap.add_argument("--port", type=int, default=0, help="port listen helper in ra (ca netops)")
    ap.add_argument("--pids", default="", help="pidof httpd chụp trong guest (httpd-default ở bộ lọc lineage)")
    a = ap.parse_args(argv)
    if a.case == "long-args":
        print(" ".join(LONG_ARGS))
        return 0
    if not a.file:
        ap.error("thiếu FILE")
    c = check(a.case, Path(a.file).read_text(errors="replace"), a.helper,
              load_stat(a.stat) if a.stat else None, a.port, {int(p) for p in a.pids.split()})
    for ok, msg in c.results:
        print(f"  {'PASS' if ok else 'FAIL'}  [{a.case}] {msg}")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
