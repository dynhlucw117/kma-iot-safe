#!/usr/bin/env python3
"""Kiểm event JSONL vòng đời nhãn lineage (P2-S3, gộp S4) của `kis_agent observe --service`.

  check_life.py CASE FILE.jsonl --log LOG [--a1 A1.jsonl] [--procstat STAT]  # exit 1 nếu FAIL
  check_life.py router LOG

Nguồn độc lập: log helper ("life ROLE pid=N ppid=M start=T hz=H mono=NS", mốc "life NAME pid=N
mono=NS", "seed TAG ROLE pid=N ..." của mode hold), /proc/<pid>/stat chụp trong guest. Tiến trình
định danh bằng khóa {tgid, start_ns}: start_ns của event đổi sang tick (start_ns·hz/1e9) phải khớp
starttime trong log. Không tin cờ của agent khi kết luận được từ event; bộ đếm chỉ dùng cho điều
event không cho biết (corr_stale, proc_exit_dethread).

Bất biến chung (mọi ca có event stopped): schema + bất biến lineage của check_observe; mọi event
có start_ns; event depth 0 có start_ns = root_start_ns; mỗi khóa có tối đa một process.exit, chỉ
cho leader; events_process_exit khớp số event lifecycle; mọi health running/stopped có census
không lỗi và census svc-test nhất quán (tasks ≥ procs); create_fail = 0. No-leak theo svc-test
(census svc-test = 0 khi cây thoát hẳn) kiểm ở từng ca. KHÔNG dùng định danh đếm toàn cục
exec_root+fork+seed−freed=census.tasks: gộp httpd thoáng qua của firmware và không nguyên tử
dưới churn nặng (bộ đếm freed và census đo lệch nhau một task).

CASE:
  exit-free   churn (AC-SVC-003, FR-SVC-005): mỗi tiến trình đúng một process.exit, code/signal
              đúng cách kết thúc, lineage đúng gốc; không có process.exit cho thread; không có
              event nào ngoài cây churn (âm: /bin/true ngoài lineage); census khi giữ zombie = 2,
              sau khi reap = 1, sau khi gốc thoát = 0.
  reuse64 | reuse32  PID reuse (AC-SVC-004, FR-SVC-006): tiến trình KHÔNG liên quan nhận lại PID
              của con đã thoát -> 0 event; gốc tự lấy lại PID con thứ hai bằng clone3(set_tid) ->
              con mới có nhãn mới (depth 1), tách khỏi khóa cũ cùng tgid.
  reuse-corr  corr theo TID: thread exec bỏ lại corr[T], con mới nhận lại T -> corr_stale ≥ 1,
              không event nào của con mang nr execve cũ; openat của con giải mã đúng.
  restart     dịch vụ test bị kill theo session rồi khởi động lại (PID mới, rồi đúng PID cũ bằng
              set_tid): mỗi instance một (root_tgid, root_start_ns), event không lẫn giữa các
              instance, thành viên bị kill có process.exit signal 15, census = 0 giữa các lần.
  agent-restart  A1 (--a1, bị kill -9) gắn nhãn live; A2 seed lại đúng nhãn cho mọi khóa còn sống;
              bản copy khác inode chạy trong khoảng hở -> 0 event; httpd seeded khớp /proc.
  router      log curl router chạy nền suốt s12: mọi mã 2xx/3xx (NFR-001).
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "observer"))
import check_observe as co  # noqa: E402

SVC = "svc-test"
NS = 1_000_000_000
ABI = {"exit-free": "aarch64", "reuse64": "aarch64", "reuse32": "arm-eabi",
       "reuse-corr": "aarch64", "restart": "aarch64", "agent-restart": "aarch64"}
EXECVE = {"execve", "execveat"}

LIFE = re.compile(r"^life (\S+) pid=(\d+) ppid=(\d+) start=(\d+) hz=(\d+) mono=(\d+)", re.M)
MARK = re.compile(r"^life (\S+) pid=(\d+) mono=(\d+)$", re.M)
SPAWNED = re.compile(r"^life spawned k=(\d+) pid=(\d+) kind=(\d+)", re.M)
THREAD = re.compile(r"^life thread pid=(\d+) tid=(\d+)", re.M)
SETTID = re.compile(r"^life (settid2?|corrtid) want=(\d+) pid=(-?\d+) errno=(\d+)", re.M)
SEED = re.compile(r"^seed (\S+) (\S+) pid=(\d+) ppid=(\d+) sid=(\d+)", re.M)


# ------------------------------------------------------------------ nguồn độc lập
def life_procs(text: str) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for m in LIFE.finditer(text):
        out.setdefault(m.group(1), []).append(
            {"pid": int(m.group(2)), "ppid": int(m.group(3)), "start": int(m.group(4)),
             "hz": int(m.group(5)), "mono": int(m.group(6))})
    return out


def marks(text: str) -> dict[str, int]:
    return {m.group(1): int(m.group(3)) for m in MARK.finditer(text)}


def settids(text: str) -> dict[str, tuple[int, int, int]]:
    return {m.group(1): (int(m.group(2)), int(m.group(3)), int(m.group(4))) for m in SETTID.finditer(text)}


def seed_roles(text: str) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for m in SEED.finditer(text):
        out.setdefault(m.group(1), {})[m.group(2)] = int(m.group(3))
    return out


def ticks(ns: int, hz: int) -> int:
    return ns * hz // NS


# ------------------------------------------------------------------ event
def key(e: dict) -> tuple[int, int]:
    return e["process"]["tgid"], e["process"].get("start_ns", -1)


def lin(e: dict) -> dict:
    return e["process"].get("lineage") or {}


def evs(events: list[dict]) -> list[dict]:
    """Event từ BPF (syscall + lifecycle)."""
    return co.syscalls(events) + co.lifecycle(events)


def of_proc(events: list[dict], p: dict) -> list[dict]:
    """Event của tiến trình p (log helper): cùng tgid và start_ns khớp starttime của log."""
    return [e for e in evs(events) if e["process"]["tgid"] == p["pid"]
            and ticks(e["process"].get("start_ns", 0), p["hz"]) == p["start"]]


def exits_of(events: list[dict], p: dict) -> list[dict]:
    return [e for e in of_proc(events, p) if e.get("event_type") == "lifecycle"]


def running(events: list[dict]) -> list[dict]:
    return co.health(events, "running")


def svc_census(h: dict, svc: str = SVC) -> tuple[int, int]:
    b = (h.get("census") or {}).get("by_service", {}).get(svc) or {}
    return b.get("tasks", -1), b.get("procs", -1)


def svc_root_keys(events: list[dict], svc: str = SVC) -> set[tuple[int, int]]:
    """Gốc dịch vụ từ EVENT theo service_id (không qua bộ đếm toàn cục lineage_exec_root, vốn gộp
    mọi dịch vụ gồm httpd thoáng qua): tập (root_tgid, root_start_ns) của các event dịch vụ đó."""
    return {(e["process"]["root_tgid"], lin(e)["root_start_ns"])
            for e in evs(events) if e.get("service_id") == svc}


def metrics(events: list[dict]) -> dict:
    return events[-1].get("metrics") or {}


def check_life_invariants(c: co.Checker, events: list[dict], abi: str | None) -> None:
    """Bất biến P2-S3 cho mọi run có đủ started/stopped."""
    ev = evs(events)
    lc = co.lifecycle(events)
    c.ok(all(e["process"].get("start_ns", 0) > 0 for e in ev), f"{len(ev)} event đều có process.start_ns > 0")
    bad = [e["sequence"] for e in ev if lin(e).get("depth") == 0
           and e["process"].get("start_ns") != lin(e).get("root_start_ns")]
    c.ok(not bad, "event depth 0 có start_ns = root_start_ns (gốc chính là tiến trình đó)"
         + (f" — sai {bad[:3]}" if bad else ""))
    bad = [e["sequence"] for e in lc if e.get("operation") != "process.exit" or e.get("syscall") is not None
           or e["process"]["pid"] != e["process"]["tgid"] or not lin(e)]
    c.ok(not bad, f"{len(lc)} event lifecycle: process.exit, syscall null, chỉ leader, có lineage"
         + (f" — sai {bad[:3]}" if bad else ""))
    keys = [key(e) for e in lc]
    dup = sorted({k for k in keys if keys.count(k) > 1})
    c.ok(not dup, "mỗi khóa {tgid, start_ns} tối đa một process.exit" + (f" — trùng {dup[:3]}" if dup else ""))
    if abi:                             # httpd (đăng ký kèm ở restart/agent-restart) là arm-eabi
        bad = sorted({e["abi"] for e in ev if e.get("service_id") == SVC and e.get("abi") != abi})
        c.ok(not bad, f"mọi event {SVC} abi={abi}" + (f" — lạ {bad}" if bad else ""))
    m = metrics(events)
    c.ok(m.get("events_process_exit") == len(lc),
         f"events_process_exit={m.get('events_process_exit')} khớp {len(lc)} event lifecycle")
    hs = running(events) + co.health(events, "stopped")
    bad = [h["sequence"] for h in hs if not h.get("census") or h["census"].get("error") is not None]
    c.ok(hs and not bad, f"{len(hs)} health running/stopped có census không lỗi" + (f" — sai {bad[:3]}" if bad else ""))
    # census svc-test nội bộ nhất quán (tasks ≥ procs ≥ 0) ở mọi health. No-leak tất định theo
    # svc-test (census svc = 0 khi cây thoát hẳn) kiểm ở từng ca (exit-free/reuse/restart). KHÔNG
    # dùng định danh đếm toàn cục created−freed=census.tasks: nó gộp httpd thoáng qua của firmware
    # và không nguyên tử dưới churn nặng (đo census và bộ đếm freed lệch nhau một task).
    badc = [h["sequence"] for h in hs
            for t, p in [svc_census(h)] if p >= 0 and not (t >= p)]   # (-1,-1) = svc-test vắng: bỏ qua
    c.ok(not badc, f"census {SVC} nhất quán tasks ≥ procs ở mọi health có {SVC}"
         + (f" — sai {badc[:3]}" if badc else ""))
    c.ok(m.get("lineage_create_fail") == 0, f"lineage_create_fail={m.get('lineage_create_fail')}")


def expect_exit(c: co.Checker, events: list[dict], what: str, p: dict, code: int | None,
                sig: int | None, root: dict, depth: int) -> None:
    ex = exits_of(events, p)
    if not c.ok(len(ex) == 1, f"{what} {p['pid']}: đúng một process.exit ({len(ex)})"):
        return
    x, ln = ex[0], lin(ex[0])
    got = (x["exit"]["code"], x["exit"]["signal"])
    c.ok(got == (code, sig), f"{what} {p['pid']}: exit code/signal {got} = {(code, sig)}")
    c.ok(x.get("service_id") == SVC and x["process"]["root_tgid"] == root["pid"]
         and ticks(ln["root_start_ns"], root["hz"]) == root["start"] and ln["depth"] == depth,
         f"{what} {p['pid']}: process.exit mang lineage {SVC}/gốc {root['pid']}/depth {depth}")


# ------------------------------------------------------------------ exit-free
def check_exit_free(c: co.Checker, events: list[dict], log: str) -> None:
    P, mk = life_procs(log), marks(log)
    if not c.ok(len(P.get("root", [])) == 1 and P.get("child") and P.get("grandchild")
                and {"zombie-hold", "zombie-reaped", "root-exit"} <= set(mk),
                f"log churn đủ gốc/con/cháu và mốc ({sorted(P)}, {sorted(mk)})"):
        return
    root = P["root"][0]
    kinds = {int(m.group(2)): (int(m.group(1)), int(m.group(3))) for m in SPAWNED.finditer(log)}
    threads = {int(m.group(2)) for m in THREAD.finditer(log)}
    procs = [root] + P["child"] + P["grandchild"]
    expect_exit(c, events, "gốc", root, 7, None, root, 0)
    for ch in P["child"]:
        k, kind = kinds.get(ch["pid"], (-1, -1))
        code, sig = {0: (10 + k, None), 1: (10 + k, None), 2: (None, 15), 3: (None, 9)}.get(kind, (-1, -1))
        expect_exit(c, events, f"con kind {kind}", ch, code, sig, root, 1)
    for g in P["grandchild"]:
        expect_exit(c, events, "cháu /bin/true", g, 0, None, root, 2)
    lc = co.lifecycle(events)
    c.ok(threads and not [e for e in lc if e["process"]["pid"] in threads],
         f"không có process.exit cho thread {sorted(threads)} (chỉ leader)")
    foreign = sorted({key(e) for e in evs(events)} - {key(e) for p in procs for e in of_proc(events, p)})
    c.ok(not foreign, f"mọi event thuộc cây churn ({len(procs)} tiến trình); /bin/true ngoài lineage 0 event"
         + (f" — lạ {foreign[:3]}" if foreign else ""))
    hs = running(events)
    rexit = next((e["monotonic_ns"] for e in exits_of(events, root)), mk["root-exit"])
    for name, lo, hi, want in (("giữ zombie", mk["zombie-hold"] + NS, mk["zombie-reaped"], (2, 2)),
                               ("sau reap", mk["zombie-reaped"] + NS, mk["root-exit"], (1, 1)),
                               ("sau khi gốc thoát", rexit + 3 * NS // 2, float("inf"), (0, 0))):
        win = [h for h in hs if lo <= h["monotonic_ns"] <= hi]
        got = sorted({svc_census(h) for h in win})
        c.ok(win and got == [want], f"census {SVC} {name}: {len(win)} health, (tasks, procs) = {got} (cần {want})")
    c.ok(svc_census(events[-1]) == (0, 0), f"census lúc dừng {SVC} = {svc_census(events[-1])} (0, 0)")
    c.ok(len(svc_root_keys(events)) == 1, f"gốc {SVC} (từ event) = {len(svc_root_keys(events))} (cần 1)")


# ------------------------------------------------------------------ reuse
def check_reuse(c: co.Checker, events: list[dict], log: str) -> None:
    P, st = life_procs(log), settids(log)
    need = ("root", "old1", "old2", "new2", "probe")
    if not c.ok(all(len(P.get(r, [])) == 1 for r in need), f"log reuse đủ {need} ({sorted(P)})"):
        return
    root, old1, old2, new2, probe = (P[r][0] for r in need)
    c.ok(st.get("settid", (0, -1, 1))[1] == old1["pid"] == probe["pid"] and st["settid"][2] == 0,
         f"tiến trình KHÔNG liên quan nhận lại PID {old1['pid']} bằng clone3 set_tid ({st.get('settid')})")
    c.ok(st.get("settid2", (0, -1, 1))[1] == old2["pid"] == new2["pid"] and st["settid2"][2] == 0,
         f"gốc lấy lại PID {old2['pid']} bằng clone3 set_tid ({st.get('settid2')})")
    # âm: PID cũ có nhãn, chủ mới không liên quan
    c.ok(of_proc(events, old1), f"old1 {old1['pid']} có event (nhãn live)")
    expect_exit(c, events, "old1", old1, 0, None, root, 1)
    same = {key(e) for e in evs(events) if e["process"]["tgid"] == old1["pid"]}
    c.ok(len(same) == 1 and not of_proc(events, probe),
         f"PID {old1['pid']}: chỉ khóa của old1 ({sorted(same)}); probe (start {probe['start']}) 0 event, "
         "không thừa hưởng nhãn (AC-SVC-004)")
    # dương: cùng tgid, hai khóa, nhãn mới tách khỏi nhãn cũ
    k2 = sorted({key(e) for e in evs(events) if e["process"]["tgid"] == old2["pid"]}, key=lambda k: k[1])
    if c.ok(len(k2) == 2, f"PID {old2['pid']}: hai khóa start_ns khác nhau ({k2})"):
        c.ok(ticks(k2[0][1], old2["hz"]) == old2["start"] and ticks(k2[1][1], new2["hz"]) == new2["start"],
             "khóa cũ khớp starttime old2, khóa mới khớp starttime new2")
        ev_new = [e for e in evs(events) if key(e) == k2[1]]
        c.ok(ev_new and all(lin(e).get("depth") == 1 and lin(e).get("origin") == "fork"
                            and lin(e).get("source") == "live" and e["process"]["root_tgid"] == root["pid"]
                            and ticks(lin(e)["root_start_ns"], root["hz"]) == root["start"] for e in ev_new),
             f"new2: {len(ev_new)} event nhãn MỚI kế thừa từ gốc (depth 1, fork, live)")
        ev_old = [e for e in evs(events) if key(e) == k2[0]]
        c.ok(ev_old and max(e["monotonic_ns"] for e in ev_old) <= min(e["monotonic_ns"] for e in ev_new),
             "mọi event của khóa cũ trước mọi event của khóa mới (không lẫn)")
    expect_exit(c, events, "old2", old2, 0, None, root, 1)
    expect_exit(c, events, "new2", new2, 0, None, root, 1)
    known = {key(e) for p in (root, old1, old2, new2) for e in of_proc(events, p)}
    foreign = sorted({key(e) for e in evs(events)} - known)
    c.ok(not foreign, "mọi event thuộc gốc/old1/old2/new2" + (f" — lạ {foreign[:3]}" if foreign else ""))
    c.ok(svc_census(events[-1]) == (0, 0), f"census lúc dừng {SVC} = {svc_census(events[-1])}")


# ------------------------------------------------------------------ reuse-corr
def check_reuse_corr(c: co.Checker, events: list[dict], log: str) -> None:
    P, st = life_procs(log), settids(log)
    threads = [int(m.group(2)) for m in THREAD.finditer(log)]
    if not c.ok(all(len(P.get(r, [])) == 1 for r in ("root", "image", "newT")) and len(threads) == 1,
                f"log threxec đủ root/image/newT + thread ({sorted(P)}, {threads})"):
        return
    root, image, newt, t = P["root"][0], P["image"][0], P["newT"][0], threads[0]
    c.ok(image["pid"] == root["pid"], f"image sau exec mang PID leader {root['pid']} (de_thread)")
    c.ok(st.get("corrtid", (0, -1, 1))[1] == t == newt["pid"] and st["corrtid"][2] == 0,
         f"con mới nhận lại TID {t} của thread đã exec ({st.get('corrtid')})")
    sc = co.syscalls(events)
    c.ok(any(e["process"]["pid"] == t and e["process"]["tgid"] == root["pid"] and e["syscall"]["name"] in EXECVE
             for e in sc), f"thread {t} exec (event execve tại entry): corr[{t}] bị bỏ lại")
    mine = of_proc(events, newt)
    bad = [e["sequence"] for e in mine if e.get("event_type") == "syscall" and e["syscall"]["name"] in EXECVE]
    c.ok(not bad, f"con mới ({t}, start {newt['start']}): không event nào mang nr execve của entry cũ"
         + (f" — sai {bad}" if bad else ""))
    c.ok(any(e.get("operation") == "file.read" and e["syscall"]["name"] == "openat"
             and e["syscall"]["phase"] == "exit" for e in mine),
         f"con mới: openat giải mã đúng tại sys_exit ({len(mine)} event)")
    expect_exit(c, events, "con mới", newt, 0, None, root, 1)
    c.ok(len(exits_of(events, root)) == 1, "gốc: đúng một process.exit (leader cũ bị zap trong de_thread không phát)")
    m = metrics(events)
    c.ok(m.get("corr_stale", 0) >= 1, f"corr_stale={m.get('corr_stale')} ≥ 1")
    c.ok(m.get("proc_exit_dethread", 0) >= 1, f"proc_exit_dethread={m.get('proc_exit_dethread')} ≥ 1")
    c.ok(m.get("exit_without_entry", 0) >= 1,
         f"exit_without_entry={m.get('exit_without_entry')} ≥ 1 (sys_exit của exec từ thread mang TID leader)")


# ------------------------------------------------------------------ restart
def check_restart(c: co.Checker, events: list[dict], log: str) -> None:
    roles, mk = seed_roles(log), marks(log)
    tags = [t for t in ("r1", "r2", "r3") if t in roles and f"start-{t}" in mk and f"killed-{t}" in mk]
    if not c.ok(tags[:2] == ["r1", "r2"], f"log restart có ít nhất r1, r2 kèm mốc ({tags})"):
        return
    sv = [e for e in evs(events) if e.get("service_id") == SVC]
    inst = sorted({(e["process"]["root_tgid"], lin(e)["root_start_ns"]) for e in sv}, key=lambda i: i[1])
    if not c.ok(len(inst) == len(tags), f"{len(tags)} lần khởi động -> {len(inst)} instance (root_tgid, root_start_ns): {inst}"):
        return
    c.ok(len(svc_root_keys(events)) == len(tags), f"gốc {SVC} (từ event) = {len(svc_root_keys(events))} = {len(tags)}")
    for i, t in enumerate(tags):
        r, s = inst[i]
        lo, hi = mk[f"start-{t}"], mk[f"killed-{t}"]
        c.ok(r == roles[t]["root"], f"{t}: gốc mới live có root_tgid {r} = pid gốc trong log")
        mine = [e for e in sv if lin(e)["root_start_ns"] == s]
        c.ok(all(lo <= e["monotonic_ns"] <= hi and e["process"]["root_tgid"] == r for e in mine),
             f"{t}: {len(mine)} event của instance nằm trong [khởi động, bị kill] của chính nó (không lẫn)")
        c.ok({0, 1, 2, 3} <= {lin(e)["depth"] for e in mine}, f"{t}: có event ở depth 0..3 (gốc, con, cháu sh, cat)")
        for role in ("root", "child", "grandchild"):
            pid = roles[t][role]
            ex = [e for e in mine if e.get("event_type") == "lifecycle" and e["process"]["tgid"] == pid]
            c.ok(len(ex) == 1 and ex[0]["exit"]["signal"] in (9, 15),
                 f"{t} {role} {pid}: một process.exit chết do tín hiệu, lineage của instance "
                 f"({[x['exit'] for x in ex]})")
        if i + 1 < len(tags):
            gap = [h for h in running(events) if hi + NS <= h["monotonic_ns"] <= mk[f"start-{tags[i + 1]}"]]
            c.ok(gap and all(svc_census(h) == (0, 0) for h in gap),
                 f"census {SVC} giữa {t} và {tags[i + 1]}: {sorted({svc_census(h) for h in gap})} (0, 0)")
    if "r3" in tags:
        c.ok(inst[2][0] == inst[0][0] and inst[2][1] != inst[0][1],
             f"r3 khởi động lại ĐÚNG PID cũ {inst[0][0]}: root_tgid trùng, root_start_ns khác "
             f"({inst[0][1]} ≠ {inst[2][1]})")
    c.ok(svc_census(events[-1]) == (0, 0),
         f"census {SVC} lúc dừng = {svc_census(events[-1])} (0, 0) — mọi instance đã kill, không rò")
    check_httpd_census(c, events)


def check_httpd_census(c: co.Checker, events: list[dict]) -> None:
    hs = running(events)
    got = sorted({svc_census(h, "httpd")[1] for h in hs})
    c.ok(hs and min(got) >= 1, f"httpd có nhãn trong mọi health running (procs {got})")


# ------------------------------------------------------------------ agent-restart
def httpd_procs(stat: str) -> dict[int, tuple[int, int]]:
    """/proc/<pid>/stat của các httpd chụp trong guest -> {pid: (ppid, starttime)}."""
    out = {}
    for line in stat.splitlines():
        if ")" not in line:
            continue
        pid = int(line.split(" ", 1)[0])
        rest = line.rsplit(")", 1)[1].split()   # sau "comm)": state ppid ... starttime(field 22)
        out[pid] = (int(rest[1]), int(rest[19]))
    return out


def stable_httpd(stat: str) -> tuple[int, int] | None:
    """httpd ổn định = instance sống lâu nhất (starttime nhỏ nhất) trong snapshot /proc. httpd
    thoáng qua do firmware sinh ra (crash-loop) khởi động muộn hơn nên start lớn hơn -> bỏ qua.
    (Firmware chạy httpd dưới supervisor nên ppid có thể ≠ 1; dùng tuổi thọ, không dùng ppid.)"""
    procs = httpd_procs(stat)
    if not procs:
        return None
    pid = min(procs, key=lambda p: procs[p][1])
    return pid, procs[pid][1]


def check_agent_restart(c: co.Checker, events: list[dict], a1: list[dict], log: str, stat: str) -> None:
    roles = seed_roles(log)
    if not c.ok("ar" in roles and {"root", "child", "grandchild"} <= set(roles["ar"]) and "arx" in roles,
                f"log có cây dịch vụ ar và bản copy arx ({sorted(roles)})"):
        return
    c.ok(a1 and a1[0].get("status") == "started" and not co.health(a1, "stopped"),
         "A1: started, không có stopped (bị kill -9)")
    lab1 = {}
    for e in evs(a1):
        if e.get("service_id") == SVC:
            lab1.setdefault(key(e), set()).add((e["process"]["root_tgid"], lin(e)["root_start_ns"], lin(e)["depth"]))
    c.ok(lab1 and all(lin(e).get("source") == "live" for e in evs(a1) if e.get("service_id") == SVC),
         f"A1: {len(lab1)} khóa {SVC} đều nhãn live")
    seeded = co.health(events, "seeded")
    sd = (seeded[0].get("seed") or {}) if seeded else {}
    c.ok(sd.get("converged") and sd.get("error") is None, f"A2 seed hội tụ, không lỗi ({sd.get('passes')} lượt)")
    lab2 = {}
    for e in evs(events):
        if e.get("service_id") == SVC:
            lab2.setdefault(key(e), set()).add((e["process"]["root_tgid"], lin(e)["root_start_ns"], lin(e)["depth"]))
    ar = roles["ar"]
    for role in ("root", "child", "grandchild"):
        pid = ar[role]
        k1 = [k for k in lab1 if k[0] == pid]
        k2 = [k for k in lab2 if k[0] == pid]
        c.ok(len(k1) == 1 and k1 == k2 and lab1[k1[0]] == lab2[k2[0]] and len(lab2[k2[0]]) == 1,
             f"{role} {pid}: A2 gắn lại đúng nhãn của A1 theo khóa {k1} -> {sorted(lab2.get(k2[0], set())) if k2 else None}")
    ev2 = [e for e in evs(events) if e.get("service_id") == SVC]
    old = [e for e in ev2 if e["process"]["tgid"] in (ar["root"], ar["child"], ar["grandchild"])]
    c.ok(old and all(lin(e)["source"] == "seeded" and lin(e)["origin"] == "seed" for e in old),
         f"A2: {len(old)} event của gốc/con/cháu nhãn seeded, origin seed")
    # cat (depth 3) đang chạy lúc seed được seed (origin seed); cat sinh sau seed kế thừa (fork)
    cats = [e for e in ev2 if lin(e)["depth"] == 3]
    c.ok(any(lin(e)["origin"] == "fork" for e in cats) and all(lin(e)["source"] == "seeded" for e in cats),
         f"A2: {len(cats)} event của cat depth 3 đều seeded, có cat sinh sau seed kế thừa (origin fork)")
    copy = set(roles["arx"].values())
    hit = sorted({e["process"]["tgid"] for e in evs(a1) + evs(events)} & copy)
    c.ok(not hit, f"bản copy khác inode (arx {sorted(copy)}) 0 event ở A1 và A2" + (f" — rò {hit}" if hit else ""))
    # httpd thật (gộp S4): CHỈ xét instance ổn định (ppid 1, sống lâu nhất, tra độc lập qua /proc).
    # httpd thoáng qua do firmware sinh ra (crash-loop, ppid != 1 hoặc start muộn) chỉ liệt kê, bỏ qua.
    st = stable_httpd(stat)
    if c.ok(st is not None, f"có httpd ổn định (sống lâu nhất) trong /proc ({httpd_procs(stat)})"):
        spid, sstart = st
        for name, run in (("A1", a1), ("A2", events)):
            h = [e for e in evs(run) if e.get("service_id") == "httpd"]
            roots = {(e["process"]["root_tgid"], lin(e)["root_start_ns"]) for e in h}
            mine = [e for e in h if e["process"]["root_tgid"] == spid]
            transient = sorted(r for r in roots if r[0] != spid)
            if transient:
                c.info(f"{name}: bỏ qua {len(transient)} httpd thoáng qua (firmware) gốc {transient}")
            c.ok(mine and all(lin(e)["source"] == "seeded" and e.get("tracking_state") == "complete"
                              and ticks(lin(e)["root_start_ns"], 100) == sstart for e in mine),
                 f"{name}: httpd ổn định pid {spid}: {len(mine)} event seeded/complete, "
                 f"root_start_ns khớp starttime /proc ({sstart})")
    check_httpd_census(c, events)


# ------------------------------------------------------------------ router
def check_router(c: co.Checker, text: str) -> None:
    codes = [ln.split()[-1] for ln in text.splitlines() if ln.strip()]
    bad = [x for x in codes if not re.fullmatch(r"[23]\d\d", x)]
    c.ok(len(codes) >= 10 and not bad,
         f"router trả 2xx/3xx suốt lượt s12: {len(codes)} request, mã {sorted(set(codes))}"
         + (f" — lỗi {bad[:5]}" if bad else ""))


def check(case: str, text: str, log: str = "", a1: str = "", stat: str = "") -> co.Checker:
    c = co.Checker()
    if case == "router":
        check_router(c, text)
        return c
    events, perr = co.parse(text)
    co.check_common(c, events, perr)
    if not events or events[-1].get("status") != "stopped":
        return c
    check_life_invariants(c, events, ABI.get(case))
    if case == "exit-free":
        check_exit_free(c, events, log)
    elif case in ("reuse64", "reuse32"):
        check_reuse(c, events, log)
    elif case == "reuse-corr":
        check_reuse_corr(c, events, log)
    elif case == "restart":
        check_restart(c, events, log)
    elif case == "agent-restart":
        a1ev, _ = co.parse(a1)
        check_agent_restart(c, events, a1ev, log, stat)
    else:
        c.ok(False, f"ca không biết: {case}")
    return c


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("case")
    ap.add_argument("file")
    ap.add_argument("--log", help="log helper (life/seed) và mốc của script")
    ap.add_argument("--a1", help="event của agent lần 1 (agent-restart)")
    ap.add_argument("--procstat", help="/proc/<pid>/stat của httpd chụp trong guest (agent-restart)")
    a = ap.parse_args(argv)

    def rd(p: str | None) -> str:
        return Path(p).read_text(errors="replace") if p else ""

    c = check(a.case, rd(a.file), rd(a.log), rd(a.a1), rd(a.procstat))
    for ok, msg in c.results:
        print(f"  {'PASS' if ok else 'FAIL'}  [{a.case}] {msg}")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
