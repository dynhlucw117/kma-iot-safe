#!/usr/bin/env python3
"""Kiểm event JSONL của `kis_agent observe --service` khi seed tiến trình có trước agent (P2-S2).

  check_seed.py seed FILE.jsonl --log LOG --procstat STAT     # exit 1 nếu có FAIL
  check_seed.py real FILE.jsonl --snap SNAP [--load LOAD]
  check_seed.py want --log LOG --procstat STAT                # (P5-S2) "tgid N" / "pid N" cần event

seed: các cây dựng bằng kis_exec_helper (hold/orphan/daemon/chain) chạy TRƯỚC agent; agent
      đăng ký svc-test (helper AArch64 trên rootfs) và svc-test32 (helper ARM32 trong chroot
      firmware), kèm --spawn một cây `hold` (nhãn live) và --seed-delay-ms. PID lấy từ log
      helper ("seed TAG ROLE pid=N ppid=M sid=S", "seed TAG thread pid=N tid=T"), khoảng cách
      tới init và starttime lấy từ /proc/<pid>/stat chụp trước agent (nguồn độc lập).
        tree64/tree32  (dương) gốc/thread/con/cháu seeded, origin seed, depth 0/0/1/2; thread
                       có root_start_ns của leader, khớp starttime /proc (USER_HZ 100); con của
                       cháu sinh sau agent: seeded, origin fork, depth 3
        daemon         (dương, quyết định b) D cha là init: gốc seeded depth 0
        orphan         (incomplete) cháu mồ côi cùng session gốc: incomplete, svc-test, depth 1
        nosess         (âm) mồ côi không có session của gốc: 0 event
        unrel          (âm) image khác inode: 0 event
        bound          chuỗi không liên quan: nút cách init > 16 bước -> incomplete, service null,
                       có trong incomplete_tasks; nút ≤ 16 -> 0 event
        live           (idempotent) cây --spawn giữ source=live; seed.already ≥ số tiến trình
                       của cây; lượt cuối 0 nhãn mới, converged
real: httpd thật (config/services.json): httpd seeded, depth 0, complete, có accept khi curl;
      0 event từ các daemon firmware chụp trước agent (exe dưới root firmware, trừ httpd và
      thành viên session của httpd). Số event, ringbuf_lost, load guest chỉ ghi lại.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "observer"))
import check_observe as co  # noqa: E402

SVC64, SVC32 = "svc-test", "svc-test32"
USER_HZ = 100
NS_PER_TICK = 1_000_000_000 // USER_HZ
SEED_DEPTH = 16


# ------------------------------------------------------------------ nguồn độc lập
def seed_log(text: str) -> tuple[dict, dict]:
    """-> ({tag: {role: pid}}, {tag: [tid thread]})"""
    roles: dict[str, dict[str, int]] = {}
    threads: dict[str, list[int]] = {}
    for m in re.finditer(r"^seed (\S+) (\S+) pid=(\d+) ppid=(\d+) sid=(\d+)", text, re.M):
        roles.setdefault(m.group(1), {})[m.group(2)] = int(m.group(3))
    for m in re.finditer(r"^seed (\S+) thread pid=(\d+) tid=(\d+)", text, re.M):
        threads.setdefault(m.group(1), []).append(int(m.group(3)))
    return roles, threads


def proc_stat(text: str) -> dict[int, dict]:
    """/proc/<pid>/stat -> {pid: {ppid, sid, starttime}} (comm có thể chứa ') ')"""
    out = {}
    for line in text.splitlines():
        if ")" not in line:
            continue
        head, rest = line.rsplit(")", 1)
        f = rest.split()
        try:
            pid = int(head.split("(", 1)[0])
            out[pid] = {"ppid": int(f[1]), "sid": int(f[3]), "starttime": int(f[19])}
        except (ValueError, IndexError):
            continue
    return out


def distance(st: dict, pid: int) -> int | None:
    """số bước real_parent tới init (init = 0); None nếu chuỗi không đầy đủ"""
    d = 0
    while pid != 1:
        if pid not in st or d > 64:
            return None
        pid, d = st[pid]["ppid"], d + 1
    return d


def want_ids(log: str, stat: str) -> list[tuple[str, int]]:
    """(P5-S2) Tiến trình/thread mà ca seed BẮT BUỘC có event syscall: ("tgid", N) hoặc ("pid", tid).
    s11 chờ tới khi mỗi mục có ít nhất một event (kèm hạn) thay cho cửa sổ cố định. Ca âm (nosess,
    unrel, bound ≤ 16 bước) không nằm ở đây: cửa sổ dài hơn chỉ làm chúng chặt hơn."""
    roles, threads = seed_log(log)
    st = proc_stat(stat)
    out: list[tuple[str, int]] = []
    for tag in ("tree64", "tree32", "live"):
        r = roles.get(tag, {})
        out += [("tgid", r[k]) for k in ("root", "child", "grandchild") if k in r]
        out += [("pid", t) for t in threads.get(tag, [])[:1]]
    if "daemon" in roles.get("daemon", {}):
        out.append(("tgid", roles["daemon"]["daemon"]))
    o = roles.get("orphan", {})
    out += [("tgid", o[k]) for k in ("root", "grandchild") if k in o]
    for p in roles.get("bound", {}).values():
        d = distance(st, p)
        if d is not None and d > SEED_DEPTH:
            out.append(("tgid", p))
    return list(dict.fromkeys(out))


# ------------------------------------------------------------------ tiện ích event
def lin(e: dict) -> dict:
    return e["process"].get("lineage") or {}


def by_tgid(sc: list[dict], tgid: int) -> list[dict]:
    return [e for e in sc if e["process"]["tgid"] == tgid]


def seeded_event(c: co.Checker, events: list[dict]) -> dict:
    sd = co.health(events, "seeded")
    if not c.ok(len(sd) == 1, f"đúng một agent_health status=seeded ({len(sd)})"):
        return {}
    i = events.index(sd[0])
    c.ok(0 < i < len(events) - 1, "seeded nằm giữa started và stopped")
    s = sd[0].get("seed") or {}
    c.ok(s.get("error") is None, f"seed không lỗi (error={s.get('error')})")
    return s


def expect(c: co.Checker, sc: list[dict], what: str, tgid: int, svc: str | None, source: str,
           origin: str, depth: int, root: int, abi: str | None = None) -> list[dict]:
    ev = by_tgid(sc, tgid)
    bad = [e["sequence"] for e in ev
           if e.get("service_id") != svc or lin(e).get("source") != source
           or lin(e).get("origin") != origin or lin(e).get("depth") != depth
           or e["process"].get("root_tgid") != root
           or e.get("tracking_state") != ("incomplete" if source == "incomplete" else "complete")
           or (abi and e.get("abi") != abi)]
    c.ok(ev and not bad, f"{what} tgid {tgid}: {len(ev)} event, {svc}/{source}/{origin}/depth {depth}/"
         f"gốc {root}" + (f"/{abi}" if abi else "") + (f" — sai {bad[:3]}" if bad else ""))
    return ev


def none_from(c: co.Checker, sc: list[dict], what: str, tgids: set[int], kids: bool = True) -> None:
    ev = [e for e in sc if e["process"]["tgid"] in tgids
          or kids and (e["process"]["ppid"] in tgids or e["process"].get("root_tgid") in tgids)]
    c.ok(tgids and not ev, f"{what}: 0 event từ tgid {sorted(tgids)}" + (" và con của chúng" if kids else "")
         + (f" — có {len(ev)} (seq {[e['sequence'] for e in ev[:3]]})" if ev else ""))


def born_after(sc: list[dict], parent: int, seq: int) -> set[int]:
    """con mà `parent` fork SAU sequence `seq` (event seeded): giá trị trả về của clone/fork ở exit"""
    return {e["syscall"]["return_value"] for e in by_tgid(sc, parent)
            if e["sequence"] > seq and e["syscall"].get("phase") == "exit"
            and e["syscall"]["name"] in ("clone", "clone3", "fork", "vfork")
            and (e["syscall"].get("return_value") or 0) > 0}


# ------------------------------------------------------------------ seed
def check_tree(c: co.Checker, sc: list[dict], tag: str, r: dict, th: list[int], st: dict,
               svc: str, abi: str, seq: int) -> None:
    if not c.ok({"root", "child", "grandchild"} <= set(r) and th, f"{tag}: log helper đủ gốc/thread/con/cháu"):
        return
    R, C, G = r["root"], r["child"], r["grandchild"]
    ev = expect(c, sc, f"{tag} gốc", R, svc, "seeded", "seed", 0, R, abi)
    expect(c, sc, f"{tag} con", C, svc, "seeded", "seed", 1, R, abi)
    expect(c, sc, f"{tag} cháu (sh)", G, svc, "seeded", "seed", 2, R)
    tev = [e for e in ev if e["process"]["pid"] == th[0]]
    c.ok(tev and all(lin(e).get("depth") == 0 for e in tev),
         f"{tag} thread tid {th[0]} của gốc: {len(tev)} event, depth 0, root_tgid {R}")
    starts = {lin(e).get("root_start_ns") for t in (R, C, G) for e in by_tgid(sc, t)}
    want = st.get(R, {}).get("starttime")
    c.ok(len(starts) == 1 and want is not None and next(iter(starts)) // NS_PER_TICK == want,
         f"{tag}: cùng root_start_ns {sorted(starts)} = start leader gốc, khớp /proc/{R}/stat "
         f"starttime {want} (USER_HZ {USER_HZ})")
    kids = born_after(sc, G, seq)
    if c.ok(kids, f"{tag}: cháu (sh) fork con sau seed ({sorted(kids)[:3]})"):
        for k in sorted(kids)[:2]:
            expect(c, sc, f"{tag} con sinh sau seed", k, svc, "seeded", "fork", 3, R)


def check_seed(c: co.Checker, events: list[dict], log: str, stat: str) -> None:
    roles, threads = seed_log(log)
    st = proc_stat(stat)
    sc = co.syscalls(events)
    s = seeded_event(c, events)
    seq = next((e["sequence"] for e in co.health(events, "seeded")), 0)
    if s:
        last = (s.get("pass") or [{}])[-1]
        c.ok(s.get("converged") is True and not s.get("forced_final"),
             f"hội tụ sau {s.get('passes')} lượt, forced_final={s.get('forced_final')}")
        c.ok(last.get("created") == 0 and last.get("deferred") == 0,
             f"lượt cuối: created={last.get('created')}, deferred={last.get('deferred')}")
        dc = s.get("decisions_cleared") or {}
        c.ok(dc.get("before") == 0 and dc.get("after") == last.get("decisions"),
             f"seed_decisions xóa trước {dc.get('before')} / sau {dc.get('after')} "
             f"(= quyết định lượt cuối {last.get('decisions')})")

    for tag, svc, abi in (("tree64", SVC64, "aarch64"), ("tree32", SVC32, "arm-eabi")):
        check_tree(c, sc, tag, roles.get(tag, {}), threads.get(tag, []), st, svc, abi, seq)

    d = roles.get("daemon", {}).get("daemon")
    if c.ok(d and st.get(d, {}).get("ppid") == 1, f"daemon D={d}, cha là init (/proc)"):
        expect(c, sc, "daemon", d, SVC64, "seeded", "seed", 0, d, "aarch64")

    o = roles.get("orphan", {})
    if c.ok({"root", "grandchild"} <= set(o) and st.get(o["grandchild"], {}).get("ppid") == 1
            and st.get(o["grandchild"], {}).get("sid") == o["root"],
            f"orphan: cháu {o.get('grandchild')} về init, cùng session gốc {o.get('root')} (/proc)"):
        R, G = o["root"], o["grandchild"]
        expect(c, sc, "orphan gốc", R, SVC64, "seeded", "seed", 0, R)
        expect(c, sc, "orphan cháu mồ côi", G, SVC64, "incomplete", "seed", 1, R)
        for k in sorted(born_after(sc, G, seq))[:2]:
            expect(c, sc, "orphan con sinh sau seed", k, SVC64, "incomplete", "fork", 2, R)
        c.ok(s.get("incomplete_session", 0) >= 1, f"incomplete_session={s.get('incomplete_session')} ≥ 1")
        c.ok(any(t.get("tgid") == G and t.get("reason") == "session" for t in s.get("incomplete_tasks", [])),
             f"cháu mồ côi {G} có trong incomplete_tasks (reason session)")

    n = roles.get("nosess", {})
    if c.ok("grandchild" in n and st.get(n["grandchild"], {}).get("ppid") == 1,
            f"nosess: cháu {n.get('grandchild')} về init (/proc)"):
        none_from(c, sc, "nosess (mồ côi không bằng chứng session)", {n["grandchild"]})

    u = roles.get("unrel", {})
    none_from(c, sc, "unrel (image khác inode)", set(u.values()))

    chain = roles.get("bound", {})
    dist = {p: distance(st, p) for p in chain.values()}
    if c.ok(chain and all(v is not None for v in dist.values()) and max(dist.values()) > SEED_DEPTH,
            f"bound: {len(chain)} nút, khoảng cách tới init (/proc) {sorted(dist.values())}"):
        near = {p for p, v in dist.items() if v <= SEED_DEPTH}
        far = sorted(p for p, v in dist.items() if v > SEED_DEPTH)
        none_from(c, sc, f"bound ≤ {SEED_DEPTH} bước", near, kids=False)
        listed = {t["tgid"] for t in s.get("incomplete_tasks", []) if t.get("reason") == "bound"
                  and t.get("service_id") is None}
        for p in far:
            expect(c, sc, f"bound cách {dist[p]} bước", p, None, "incomplete", "seed", 0, 0)
        c.ok(set(far) <= listed, f"nút > {SEED_DEPTH} bước có trong incomplete_tasks (bound, service null)")
        c.ok(s.get("incomplete_bound", 0) >= len(far), f"incomplete_bound={s.get('incomplete_bound')} ≥ {len(far)}")

    lv = roles.get("live", {})
    lth = threads.get("live", [])
    if c.ok({"root", "child", "grandchild"} <= set(lv) and lth, "live: log cây --spawn đủ gốc/thread/con/cháu"):
        R = lv["root"]
        ev = expect(c, sc, "live gốc", R, SVC64, "live", "exec", 0, R)
        expect(c, sc, "live con", lv["child"], SVC64, "live", "fork", 1, R)
        expect(c, sc, "live cháu", lv["grandchild"], SVC64, "live", "fork", 2, R)
        c.ok(any(e["process"]["pid"] == lth[0] for e in ev), f"live thread tid {lth[0]} có event, nhãn live")
        c.ok(s.get("already", 0) >= 3, f"seed.already={s.get('already')} ≥ 3 tiến trình của cây live")
        m = events[-1].get("metrics") or {}
        c.ok(m.get("lineage_exec_root") == 1, f"lineage_exec_root={m.get('lineage_exec_root')} (chỉ gốc --spawn)")
    bad = [e["sequence"] for e in sc if lin(e).get("source") == "live"
           and e["process"].get("root_tgid") != lv.get("root")]
    c.ok(not bad, "chỉ cây --spawn mang source=live" + (f" — sai {bad[:3]}" if bad else ""))


# ------------------------------------------------------------------ real
def load_info(text: str) -> str:
    v = dict(line.split(" ", 1) for line in text.splitlines() if " " in line)
    out = f"loadavg đầu [{v.get('loadavg_start', '?').strip()}] cuối [{v.get('loadavg_end', '?').strip()}]"
    try:
        a = [int(x) for x in v["cpu_start"].split()[1:]]
        b = [int(x) for x in v["cpu_end"].split()[1:]]
        d = [y - x for x, y in zip(a, b)]
        idle = d[3] + (d[4] if len(d) > 4 else 0)
        out += f", CPU bận {100 * (1 - idle / sum(d)):.0f}%"
    except (KeyError, ValueError, ZeroDivisionError):
        out += ", CPU ?"
    return out


def check_real(c: co.Checker, events: list[dict], snap: str, load: str) -> None:
    procs = [(int(m.group(1)), int(m.group(2)), m.group(3))
             for m in re.finditer(r"^proc (\d+) (\d+) (\S+)", snap, re.M)]
    httpd = {p for p, _, exe in procs if exe.endswith("/bin/httpd")}
    daemons = {p for p, sid, exe in procs if p not in httpd and sid not in httpd}
    members = {p for p, sid, _ in procs if p not in httpd and sid in httpd}
    sc = co.syscalls(events)
    s = seeded_event(c, events)
    if c.ok(httpd, f"httpd chạy trước agent (/proc/*/exe): {sorted(httpd)}"):
        for h in sorted(httpd):
            ev = expect(c, sc, "httpd", h, "httpd", "seeded", "seed", 0, h, "arm-eabi")
            acc = [e for e in ev if e["syscall"]["name"] in ("accept", "accept4")]
            c.ok(acc, f"httpd {h} accept {len(acc)} kết nối khi curl router")
    c.ok(len(daemons) > 0, f"chụp {len(daemons)} daemon firmware trước agent (bỏ {len(members)} "
         f"thành viên session httpd: {sorted(members)})")
    none_from_exact = [e for e in sc if e["process"]["tgid"] in daemons]
    c.ok(not none_from_exact, "0 event từ các daemon firmware đã chụp"
         + (f" — có {len(none_from_exact)} từ {sorted({e['process']['tgid'] for e in none_from_exact})}"
            if none_from_exact else ""))
    m = events[-1].get("metrics") or {}
    lost = m.get("ringbuf_lost")
    inc = s.get("incomplete_tasks", [])
    c.info(f"SỐ LIỆU: {len(sc)} event syscall, ringbuf_lost={lost}"
         + (" — CẢNH BÁO: có event bị mất" if lost else "") + f"; {load_info(load)}")
    c.info(f"SỐ LIỆU seed: {s.get('passes')} lượt, converged={s.get('converged')}, "
         f"forced_final={s.get('forced_final')}, deferred/lượt "
         f"{[p.get('deferred') for p in s.get('pass', [])]}, incomplete_bound={s.get('incomplete_bound')}, "
         f"incomplete_tasks={[(t['tgid'], t['comm'], t['service_id'], t['reason']) for t in inc]}")


def check(case: str, text: str, log: str = "", stat: str = "", snap: str = "",
          load: str = "") -> co.Checker:
    c = co.Checker()
    events, perr = co.parse(text)
    co.check_common(c, events, perr, expect_loss=case == "real")
    if not events or events[-1].get("status") != "stopped":
        return c
    c.ok(events[0].get("filter") == "lineage", "agent chạy bộ lọc lineage")
    if case == "seed":
        check_seed(c, events, log, stat)
    elif case == "real":
        check_real(c, events, snap, load)
    else:
        c.ok(False, f"ca không biết: {case}")
    return c


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["want"]:          # (P5-S2) danh sách cần event: "tgid N" | "pid N" mỗi dòng
        w = argparse.ArgumentParser(prog="check_seed.py want")
        w.add_argument("--log", required=True)
        w.add_argument("--procstat", required=True)
        a = w.parse_args(argv[1:])
        for kind, n in want_ids(Path(a.log).read_text(errors="replace"),
                                Path(a.procstat).read_text(errors="replace")):
            print(kind, n)
        return 0
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("case", choices=["seed", "real"])
    ap.add_argument("file")
    ap.add_argument("--log", help="log helper (pre-*.log + stderr agent)")
    ap.add_argument("--procstat", help="/proc/*/stat chụp trước agent")
    ap.add_argument("--snap", help="'proc PID SID EXE' của tiến trình firmware chụp trước agent")
    ap.add_argument("--load", help="loadavg_/cpu_ start|end")
    a = ap.parse_args(argv)

    def rd(p):
        return Path(p).read_text(errors="replace") if p else ""
    c = check(a.case, rd(a.file), rd(a.log), rd(a.procstat), rd(a.snap), rd(a.load))
    for ok, msg in c.results:
        print(f"  {'PASS' if ok else 'FAIL'}  [{a.case}] {msg}")
    for msg in c.infos:
        print(f"  INFO  [{a.case}] {msg}")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
