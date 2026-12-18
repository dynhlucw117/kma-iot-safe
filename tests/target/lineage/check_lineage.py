#!/usr/bin/env python3
"""Kiểm event JSONL của `kis_agent observe --service` (Phase 2 S1, lineage).

  check_lineage.py CASE FILE.jsonl [--tree-log FILE] [--svc PATH]   # exit 1 nếu có FAIL

CASE:
  tree64 | tree32  dịch vụ test (bản copy helper, đăng ký theo (dev, ino) + root) khởi động
                   SAU agent, chạy `tree`: gốc fork con, con fork cháu, cháu exec. tree32 chạy
                   trong chroot firmware, cháu exec busybox `sh -c '/bin/true; ...'` -> sh fork
                   rồi exec /bin/true ở depth 3. AC-SVC-001/002, AC-OBS-002.
  keep             cháu (đã thuộc lineage) exec CHÍNH executable dịch vụ: giữ ctx cũ (không đổi
                   gốc, depth giữ 2), metric lineage_exec_keep ≥ 1.
  neg-copy         (âm) bản copy cùng nội dung, khác inode, không đăng ký -> 0 event.
  neg-root         (âm) đúng executable đã đăng ký với root firmware nhưng chạy NGOÀI chroot ->
                   0 event, lineage_root_mismatch ≥ 1 (quy tắc 26: root context).
  unresolved       (âm) executable không tồn tại -> đúng một agent_health target_unresolved,
                   resolved=false kèm errno (quy tắc 23), agent không nạp BPF.
--tree-log: stderr của agent (stdout của helper `tree` chuyển vào đó), dòng
"tree <root|child|grandchild> pid=N ppid=M" — nguồn PID độc lập với event để đối chiếu
root_tgid, depth, ppid và ancestors. Không tin cờ hay bộ đếm của agent khi kết luận được từ
event; bộ đếm lineage_* chỉ được kiểm khi event không cho biết (exec_keep, root_mismatch).
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "observer"))
import check_observe as co  # noqa: E402

SVC = "svc-test"
ABI_OF = {"tree64": "aarch64", "keep": "aarch64", "tree32": "arm-eabi"}


def tree_pids(text: str) -> dict[str, tuple[int, int]]:
    """"tree root pid=N ppid=M" -> {"root": (N, M), ...}"""
    return {m.group(1): (int(m.group(2)), int(m.group(3)))
            for m in re.finditer(r"^tree (root|child|grandchild) pid=(\d+) ppid=(\d+)", text, re.M)}


def metrics(events: list[dict]) -> dict:
    return events[-1].get("metrics") or {}


def by_tgid(sc: list[dict], tgid: int) -> list[dict]:
    return [e for e in sc if e["process"]["tgid"] == tgid]


def exec_of(sc: list[dict], tgid: int, path: str) -> dict | None:
    return next((e for e in sc if e["process"]["tgid"] == tgid and e.get("operation") == "process.exec"
                 and (e.get("target") or {}).get("path") == path), None)


def check_lineage_invariants(c: co.Checker, events: list[dict]) -> None:
    """Bất biến cho MỌI event syscall ở bộ lọc lineage."""
    sc = co.syscalls(events)
    c.ok(events[0].get("filter") == "lineage", "agent chạy bộ lọc lineage")
    bad = [e["sequence"] for e in sc if e["process"]["lineage"].get("source") != "live"]
    c.ok(not bad, "mọi task sinh sau agent mang source=live" + (f" — sai {bad[:3]}" if bad else ""))
    bad = [e["sequence"] for e in sc if (e["process"]["lineage"]["depth"] == 0)
           != (e["process"]["tgid"] == e["process"]["root_tgid"])]
    c.ok(not bad, "depth=0 đúng khi và chỉ khi tgid = root_tgid" + (f" — sai {bad[:3]}" if bad else ""))
    bad = [e["sequence"] for e in sc if (e["process"]["lineage"]["origin"] == "exec")
           != (e["process"]["lineage"]["depth"] == 0)]
    c.ok(not bad, "origin=exec chỉ ở gốc (depth 0), con cháu origin=fork"
         + (f" — sai {bad[:3]}" if bad else ""))
    ex = [e for e in sc if e.get("operation") == "process.exec"]
    bad = [e["sequence"] for e in ex if not e["process"].get("ancestors")
           or e["process"]["ancestors"][0]["tgid"] != e["process"]["ppid"]]
    c.ok(not bad, f"{len(ex)} event exec có ancestors, tổ tiên gần nhất = ppid"
         + (f" — sai {bad[:3]}" if bad else ""))
    # P2-S3: tiến trình định danh bằng {tgid, start_ns}; trong một ca không có PID reuse, mỗi tgid
    # chỉ một start_ns, nên gom theo tgid (by_tgid) tương đương gom theo khóa
    starts: dict[int, set] = {}
    for e in sc:
        starts.setdefault(e["process"]["tgid"], set()).add(e["process"].get("start_ns"))
    bad = sorted(t for t, s in starts.items() if len(s) != 1 or not all(s))
    c.ok(not bad, f"mỗi tgid đúng một start_ns > 0 ({len(starts)} tiến trình)" + (f" — sai {bad[:3]}" if bad else ""))
    bad = [e["sequence"] for e in sc if e["process"]["lineage"]["depth"] == 0
           and e["process"].get("start_ns") != e["process"]["lineage"]["root_start_ns"]]
    c.ok(not bad, "gốc (depth 0): start_ns = root_start_ns" + (f" — sai {bad[:3]}" if bad else ""))
    c.ok(metrics(events).get("lineage_create_fail") == 0,
         f"lineage_create_fail={metrics(events).get('lineage_create_fail')} (không task nào bị bỏ sót)")


def check_tree(c: co.Checker, events: list[dict], case: str, pids: dict) -> None:
    abi = ABI_OF[case]
    sc = co.syscalls(events)
    if not c.ok(set(pids) == {"root", "child", "grandchild"}, f"log helper có đủ 3 đời: {pids}"):
        return
    root, child, gchild = pids["root"][0], pids["child"][0], pids["grandchild"][0]
    c.ok(pids["child"][1] == root and pids["grandchild"][1] == child, "log helper: ppid nối đúng chuỗi")
    c.ok(sc and all(e["abi"] == abi for e in sc), f"{len(sc)} event, mọi event abi={abi}")
    c.ok(all(e["service_id"] == SVC for e in sc), f"mọi event service_id={SVC}")
    c.ok({e["process"]["root_tgid"] for e in sc} == {root},
         f"mọi event root_tgid = pid gốc {root} (log helper)")
    starts = {e["process"]["lineage"]["root_start_ns"] for e in sc}
    c.ok(len(starts) == 1 and next(iter(starts)) > 0, f"cùng một root_start_ns > 0 ({sorted(starts)})")
    for name, tgid, depth in (("gốc", root, 0), ("con", child, 1), ("cháu", gchild, 2)):
        ev = by_tgid(sc, tgid)
        c.ok(ev and all(e["process"]["lineage"]["depth"] == depth for e in ev),
             f"{name} tgid {tgid}: {len(ev)} event, depth={depth} (AC-SVC-001)")
    # clone của gốc và con là bằng chứng fork được quan sát ở đúng đời
    for name, tgid in (("gốc", root), ("con", child)):
        c.ok(any(e["syscall"]["name"] in ("clone", "clone3", "fork", "vfork") for e in by_tgid(sc, tgid)),
             f"{name} có event fork/clone")
    target = "/bin/sh" if case == "tree32" else "/bin/true"
    ex = exec_of(sc, gchild, target)
    if c.ok(ex is not None, f"cháu exec {target}: có event process.exec"):
        anc = [a["tgid"] for a in ex["process"]["ancestors"]]
        c.ok(anc[:2] == [child, root], f"ancestors của cháu bắt đầu bằng [con, gốc] ({anc})")
        after = [e for e in by_tgid(sc, gchild) if e["sequence"] > ex["sequence"]]
        c.ok(after and all(e["service_id"] == SVC and e["process"]["root_tgid"] == root
                           and e["process"]["lineage"]["depth"] == 2 for e in after),
             f"sau exec, {len(after)} event của cháu vẫn {SVC}/gốc {root}/depth 2 (AC-SVC-002)")
        c.ok(any(e["process"]["comm"] != ex["process"]["comm"] for e in after),
             "comm đổi sau exec mà identity giữ nguyên")
    if case == "tree32":
        sh_kids = {e["process"]["tgid"] for e in sc if e["process"]["ppid"] == gchild}
        tr = next((exec_of(sc, k, "/bin/true") for k in sh_kids if exec_of(sc, k, "/bin/true")), None)
        if c.ok(tr is not None, "busybox sh ARM32 (cháu) fork rồi exec /bin/true"):
            c.ok(tr["process"]["lineage"]["depth"] == 3 and tr["service_id"] == SVC
                 and tr["syscall"]["id"] == co.EXECVE["arm-eabi"],
                 f"exec /bin/true ở depth 3, {SVC}, execve nr 11 theo bảng arm-eabi")
            c.ok(tr["syscall"].get("argv") == ["/bin/true"] or tr["syscall"].get("argv") == ["true"],
                 f"argv giải mã đúng theo ABI ({tr['syscall'].get('argv')})")
    m = metrics(events)
    c.ok(m.get("lineage_exec_root") == 1, f"lineage_exec_root={m.get('lineage_exec_root')} (một gốc)")


def check_keep(c: co.Checker, events: list[dict], pids: dict, svc: str) -> None:
    sc = co.syscalls(events)
    if not c.ok(set(pids) == {"root", "child", "grandchild"}, f"log helper có đủ 3 đời: {pids}"):
        return
    root, gchild = pids["root"][0], pids["grandchild"][0]
    ex = exec_of(sc, gchild, svc)
    if c.ok(ex is not None, f"cháu exec chính executable dịch vụ {svc}"):
        after = [e for e in by_tgid(sc, gchild) if e["sequence"] > ex["sequence"]]
        c.ok(after and all(e["process"]["root_tgid"] == root and e["process"]["lineage"]["depth"] == 2
                           and e["process"]["lineage"]["origin"] == "fork" for e in after),
             f"sau exec binary dịch vụ: {len(after)} event giữ gốc {root}, depth 2, origin fork "
             "(không đổi gốc)")
        c.ok(exec_of(sc, gchild, "/bin/true") is not None, "rồi exec /bin/true vẫn trong lineage")
    m = metrics(events)
    c.ok(m.get("lineage_exec_keep", 0) >= 1, f"lineage_exec_keep={m.get('lineage_exec_keep')} ≥ 1")
    c.ok(m.get("lineage_exec_root") == 1, f"lineage_exec_root={m.get('lineage_exec_root')} (chỉ gốc ban đầu)")


def check_neg(c: co.Checker, events: list[dict], case: str) -> None:
    m = metrics(events)
    c.ok(not co.syscalls(events), f"0 event syscall ({len(co.syscalls(events))}) (AC-OBS-004)")
    c.ok(m.get("lineage_exec_root") == 0, f"lineage_exec_root={m.get('lineage_exec_root')} (không gốc nào)")
    if case == "neg-root":
        c.ok(m.get("lineage_root_mismatch", 0) >= 1,
             f"lineage_root_mismatch={m.get('lineage_root_mismatch')} ≥ 1 (đúng exe, sai root)")
    c.ok(events[-1].get("reason") == "child_exit", f"agent dừng khi con thoát ({events[-1].get('reason')})")


def check_unresolved(c: co.Checker, text: str) -> None:
    events, perr = co.parse(text)
    c.ok(not perr and len(events) == 1, f"đúng một event ({len(events)})")
    if not events:
        return
    e = events[0]
    c.ok(e.get("event_type") == "agent_health" and e.get("status") == "target_unresolved",
         f"agent_health status={e.get('status')}")
    s = e.get("services") or []
    c.ok(s and all(x.get("resolved") is False and x.get("error", 0) < 0 for x in s),
         f"mọi dịch vụ resolved=false kèm errno ({[(x.get('service_id'), x.get('error')) for x in s]})")
    import json
    import jsonschema
    v = jsonschema.Draft202012Validator(json.loads(co.SCHEMA.read_text()))
    c.ok(not list(v.iter_errors(e)), "event đạt schemas/event.schema.json")


def check(case: str, text: str, tree_log: str = "", svc: str = "") -> co.Checker:
    c = co.Checker()
    if case == "unresolved":
        check_unresolved(c, text)
        return c
    events, perr = co.parse(text)
    co.check_common(c, events, perr)
    if not events or events[-1].get("status") != "stopped":
        return c
    check_lineage_invariants(c, events)
    pids = tree_pids(tree_log)
    if case in ("tree64", "tree32"):
        check_tree(c, events, case, pids)
    elif case == "keep":
        check_keep(c, events, pids, svc)
    elif case in ("neg-copy", "neg-root"):
        check_neg(c, events, case)
    else:
        c.ok(False, f"ca không biết: {case}")
    return c


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("case")
    ap.add_argument("file")
    ap.add_argument("--tree-log", help="stderr của agent chứa dòng 'tree ... pid=N ppid=M'")
    ap.add_argument("--svc", default="", help="đường executable dịch vụ (ca keep)")
    a = ap.parse_args(argv)
    log = Path(a.tree_log).read_text(errors="replace") if a.tree_log else ""
    c = check(a.case, Path(a.file).read_text(errors="replace"), log, a.svc)
    for ok, msg in c.results:
        print(f"  {'PASS' if ok else 'FAIL'}  [{a.case}] {msg}")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
