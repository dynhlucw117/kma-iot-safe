#!/usr/bin/env python3
"""Xuất số liệu cho báo cáo (Phase 5, docs/10): Markdown, CSV và một file HTML tự chứa.

  report.py demo DIR [--md F] [--csv F]       ma trận kịch bản × chế độ của scripts/demo.sh, kiểm
                                              kỳ vọng; exit 1 nếu lệch
  report.py cases LOG... [--md F] [--csv F]   kết quả theo script/ca từ log tầng target
  report.py counters JSONL... [--md F] [--csv F]
                                              bộ đếm event stopped (events, mất event, quyết định)
  report.py progsize JSON... [--md F] [--csv F]
                                              kích thước chương trình BPF từ ảnh chụp `kis_agent bpf-ls`
  report.py html [--evidence DIR] [--out F]   một file HTML tự chứa (không server, không CDN)
  report.py all [--evidence DIR] [--out DIR]  mọi bảng (md + csv) và report.html vào DIR

Mọi kết luận tính lại từ event (không tin cờ của agent); hàm thuần, test ở tests/host/test_report.py.
Ma trận demo: một kịch bản = một bước trong `<mode>.steps` (định dạng scripts/py/kis_steps.py); quyết
định gắn với bước theo tgid của tiến trình thao tác. Chế độ: none (không nạp policy), audit
(global_mode=audit), enforce (global_mode=enforce).
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime
import glob
import html
import io
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kis_steps import parse_steps  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "build" / "evidence"
MODES = ("none", "audit", "enforce")
ERRNO = {0: "ok", 1: "EPERM", 13: "EACCES", 111: "ECONNREFUSED"}

DEMO = {
    "exec-path": ("aarch64", "exec", {"audit": {("would_deny", 701)}, "enforce": {("deny", 701)}}),
    "connect": ("aarch64", "connect", {"audit": {("would_deny", 702)}, "enforce": {("deny", 702)}}),
    "taint-exec": ("aarch64", "exec", {"audit": {("would_deny", 703), ("would_deny", 704)},
                                       "enforce": {("deny", 703)}}),
    "taint-mmap": ("aarch64", "mmap", {"audit": {("would_deny", 704)}, "enforce": {("deny", 704)}}),
    "shell-listen": ("aarch64", "listen", {"audit": {("would_deny", 705)}, "enforce": {("deny", 705)}}),
    "clean": ("aarch64", "exec", {}),
    "exec-path32": ("arm-eabi", "exec", {"audit": {("would_deny", 711)}, "enforce": {("deny", 711)}}),
    "connect32": ("arm-eabi", "connect", {"audit": {("would_deny", 712)}, "enforce": {("deny", 712)}}),
}
OK_ERRNO = {"exec": 0, "connect": 111, "mmap": 0, "listen": 0}


def load_jsonl(path: Path) -> list[dict]:
    out = []
    for line in Path(path).read_text(errors="replace").splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def last_metrics(events: list[dict]) -> dict:
    """metrics của event stopped; nếu không có thì của event cuối mang metrics"""
    stopped = [e for e in events if e.get("status") == "stopped" and e.get("metrics")]
    pool = stopped or [e for e in events if e.get("metrics")]
    return dict(pool[-1]["metrics"]) if pool else {}


def op_result(step: dict, op: str) -> tuple[int, str]:
    """(errno, mô tả) của thao tác chính trong bước, theo log helper (nguồn độc lập với event)"""
    if op == "exec":
        e = step["exec_errno"]
        return e, f"exit {step['rc']}" + (f" {ERRNO.get(e, e)}" if e else "")
    r = step.get({"connect": "conn"}.get(op, op)) or {}
    e = r.get("errno", -1)
    return e, ERRNO.get(e, str(e))


def demo_matrix(dirpath: Path) -> tuple[list[dict], list[str]]:
    """Hàng = kịch bản; mỗi chế độ: kết quả thao tác, quyết định, số event syscall quan sát được.
    Trả (hàng, danh sách lệch kỳ vọng)."""
    d = Path(dirpath)
    rows = {n: {"scenario": n, "abi": abi, "op": op, "modes": {}} for n, (abi, op, _) in DEMO.items()}
    bad: list[str] = []
    for mode in MODES:
        jf, sf = d / f"{mode}.jsonl", d / f"{mode}.steps"
        if not jf.exists() or not sf.exists():
            bad.append(f"{mode}: thiếu {jf.name} hoặc {sf.name}")
            continue
        evs = load_jsonl(jf)
        steps = parse_steps(sf.read_text(errors="replace"))
        dec = [e for e in evs if e.get("event_type") == "policy_decision"]
        sysc = [e for e in evs if e.get("event_type") == "syscall"]
        claimed = set()
        for name, (abi, op, exp) in DEMO.items():
            st = steps.get(name)
            if st is None or not st["pids"].get(op):
                bad.append(f"{mode}/{name}: không có bước hoặc PID ({op})")
                continue
            pid = st["pids"][op]
            mine = [e for e in dec if e["process"]["tgid"] == pid]
            claimed |= {id(e) for e in mine}
            got = {(e["decision"], e.get("rule_id")) for e in mine}
            err, txt = op_result(st, op)
            nev = sum(1 for e in sysc if e["process"]["tgid"] == pid)
            want_dec = exp.get(mode, set())
            want_err = 1 if any(x[0] == "deny" for x in want_dec) else OK_ERRNO[op]
            if got != want_dec:
                bad.append(f"{mode}/{name}: quyết định {sorted(got)} (cần {sorted(want_dec)})")
            if err != want_err:
                bad.append(f"{mode}/{name}: {op} errno {err} (cần {want_err})")
            wrong_abi = sorted({e.get("abi") for e in mine} - {abi})
            if wrong_abi:
                bad.append(f"{mode}/{name}: quyết định abi {wrong_abi} (cần {abi})")
            if nev == 0:
                bad.append(f"{mode}/{name}: 0 event syscall cho pid {pid} (quan sát hỏng)")
            rows[name]["modes"][mode] = {"errno": err, "result": txt, "decisions": sorted(got),
                                         "events": nev, "pid": pid}
        stray = [e for e in dec if id(e) not in claimed]
        if stray:
            bad.append(f"{mode}: {len(stray)} quyết định ngoài kịch bản "
                       f"{sorted({(e.get('service_id'), e['decision'], e.get('rule_id')) for e in stray})}")
        httpd_dec = [e for e in dec if e.get("service_id") == "httpd"]
        httpd_ev = sum(1 for e in sysc if e.get("service_id") == "httpd")
        if httpd_dec:
            bad.append(f"{mode}: {len(httpd_dec)} quyết định cho httpd (cần 0, NFR-001)")
        if httpd_ev == 0:
            bad.append(f"{mode}: 0 event syscall của httpd (httpd không được theo dõi?)")
        rf = d / f"{mode}.router"
        codes = rf.read_text().split() if rf.exists() else []
        if not codes or any(not c.isdigit() or c[0] not in "23" for c in codes):
            bad.append(f"{mode}: router {codes or 'không có log'} (cần toàn 2xx/3xx)")
        m = last_metrics(evs)
        if m.get("ringbuf_lost"):
            bad.append(f"{mode}: ringbuf_lost={m['ringbuf_lost']}")
    return list(rows.values()), bad


def _dec_text(decs: list) -> str:
    return ", ".join(f"{d} {r}" for d, r in decs) if decs else "—"


def demo_table(rows: list[dict]) -> tuple[list[str], list[list[str]]]:
    head = ["kịch bản", "abi", "thao tác"] + [f"{m}" for m in MODES]
    body = []
    for r in rows:
        cells = [r["scenario"], r["abi"], r["op"]]
        for m in MODES:
            x = r["modes"].get(m)
            cells.append("?" if x is None else
                         f"{x['result']} · {_dec_text(x['decisions'])} · {x['events']} ev")
        body.append(cells)
    return head, body


def parse_cases(text: str) -> list[dict]:
    """Log tầng target (`[test.sh] target: tests/target/X.sh` hoặc `=== X`) -> theo script: số dòng
    PASS/FAIL/SKIP/INFO, mã thoát (`=== rc X N` nếu có), các ca "N điều kiện PASS [ca]"."""
    import re

    out: list[dict] = []
    cur = None
    for line in text.splitlines():
        m = re.match(r"^\[test\.sh\] target: tests/target/(\S+?)\.sh$", line) \
            or re.match(r"^=== (s\d+[\w-]*)$", line)
        if m:
            cur = {"script": m.group(1), "PASS": 0, "FAIL": 0, "SKIP": 0, "INFO": 0, "rc": None,
                   "cases": []}
            out.append(cur)
            continue
        m = re.match(r"^=== rc (\S+) (\d+)$", line)
        if m:
            for s in reversed(out):
                if s["script"] == m.group(1):
                    s["rc"] = int(m.group(2))
                    break
            continue
        if cur is None:
            continue
        m = re.match(r"^  (PASS|FAIL|SKIP|INFO)  ", line)
        if m:
            cur[m.group(1)] += 1
            continue
        m = re.match(r"^  (\d+) điều kiện PASS \[(.+?)\]", line)
        if m:
            cur["cases"].append((m.group(2), int(m.group(1))))
    return out


def cases_table(items: list[dict]) -> tuple[list[str], list[list[str]]]:
    head = ["script", "PASS", "FAIL", "SKIP", "INFO", "mã thoát", "ca (điều kiện PASS)"]
    body = [[s["script"], str(s["PASS"]), str(s["FAIL"]), str(s["SKIP"]), str(s["INFO"]),
             "—" if s["rc"] is None else str(s["rc"]),
             ", ".join(f"{c} {n}" for c, n in s["cases"]) or "—"] for s in items]
    return head, body


COUNTER_KEYS = ("events_emitted", "ringbuf_lost", "events_decision", "pol_deny", "pol_would_deny",
                "pol_allow", "pol_err", "pol_taint_new", "lineage_create_fail")


def counters(path: Path) -> dict:
    evs = load_jsonl(path)
    m = last_metrics(evs)
    dec = collections.Counter(e["decision"] for e in evs if e.get("event_type") == "policy_decision")
    return {"file": str(path), "lines": len(evs), "metrics": {k: m.get(k) for k in COUNTER_KEYS},
            "decisions": dict(dec)}


def counters_table(items: list[dict], base: Path | None = None) -> tuple[list[str], list[list[str]]]:
    head = ["file", "event"] + list(COUNTER_KEYS) + ["quyết định (event)"]
    body = []
    for c in items:
        f = c["file"]
        if base:
            try:
                f = str(Path(f).resolve().relative_to(base.resolve()))
            except ValueError:
                pass
        body.append([f, str(c["lines"])] + ["—" if c["metrics"][k] is None else str(c["metrics"][k])
                                            for k in COUNTER_KEYS]
                    + [", ".join(f"{k} {v}" for k, v in sorted(c["decisions"].items())) or "—"])
    return head, body


def progsize(path: Path) -> list[dict]:
    d = json.loads(Path(path).read_text())
    linked = {lk.get("prog_id") for lk in d.get("links", [])}
    return [{"file": str(path), "name": p.get("name"), "type": p.get("type"),
             "xlated": p.get("xlated_len"), "jited": p.get("jited_len"), "linked": p.get("id") in linked}
            for p in d.get("progs", []) if str(p.get("name", "")).startswith("kis")]


def progsize_table(items: list[dict], base: Path | None = None) -> tuple[list[str], list[list[str]]]:
    head = ["chương trình", "kiểu", "xlated (B)", "jited (B)", "có link", "nguồn"]
    body = []
    for p in sorted(items, key=lambda x: (x["name"], x["file"])):
        f = p["file"]
        if base:
            try:
                f = str(Path(f).resolve().relative_to(base.resolve()))
            except ValueError:
                pass
        body.append([p["name"], str(p["type"]), str(p["xlated"]), str(p["jited"]),
                     "có" if p["linked"] else "không", f])
    return head, body


def to_md(head: list[str], body: list[list[str]]) -> str:
    def cell(x: str) -> str:
        return x.replace("|", "\\|").replace("\n", " ")
    lines = ["| " + " | ".join(map(cell, head)) + " |", "|" + "---|" * len(head)]
    lines += ["| " + " | ".join(map(cell, r)) + " |" for r in body]
    return "\n".join(lines) + "\n"


def to_csv(head: list[str], body: list[list[str]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(head)
    w.writerows(body)
    return buf.getvalue()


def _git_rev() -> str:
    try:
        return subprocess.run(["git", "-C", str(ROOT), "describe", "--always", "--dirty"],
                              capture_output=True, text=True, timeout=10).stdout.strip() or "?"
    except (OSError, subprocess.SubprocessError):
        return "?"


CSS = """
:root{--bg:#fbfaf8;--fg:#1c1b19;--muted:#6b6862;--line:#dedad3;--head:#f0ede7;--ok:#1f6f43;
--bad:#a3282b;--chip:#ece8e1}
@media (prefers-color-scheme:dark){:root{--bg:#161514;--fg:#ebe8e3;--muted:#a19d96;--line:#33312e;
--head:#211f1d;--ok:#6fcf97;--bad:#ff8a80;--chip:#2a2826}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1180px;margin:0 auto;padding:28px 16px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 10px}
.meta{color:var(--muted);font-size:13px}.status{display:inline-block;padding:2px 10px;border-radius:999px;
background:var(--chip);font-weight:600;margin:12px 0}.status.ok{color:var(--ok)}.status.bad{color:var(--bad)}
.wrap{overflow-x:auto;border:1px solid var(--line);border-radius:8px}
table{border-collapse:collapse;width:100%;font-size:13.5px}
th,td{padding:7px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;
white-space:nowrap}th{background:var(--head);font-weight:600;position:sticky;top:0}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}tr:last-child td{border-bottom:0}
ul.bad{color:var(--bad)}p.note{color:var(--muted);font-size:13px}
"""


def _html_table(head: list[str], body: list[list[str]], numeric: set[int] = frozenset()) -> str:
    h = "".join(f"<th{' class=num' if i in numeric else ''}>{html.escape(c)}</th>"
                for i, c in enumerate(head))
    rows = "".join("<tr>" + "".join(f"<td{' class=num' if i in numeric else ''}>{html.escape(c)}</td>"
                                    for i, c in enumerate(r)) + "</tr>" for r in body)
    return f'<div class="wrap"><table><thead><tr>{h}</tr></thead><tbody>{rows}</tbody></table></div>'


def render_html(sections: list[tuple[str, str]], status: tuple[bool, str] | None = None) -> str:
    now = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %z")
    st = ""
    if status is not None:
        st = f'<div class="status {"ok" if status[0] else "bad"}">{html.escape(status[1])}</div>'
    body = "".join(f"<h2>{html.escape(t)}</h2>{content}" for t, content in sections)
    return ("<!doctype html><html lang=vi><head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            "<title>KMA IoT Safe — bằng chứng</title>"
            f"<style>{CSS}</style></head><body><main><h1>KMA IoT Safe — gói bằng chứng</h1>"
            f"<div class=meta>Tạo {html.escape(now)} · mã {html.escape(_git_rev())} · "
            "phát hiện và kiểm soát hành vi bằng eBPF/BPF-LSM trên kernel ARM64 + firmware ARM32</div>"
            f"{st}{body}</main></body></html>\n")


def default_inputs(ev: Path) -> dict:
    cnt = sorted(set(glob.glob(str(ev / "demo" / "*.jsonl")) + glob.glob(str(ev / "policy" / "*.jsonl"))
                     + glob.glob(str(ev / "seed-*.jsonl")) + glob.glob(str(ev / "life-*.jsonl"))
                     + glob.glob(str(ev / "lineage-*.jsonl"))))
    ps = sorted(set(glob.glob(str(ev / "**" / "*bpf-ls*.json"), recursive=True)
                    + glob.glob(str(ev / "*progsize*.json"))))
    log = ev / "target.log"
    return {"demo": ev / "demo", "counters": [Path(p) for p in cnt], "progsize": [Path(p) for p in ps],
            "cases": [log] if log.exists() else []}


def build_all(ev: Path) -> tuple[dict, list[str] | None]:
    """{tên: (head, body)} cho mọi bảng có dữ liệu; danh sách lệch của demo (None nếu không có demo)"""
    inp = default_inputs(ev)
    tables: dict = {}
    bad = None
    if (inp["demo"] / "enforce.jsonl").exists() or (inp["demo"] / "none.jsonl").exists():
        rows, bad = demo_matrix(inp["demo"])
        tables["demo"] = demo_table(rows)
    if inp["cases"]:
        items = []
        for f in inp["cases"]:
            items += parse_cases(Path(f).read_text(errors="replace"))
        tables["cases"] = cases_table(items)
    if inp["counters"]:
        tables["counters"] = counters_table([counters(p) for p in inp["counters"]], ev)
    if inp["progsize"]:
        items = []
        for p in inp["progsize"]:
            try:
                items += progsize(p)
            except (ValueError, OSError):
                continue
        tables["progsize"] = progsize_table(items, ev)
    return tables, bad


TITLES = {"demo": "Ma trận demo (kịch bản × chế độ)", "cases": "Kết quả theo ca (tầng target)",
          "counters": "Bộ đếm (event stopped)", "progsize": "Kích thước chương trình BPF"}
NUMERIC = {"cases": {1, 2, 3, 4, 5}, "counters": set(range(1, 2 + len(COUNTER_KEYS))),
           "progsize": {2, 3}}


def html_report(ev: Path) -> str:
    tables, bad = build_all(ev)
    sections = []
    for name in ("demo", "cases", "counters", "progsize"):
        if name not in tables:
            sections.append((TITLES[name], '<p class=note>Chưa có dữ liệu.</p>'))
            continue
        content = _html_table(*tables[name], numeric=NUMERIC.get(name, set()))
        if name == "demo" and bad:
            content = "<ul class=bad>" + "".join(f"<li>{html.escape(b)}</li>" for b in bad) + "</ul>" + content
        if name == "demo":
            content = ("<p class=note>Mỗi ô: kết quả thao tác theo log helper · quyết định (decision rule_id) · "
                       "số event syscall quan sát được cho tiến trình thao tác. none = không nạp policy, "
                       "audit = global_mode audit, enforce = global_mode enforce.</p>") + content
        sections.append((TITLES[name], content))
    status = None if bad is None else (not bad, "demo khớp kỳ vọng" if not bad else f"demo lệch {len(bad)} điểm")
    return render_html(sections, status)


def _emit(head, body, a) -> None:
    md = to_md(head, body)
    print(md, end="")
    if a.md:
        Path(a.md).write_text(md)
    if a.csv:
        Path(a.csv).write_text(to_csv(head, body))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, nargs in (("demo", 1), ("cases", "+"), ("counters", "+"), ("progsize", "+")):
        p = sub.add_parser(name)
        p.add_argument("inputs", nargs=nargs)
        p.add_argument("--md")
        p.add_argument("--csv")
    for name in ("html", "all"):
        p = sub.add_parser(name)
        p.add_argument("--evidence", default=str(EVIDENCE))
        p.add_argument("--out")
    a = ap.parse_args(argv)
    if a.cmd == "demo":
        rows, bad = demo_matrix(Path(a.inputs[0]))
        _emit(*demo_table(rows), a)
        for b in bad:
            print(f"  LỆCH  {b}")
        print(f"-- demo: {'khớp kỳ vọng' if not bad else f'{len(bad)} điểm lệch'}")
        return 1 if bad else 0
    if a.cmd == "cases":
        items = []
        for f in a.inputs:
            items += parse_cases(Path(f).read_text(errors="replace"))
        _emit(*cases_table(items), a)
        return 0
    if a.cmd == "counters":
        _emit(*counters_table([counters(Path(f)) for f in a.inputs]), a)
        return 0
    if a.cmd == "progsize":
        items = []
        for f in a.inputs:
            items += progsize(Path(f))
        _emit(*progsize_table(items), a)
        return 0
    ev = Path(a.evidence)
    if a.cmd == "html":
        out = Path(a.out) if a.out else ev / "report" / "report.html"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(html_report(ev))
        print(out)
        return 0
    out = Path(a.out) if a.out else ev / "report"
    out.mkdir(parents=True, exist_ok=True)
    tables, bad = build_all(ev)
    for name, (head, body) in tables.items():
        (out / f"{name}.md").write_text(to_md(head, body))
        (out / f"{name}.csv").write_text(to_csv(head, body))
        print(out / f"{name}.md")
    (out / "report.html").write_text(html_report(ev))
    print(out / "report.html")
    if bad:
        print(f"  ghi chú: demo lệch {len(bad)} điểm (xem report.html)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
