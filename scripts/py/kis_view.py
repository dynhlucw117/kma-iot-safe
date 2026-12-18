#!/usr/bin/env python3
"""kis_view — CLI viewer cho event JSONL của `kis_agent observe` (Phase 1 S2, Phase 2).

  kis_view.py [FILE | -] [--abi A] [--op OP] [--type T] [--tgid N] [--name SYSCALL]
              [--service ID] [--decision D] [--rule N] [--json] [--strict]
              [--min-match N] [--no-summary]
              [--follow [--max-idle S]]

Mỗi event được validate bằng schemas/event.schema.json trước khi hiển thị; dòng không phải
JSON hoặc sai schema bị đếm là không hợp lệ (in tối đa 5 lỗi đầu ra stderr, kèm dòng và
sequence) và không được hiển thị. Event hợp lệ khớp mọi bộ lọc được in một dòng:

  +12.345s arm-eabi  3053/3053  sh              execve(11)   process.exec  /bin/true ["/bin/true"]  observed

Event thuộc lineage (Phase 2) có thêm cột cuối `[<service_id> root=<root_tgid> start=<giây>
d=<depth> <origin> <source>]` (`?` khi incomplete không rõ dịch vụ; start = process.start_ns,
cùng tgid là khóa định danh tiến trình, P2-S3); `--service ID` chỉ giữ event của dịch vụ đó.
Event lifecycle `process.exit` (P2-S3) in `code=N` hoặc `sig=S` ở cột kết quả; lọc bằng
`--op process.exit` hoặc `--type lifecycle`. Health running/stopped ở bộ lọc lineage in
`census=<task>/<tiến trình>` và từng dịch vụ.
`decision` (quyết định policy) và `ret=` (kết quả syscall, chỉ có ở phase exit) là hai cột
riêng (FR-EVT-005). Event policy_decision (Phase 3) in thêm `rule=<id> v=<version> <mode>
<severity>` và `errno=` khi deny; `--decision D` (vd. would_deny) và `--rule N` lọc theo quyết
định. Phase 4: đích taint in `taint=<dịch vụ>`, quyết định dựa trên trạng thái in
`state=<reason>:<taint/cờ đã khớp>`, task có cờ hành vi in `flags=<cờ>` trong cột lineage. policy_deployment in một dòng `[policy activated|rejected v=… active=… slot=…]` kèm số
entry, lỗi và path không resolve được. Health có `policy=v<version>/<mode>` và `shells=...` khi
agent có --policy. Chuỗi từ user (comm, path, argv) không tin cậy: ký tự điều khiển và byte
ngoài ASCII in dạng \\xNN, nên chuỗi ESC không điều khiển được terminal.

--json        in lại nguyên JSON các event đã lọc (tổng hợp chuyển sang stderr)
--strict      exit 1 nếu có event không hợp lệ
--min-match N exit 4 nếu ít hơn N event khớp bộ lọc (dùng cho script nghiệm thu)
--follow      đọc tiếp khi FILE lớn lên. Dòng cuối chưa có '\\n' là dòng agent đang ghi dở:
              giữ lại chờ lần đọc sau, không tính không hợp lệ. Hết --max-idle giây không có
              dữ liệu mới thì dừng (0 = chạy tới Ctrl-C). File bị thu ngắn (agent khởi động
              lại ghi đè log) thì đọc lại từ đầu. Ctrl-C hoặc SIGTERM dừng và vẫn in tổng hợp.
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import signal
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "schemas" / "event.schema.json"
EXIT_INVALID, EXIT_MIN_MATCH = 1, 4
MAX_ERR_SHOWN = 5
POLL_S = 0.2


def esc(value: object) -> str:
    """Chuỗi không tin cậy -> ASCII in được; ký tự điều khiển/ngoài ASCII thành \\xNN."""
    out = []
    for ch in str(value):
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif 0x20 <= o < 0x7f:
            out.append(ch)
        elif o <= 0xff:
            out.append(f"\\x{o:02x}")
        else:
            out.append(f"\\u{o:04x}")
    return "".join(out)


def target_summary(ev: dict) -> str:
    t = ev.get("target") or {}
    sc = ev.get("syscall") or {}
    parts = []
    if t.get("path") is not None:
        parts.append(esc(t["path"]) + (" (retry)" if t.get("path_retry") else ""))
    if t.get("access"):
        fm = "+".join(esc(m) for m in t.get("f_mode") or []) or "-"
        parts.append(f"access={esc(t['access'])} f_mode={fm}")
    if t.get("inode") is not None:
        parts.append(f"dev={esc(t.get('dev'))} ino={t['inode']}")
    if t.get("taint_services"):
        parts.append("taint=" + "+".join(esc(x) for x in t["taint_services"]))
    if t.get("daddr") is not None:
        parts.append(f"{esc(t.get('family', ''))} {esc(t['daddr'])}:{t.get('dport', '')}"
                     + (f"/{esc(t['protocol'])}" if t.get("protocol") else ""))
    elif t.get("family") and t.get("path") is None:
        parts.append(f"family={esc(t['family'])}")
    if t.get("addr_retry"):
        parts.append("(addr_retry)")
    if t.get("sock_type"):
        parts.append(f"type={esc(t['sock_type'])}")
    if t.get("backlog") is not None:
        parts.append(f"backlog={t['backlog']}")
    if t.get("vlen") is not None:
        parts.append(f"vlen={t['vlen']}" + (" (chỉ msg đầu)" if t.get("addrs_truncated") else ""))
    sk = t.get("socket") or {}
    if sk:
        if sk.get("lport") is not None:
            parts.append(f"sock={esc(sk.get('protocol'))} {esc(sk.get('laddr'))}:{sk['lport']}"
                         f"->{esc(sk.get('raddr'))}:{sk.get('rport')}")
        else:
            parts.append(f"sock={esc(sk.get('family'))}/{esc(sk.get('type'))}")
    if t.get("image_abi"):
        parts.append(f"image_abi={esc(t['image_abi'])}")
    if sc.get("argv") is not None:
        parts.append("[" + ",".join(f'"{esc(a)}"' for a in sc["argv"]) + "]")
    return " ".join(parts) or "-"


class Viewer:
    def __init__(self, args: argparse.Namespace, out=sys.stdout, err=sys.stderr) -> None:
        import jsonschema

        self.a, self.out, self.err = args, out, err
        self.validator = jsonschema.Draft202012Validator(json.loads(SCHEMA.read_text()))
        self.lineno = 0
        self.valid = self.invalid = self.matched = 0
        self.by_abi: collections.Counter = collections.Counter()
        self.by_op: collections.Counter = collections.Counter()
        self.by_name: collections.Counter = collections.Counter()
        self.metrics: dict | None = None
        self.t0: int | None = None

    def bad(self, msg: str) -> None:
        self.invalid += 1
        if self.invalid <= MAX_ERR_SHOWN:
            print(f"kis_view: dòng {self.lineno} không hợp lệ: {msg}", file=self.err)

    def feed(self, line: str) -> None:
        """Một dòng hoàn chỉnh (không kèm '\\n')."""
        self.lineno += 1
        if not line.strip():
            return
        try:
            ev = json.loads(line)
        except json.JSONDecodeError as e:
            self.bad(f"JSON hỏng ({e.msg})")
            return
        if not isinstance(ev, dict):
            self.bad("không phải object JSON")
            return
        errs = sorted(self.validator.iter_errors(ev), key=lambda e: list(e.path))
        if errs:
            where = "/".join(str(p) for p in errs[0].path) or "(gốc)"
            self.bad(f"sequence {ev.get('sequence')}: {where}: {errs[0].message}")
            return
        self.valid += 1
        if self.t0 is None and isinstance(ev.get("monotonic_ns"), int):
            self.t0 = ev["monotonic_ns"]
        if ev["event_type"] == "agent_health" and ev.get("metrics"):
            self.metrics = ev["metrics"]
        if not self.match(ev):
            return
        self.matched += 1
        self.by_abi[ev.get("abi") or "-"] += 1
        self.by_op[ev.get("operation") or "-"] += 1
        if ev.get("syscall"):
            self.by_name[ev["syscall"].get("name", "?")] += 1
        if self.a.json:
            print(json.dumps(ev, ensure_ascii=True, separators=(",", ":")), file=self.out)
        else:
            print(self.render(ev), file=self.out)

    def match(self, ev: dict) -> bool:
        a = self.a
        sc = ev.get("syscall") or {}
        return ((a.abi is None or ev.get("abi") == a.abi)
                and (a.op is None or ev.get("operation") == a.op)
                and (a.type is None or ev.get("event_type") == a.type)
                and (a.tgid is None or ev["process"].get("tgid") == a.tgid)
                and (a.name is None or sc.get("name") == a.name)
                and (a.service is None or ev.get("service_id") == a.service)
                and (a.decision is None or ev.get("decision") == a.decision)
                and (a.rule is None or ev.get("rule_id") == a.rule))

    def render(self, ev: dict) -> str:
        mono = ev.get("monotonic_ns")
        ts = f"+{(mono - self.t0) / 1e9:9.3f}s" if isinstance(mono, int) and self.t0 is not None \
            else f"{esc(ev['timestamp']):>11}"
        p = ev["process"]
        if ev["event_type"] == "policy_deployment":
            po = ev["policy"]
            e = po.get("error")
            ents = po.get("entries") or {}
            extra = (f" v={po.get('version')} active={po.get('active_version')}"
                     f" prev={po.get('previous_version')} slot={po.get('slot')}"
                     f" mode={esc(po.get('global_mode'))}")
            if ents:
                extra += f" exec={ents.get('exec')} net={ents.get('net')}"
            if e:
                extra += f" error={esc(e.get('code'))}: {esc(e.get('detail'))}"
            for u in po.get("unresolved") or []:
                extra += (f"\n{'':>12} unresolved {esc(u.get('service_id'))} {esc(u.get('path') or u.get('target'))}"
                          f" ({esc(u.get('error'))})")
            return f"{ts} [policy {esc(po.get('status'))}]{extra}"
        if ev["event_type"] == "agent_health":
            st = esc(ev.get("status", "?"))
            extra = ""
            if ev.get("metrics"):
                m = ev["metrics"]
                extra = (f" lost={m.get('ringbuf_lost')} exit_without_entry="
                         f"{m.get('exit_without_entry')} emitted={m.get('events_emitted')}")
            cs = ev.get("census")
            if isinstance(cs, dict):
                extra += f" census={cs.get('tasks')}/{cs.get('procs')}" + "".join(
                    f" {esc(k)}={v.get('tasks')}/{v.get('procs')}" for k, v in (cs.get("by_service") or {}).items())
                if cs.get("error"):
                    extra += f" census_error={esc(cs['error'])}"
            if ev.get("filter"):
                extra += f" filter={esc(ev['filter'])}"
            if ev.get("services"):
                extra += " services=" + ",".join(
                    esc(x.get("service_id")) + ("" if x.get("resolved") else "(unresolved)")
                    for x in ev["services"])
            if ev.get("watch"):
                extra += " watch=" + ",".join(str(w.get("tgid")) for w in ev["watch"])
            if ev.get("syscalls"):
                extra += f" syscalls={esc(ev['syscalls'])}"
            if ev.get("reason"):
                extra += f" reason={esc(ev['reason'])}"
            ps = ev.get("policy_state")
            if isinstance(ps, dict):
                extra += f" policy=v{ps.get('active_version')}/{esc(ps.get('global_mode'))}"
            if ev.get("shells"):
                extra += " shells=" + ",".join(esc(x) for x in ev["shells"])
            sd = ev.get("seed")
            if isinstance(sd, dict):
                extra += (f" passes={sd.get('passes')} converged={sd.get('converged')}"
                          f" roots={sd.get('roots')} desc={sd.get('descendants')}"
                          f" incomplete={sd.get('incomplete')} already={sd.get('already')}"
                          " deferred=" + "/".join(str(p.get("deferred")) for p in sd.get("pass", [])))
                if sd.get("forced_final"):
                    extra += " FORCED_FINAL"
                if sd.get("error"):
                    extra += f" error={esc(sd['error'])}"
                for t in sd.get("incomplete_tasks", []):
                    extra += (f"\n{'':>12} incomplete tgid={t.get('tgid')} {esc(t.get('comm', ''))}"
                              f" svc={esc(t.get('service_id') or '?')} d={t.get('depth')}"
                              f" reason={esc(t.get('reason', ''))}")
            return f"{ts} [health {st}]{extra}"
        sc = ev.get("syscall") or {}
        call = f"{esc(sc.get('name', '?'))}({sc.get('id', '?')})" if sc else "-"
        ex = ev.get("exit")
        if isinstance(ex, dict):
            ret = f"code={ex.get('code')}" if ex.get("signal") is None else f"sig={ex.get('signal')}"
        elif sc.get("phase") == "exit":
            ret = f"ret={sc.get('return_value')}"
        elif sc.get("exit_code") is not None:
            ret = f"code={sc['exit_code']}"
        else:
            ret = "ret=-"
        if ev["event_type"] == "policy_decision":
            ret = (f"rule={ev.get('rule_id')} v={ev.get('policy_version')} {esc(ev.get('mode'))}"
                   + (f" {esc(ev['severity'])}" if ev.get("severity") else "")
                   + (f" errno={ev['decision_errno']}" if ev.get("decision_errno") is not None else ""))
            ms = ev.get("matched_state")
            if isinstance(ms, dict):
                ret += (f" state={esc(ms.get('reason', '?'))}:"
                        + "+".join(esc(x) for x in ms.get("target_taint", []) + ms.get("required_flags", [])))
        flags = ("T" if sc.get("args_truncated") else "") + ("E" if ev.get("extraction_error") else "")
        lin = ""
        ln = p.get("lineage")
        if ln:
            st = f" start={p['start_ns'] / 1e9:.3f}" if isinstance(p.get("start_ns"), int) else ""
            bf = p.get("behavior_flags") or []
            lin = (f" [{esc(ev.get('service_id') or '?')} root={p.get('root_tgid')}{st} d={ln.get('depth')} "
                   f"{esc(ln.get('origin'))} {esc(ln.get('source'))}"
                   + (f" flags={'+'.join(esc(f) for f in bf)}" if bf else "") + "]")
        return (f"{ts} {esc(ev.get('abi') or '-'):<8} {p['pid']:>5}/{p['tgid']:<5} "
                f"{esc(p.get('comm', '')):<15} {call:<14} {esc(ev.get('operation') or '-'):<14} "
                f"{target_summary(ev)}  {ret} {esc(ev['decision'])}"
                + (f" {flags}" if flags else "") + lin)

    def summary(self, partial: int) -> None:
        f = self.err if self.a.json else self.out

        def top(c: collections.Counter, n: int = 8) -> str:
            return ", ".join(f"{esc(k)}={v}" for k, v in c.most_common(n)) or "-"

        print(f"-- {self.valid} event hợp lệ, {self.invalid} không hợp lệ, {self.matched} khớp bộ lọc"
              + (f", {partial} byte dòng dở chưa kết thúc" if partial else ""), file=f)
        if self.matched:
            print(f"   abi: {top(self.by_abi)}", file=f)
            print(f"   operation: {top(self.by_op)}", file=f)
            print(f"   syscall: {top(self.by_name)}", file=f)
        if self.metrics:
            m = self.metrics
            print(f"   metrics cuối: ringbuf_lost={m.get('ringbuf_lost')} "
                  f"exit_without_entry={m.get('exit_without_entry')} read_err={m.get('read_err')} "
                  f"events_emitted={m.get('events_emitted')}", file=f)


def read_all(v: Viewer, stream) -> int:
    """Đọc tới EOF. Dòng cuối thiếu '\\n' của file đã đóng là dòng hoàn chỉnh."""
    for line in stream:
        v.feed(line.rstrip("\n"))
    return 0


def follow(v: Viewer, path: Path, max_idle: float) -> int:
    """Đọc tiếp khi file lớn lên; trả số byte của dòng dở còn giữ lúc dừng."""
    buf, pos, idle = b"", 0, 0.0
    while True:
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            size = 0
        if size < pos:
            print(f"kis_view: {path} bị thu ngắn ({pos} -> {size} byte), đọc lại từ đầu",
                  file=v.err)
            buf, pos = b"", 0
        chunk = b""
        if size > pos:
            with open(path, "rb") as f:
                f.seek(pos)
                chunk = f.read(size - pos)
            pos += len(chunk)
        if chunk:
            idle = 0.0
            buf += chunk
            *lines, buf = buf.split(b"\n")
            for line in lines:
                v.feed(line.decode("utf-8", errors="replace"))
            v.out.flush()
        else:
            if max_idle and idle >= max_idle:
                return len(buf)
            time.sleep(POLL_S)
            idle += POLL_S


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", nargs="?", default="-", help="file JSONL hoặc - (stdin, mặc định)")
    ap.add_argument("--abi")
    ap.add_argument("--op", help="operation, vd. process.exec")
    ap.add_argument("--type", help="event_type, vd. syscall hoặc agent_health")
    ap.add_argument("--tgid", type=int)
    ap.add_argument("--name", help="tên syscall theo bảng của ABI trong event")
    ap.add_argument("--service", help="service_id, vd. httpd (Phase 2)")
    ap.add_argument("--decision", help="vd. would_deny, deny, allow, error_allow, observed (Phase 3)")
    ap.add_argument("--rule", type=int, help="rule_id (Phase 3)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--min-match", type=int, default=0)
    ap.add_argument("--no-summary", action="store_true")
    ap.add_argument("--follow", action="store_true")
    ap.add_argument("--max-idle", type=float, default=0.0)
    a = ap.parse_args(argv)
    if a.follow and a.file == "-":
        ap.error("--follow cần FILE, không dùng với stdin")

    def on_term(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, on_term)
    v = Viewer(a)
    partial = 0
    try:
        if a.follow:
            partial = follow(v, Path(a.file), a.max_idle)
        elif a.file == "-":
            read_all(v, sys.stdin)
        else:
            with open(a.file, encoding="utf-8", errors="replace") as f:
                read_all(v, f)
    except KeyboardInterrupt:
        pass
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    if not a.no_summary:
        v.summary(partial)
    if a.strict and v.invalid:
        return EXIT_INVALID
    if v.matched < a.min_match:
        print(f"kis_view: chỉ {v.matched} event khớp bộ lọc, cần ≥ {a.min_match}", file=sys.stderr)
        return EXIT_MIN_MATCH
    return 0


if __name__ == "__main__":
    sys.exit(main())
