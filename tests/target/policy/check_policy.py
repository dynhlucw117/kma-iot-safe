#!/usr/bin/env python3
"""Kiểm event JSONL của `kis_agent observe --service ... --policy FILE.kpol` (Phase 3–4).

  check_policy.py CASE FILE.jsonl --expect EXPECT.json [--steps STEPS.log] [--stat STAT.txt]
                  [--rc N]                                            # exit 1 nếu có FAIL

CASE:
  run              agent chạy với policy hợp lệ; dịch vụ test (svc-test) chạy một chuỗi bước
                   (STEPS.log): exec một bản copy helper, hoặc (P3-S2) connect bằng helper.
                   EXPECT.json nêu với từng bước quyết định mong đợi (deny/would_deny/allow + rule,
                   depth, tracking) và kết quả thao tác (exit/errno exec, errno connect), hoặc
                   decision null (không có quyết định). EXPECT.enforce=false: mọi quyết định phải
                   là audit (INV-3). exec64/exec32 (P3-S1) là bí danh của run.
                   Phase 4: op `mmap` (memory.executable, errno từ dòng "mmap x|r …"), `listen`;
                   mỗi quyết định so `matched_state` với EXPECT (mặc định null), `taint` (đích có
                   written_by_service của svc-test hay không) và `flags` (behavior_flags) nếu nêu.
  rejected         policy bị agent từ chối TRƯỚC khi nạp BPF: đúng một event policy_deployment
                   status=rejected với error.code mong đợi, agent exit 2 (--rc).
STEPS.log do script test ghi trong guest: "step NAME", output của helper ("tree <vai> pid=N",
"helper abi=<abi> pid=N" do chính image đích in sau exec), rồi "rc NAME <exit code>". PID tiến
trình gọi exec = PID trong dòng "helper abi=" (exec giữ PID) — nguồn độc lập với event.
STAT.txt: `kis_exec_helper64 stat` của các file đích (st_dev mã hoá userspace) để kiểm dev/inode
của event (do nhân resolve, s_dev) — kiểm phép đổi dev của agent (quy tắc 22).
Không tin cờ của agent: quyết định, rule, version, depth, ABI đều được đối chiếu với EXPECT,
log helper và stat; bộ đếm pol_* chỉ được so với số event đếm lại.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "observer"))
import check_observe as co  # noqa: E402

SVC = "svc-test"


# định dạng log bước dùng chung với scripts/py/report.py (demo)
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts" / "py"))
from kis_steps import CONN_RE, LISTEN_RE, MMAP_RE, parse_steps  # noqa: E402,F401


def deployments(events: list[dict]) -> list[dict]:
    return [e for e in events if e.get("event_type") == "policy_deployment"]


def check_rejected(c: co.Checker, events: list[dict], parse_errs: list[str], exp: dict,
                   rc: int | None) -> None:
    import jsonschema

    c.ok(not parse_errs, "mọi dòng là JSON hợp lệ")
    v = jsonschema.Draft202012Validator(json.loads(co.SCHEMA.read_text()))
    bad = [err.message for e in events for err in v.iter_errors(e)]
    c.ok(not bad, f"{len(events)} event đạt schema" + (f" ({bad[0]})" if bad else ""))
    c.ok(rc == 2, f"agent exit {rc} (cần 2: policy sai, không nạp BPF)")
    c.ok(len(events) == 1 and events[0].get("event_type") == "policy_deployment",
         f"đúng một event policy_deployment, không có started ({[e.get('event_type') for e in events]})")
    if not events:
        return
    po = events[0].get("policy") or {}
    err = po.get("error") or {}
    c.ok(po.get("status") == "rejected", f"status={po.get('status')} (cần rejected)")
    c.ok(err.get("code") == exp["error_code"], f"error.code={err.get('code')} (cần {exp['error_code']})"
         + f" — {err.get('detail')}")
    c.ok(po.get("active_version") is None, "không có policy nào active (agent không chạy tiếp)")
    c.ok(po.get("version") == exp.get("version"), f"version={po.get('version')} (cần {exp.get('version')})")


def want_mode(st: dict) -> str:
    """deny luôn enforce, would_deny luôn audit; allow mang mode của rule (mặc định audit)"""
    return {"deny": "enforce", "would_deny": "audit"}.get(st["decision"], st.get("mode", "audit"))


def check_run(c: co.Checker, events: list[dict], parse_errs: list[str], exp: dict,
              steps: dict[str, dict], stat: dict) -> None:
    co.check_common(c, events, parse_errs)
    dec = co.decisions(events)
    abi, ver = exp["abi"], exp["policy_version"]

    # ---- policy được nạp trước khi hook attach, báo một lần
    deps = deployments(events)
    if c.ok(len(deps) == 1, f"đúng một policy_deployment ({len(deps)})"):
        po = deps[0]["policy"]
        c.ok(po["status"] == "activated" and po["version"] == ver and po["active_version"] == ver
             and po["slot"] == 0 and po["previous_version"] is None and po["error"] is None,
             f"activated v{po.get('version')} khe {po.get('slot')} (cần v{ver} khe 0)")
        ent = po.get("entries", {})
        c.ok(ent.get("exec") == exp["entries_exec"] and ent.get("net") == exp.get("entries_net", 0),
             f"entries={ent} (cần exec {exp['entries_exec']}, net {exp.get('entries_net', 0)})")
        got_u = sorted([u["service_id"], u.get("path") or u.get("target"), u["error"]]
                       for u in po.get("unresolved", []))
        c.ok(got_u == sorted(exp.get("unresolved", [])),
             f"unresolved={got_u} (cần {sorted(exp.get('unresolved', []))})")
        c.ok(po.get("rules") == exp["rules"], f"rules={po.get('rules')} (cần {exp['rules']})")
    ps = events[0].get("policy_state") or {}
    c.ok(ps.get("active_version") == ver, f"started.policy_state.active_version={ps.get('active_version')}")

    # ---- bất biến của mọi event quyết định
    c.ok(all(e.get("service_id") == SVC and e["process"].get("lineage") for e in dec),
         f"mọi quyết định thuộc lineage {SVC}")
    c.ok(all(e.get("abi") == abi and e.get("syscall") is None for e in dec),
         f"mọi quyết định: abi={abi} (ABI của task gọi), syscall=null")
    c.ok(all(e.get("policy_version") == ver for e in dec),
         f"mọi quyết định mang policy_version={ver}")
    if not exp.get("enforce"):
        c.ok(all(e.get("mode") == "audit" for e in dec)
             and not any(e["decision"] == "deny" for e in dec), "không có deny ở audit (INV-3)")
    c.ok(all(e.get("decision_errno") == -1 and e.get("mode") == "enforce"
             for e in dec if e["decision"] == "deny"), "mọi deny: mode=enforce, decision_errno=-1")

    # ---- từng bước
    positives = 0
    sc = co.syscalls(events)
    for st in exp["steps"]:
        name, op = st["name"], st.get("op", "exec")
        s = steps.get(name)
        if not c.ok(s is not None and s["pids"].get(op),
                    f"{name}: có log bước và PID tiến trình thao tác ({op})"):
            continue
        pid = s["pids"][op]
        # kết quả thao tác theo log helper (nguồn độc lập với event)
        if op == "exec":
            want_rc, want_err = st.get("rc", 0), st.get("exec_errno", 0)
            c.ok(s["rc"] == want_rc and s["exec_errno"] == want_err,
                 f"{name}: exec " + ("thành công" if not want_err else f"bị chặn errno={want_err}")
                 + f", exit {s['rc']} errno={s['exec_errno']} (cần exit {want_rc} errno {want_err})")
            sys_names, want_ret = ("execve", "execveat"), -want_err
        elif op in ("mmap", "listen"):              # P4: errno từ log helper
            r = s[op] or {}
            c.ok(r.get("errno") == st["errno"], f"{name}: {op} errno={r.get('errno')} (cần {st['errno']})")
            # mmap không thuộc tập syscall default của observer: không có event syscall để đối chiếu
            sys_names, want_ret = (("listen",), -st["errno"]) if op == "listen" else ((), 0)
        else:
            cn = s["conn"] or {}
            c.ok(cn.get("errno") == st["errno"],
                 f"{name}: connect errno={cn.get('errno')} (cần {st['errno']})")
            sys_names, want_ret = ("connect",), -st["errno"] if st["errno"] else 0
        mine = [e for e in dec if e["process"]["tgid"] == pid]
        done = [x for x in sc if x["process"]["tgid"] == pid
                and (x.get("syscall") or {}).get("phase") == "exit"
                and (x.get("syscall") or {}).get("name") in sys_names]
        if st.get("lineage", True) and sys_names:
            # nhân trả đúng giá trị đó cho syscall (event syscall của observer)
            c.ok(len(done) == 1 and done[0]["syscall"].get("return_value") == want_ret,
                 f"{name}: event {sys_names[0]} ret={want_ret} của pid {pid}"
                 f" ({[x['syscall'].get('return_value') for x in done]})")
        if st["decision"] is None:
            c.ok(not mine, f"{name}: (âm) không có quyết định cho pid {pid}"
                 + (f" — có rule {[e.get('rule_id') for e in mine]}" if mine else ""))
            continue
        positives += 1
        if not c.ok(len(mine) == 1, f"{name}: đúng một quyết định cho pid {pid} ({len(mine)})"):
            continue
        e = mine[0]
        t = e.get("target") or {}
        c.ok(e["decision"] == st["decision"] and e.get("rule_id") == st["rule"]
             and e.get("severity") == st["severity"],
             f"{name}: {e['decision']} rule {e.get('rule_id')} {e.get('severity')}"
             f" (cần {st['decision']} rule {st['rule']} {st['severity']})")
        c.ok(e.get("mode") == want_mode(st), f"{name}: mode={e.get('mode')} (cần {want_mode(st)})")
        c.ok(e["process"]["lineage"]["depth"] == st["depth"],
             f"{name}: depth {e['process']['lineage']['depth']} (cần {st['depth']})")
        trk = st.get("tracking", "complete")
        c.ok(e.get("tracking_state") == trk and e["process"]["lineage"].get("source")
             == ("incomplete" if trk == "incomplete" else e["process"]["lineage"].get("source")),
             f"{name}: tracking_state={e.get('tracking_state')} (cần {trk})")
        if op == "exec":
            c.ok(e.get("operation") == "process.exec" and t.get("path") == st["target"],
                 f"{name}: process.exec target.path={t.get('path')}")
        elif op == "mmap":
            c.ok(e.get("operation") == "memory.executable" and t.get("path") == st["target"]
                 and (t.get("prot", 0) & 4), f"{name}: memory.executable target.path={t.get('path')}"
                 f" prot={t.get('prot')} (cần {st['target']}, PROT_EXEC)")
        elif op == "listen":
            c.ok(e.get("operation") == "network.listen", f"{name}: operation={e.get('operation')}")
        else:
            c.ok(e.get("operation") == "network.connect" and t.get("daddr") == st["daddr"]
                 and t.get("dport") == st["dport"] and t.get("protocol") == st["protocol"]
                 and t.get("family") == st.get("family", "inet"),
                 f"{name}: network.connect {t.get('family')} {t.get('daddr')}:{t.get('dport')}"
                 f" {t.get('protocol')} (cần {st.get('family', 'inet')} {st['daddr']}:{st['dport']}"
                 f" {st['protocol']})")
        if st["decision"] != "deny":
            c.ok(e.get("decision_errno") is None, f"{name}: decision_errno=null (không chặn)")
        # (P4) điều kiện trạng thái đã khớp (INV-4, FR-DET-005); null khi rule không dùng trạng thái
        c.ok(e.get("matched_state") == st.get("matched_state"),
             f"{name}: matched_state={e.get('matched_state')} (cần {st.get('matched_state')})")
        if "taint" in st:
            want_t = ["written_by_service"] if st["taint"] else []
            c.ok(t.get("taint") == want_t and (SVC in t.get("taint_services", [])) == st["taint"],
                 f"{name}: target.taint={t.get('taint')} taint_services={t.get('taint_services')}")
        if "flags" in st:
            c.ok(e["process"].get("behavior_flags") == st["flags"],
                 f"{name}: behavior_flags={e['process'].get('behavior_flags')} (cần {st['flags']})")
        if st.get("stat"):
            want = stat.get(st["stat"])
            c.ok(want is not None and (t.get("dev"), t.get("inode")) == want,
                 f"{name}: dev/inode {t.get('dev')}/{t.get('inode')} khớp stat {want} (đổi st_dev -> s_dev)")
            if st.get("dev_major_gt0"):
                c.ok(int(str(t.get("dev", "0:0")).split(":")[0]) > 0,
                     f"{name}: đích trên rootfs ext2, major > 0 ({t.get('dev')})")
        if sys_names:
            c.ok(bool(done) and e["sequence"] < done[0]["sequence"],
                 f"{name}: quyết định LSM đến trước khi {op} hoàn tất")
    c.ok(len(dec) == positives, f"tổng {len(dec)} quyết định = {positives} bước dương (không thừa)")

    # ---- bộ đếm đối chiếu với event đếm lại
    m = events[-1].get("metrics") or {}
    n = {d: sum(1 for e in dec if e["decision"] == d) for d in ("deny", "would_deny", "allow")}
    c.ok(m.get("pol_would_deny") == n["would_deny"] and m.get("pol_deny") == n["deny"],
         f"pol_would_deny={m.get('pol_would_deny')} pol_deny={m.get('pol_deny')}"
         f" = {n['would_deny']}/{n['deny']} event")
    c.ok((m.get("pol_allow") or 0) >= n["allow"], f"pol_allow={m.get('pol_allow')} ≥ {n['allow']} event allow")
    c.ok(m.get("pol_incomplete_audit", 0) == exp.get("incomplete_audit", 0),
         f"pol_incomplete_audit={m.get('pol_incomplete_audit')} (cần {exp.get('incomplete_audit', 0)})")
    c.ok(m.get("events_decision") == len(dec), f"events_decision={m.get('events_decision')}")
    c.ok(m.get("pol_err") == 0 and m.get("pol_evt_lost") == 0,
         f"pol_err={m.get('pol_err')} pol_evt_lost={m.get('pol_evt_lost')}")
    # arm64 6.6: chương trình LSM BPF sau một chương trình trả ≠ 0 không được gọi (trampoline
    # cbnz -> fexit), nên nhánh ret ≠ 0 của ta không bao giờ chạy — kể cả ở ca prev-deny
    c.ok(m.get("pol_prev_ret") == 0, f"pol_prev_ret={m.get('pol_prev_ret')} (= 0 trên kernel này)")
    if "taint_new_min" in exp:                  # P4-S1: inode lần đầu bị taint, không lỗi tạo storage
        c.ok((m.get("pol_taint_new") or 0) >= exp["taint_new_min"] and m.get("pol_taint_fail") == 0,
             f"pol_taint_new={m.get('pol_taint_new')} (≥ {exp['taint_new_min']}),"
             f" pol_taint_fail={m.get('pol_taint_fail')}")
    stp = events[-1].get("policy_state") or {}
    c.ok(stp.get("active_version") == ver, f"stopped.policy_state.active_version={stp.get('active_version')}")


def check(case: str, text: str, exp: dict, steps_text: str = "", stat: dict | None = None,
          rc: int | None = None) -> co.Checker:
    c = co.Checker()
    events, errs = co.parse(text)
    if case == "rejected":
        check_rejected(c, events, errs, exp, rc)
    else:
        check_run(c, events, errs, exp, parse_steps(steps_text), stat or {})
    return c


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("case", choices=["run", "exec64", "exec32", "rejected"])
    ap.add_argument("file")
    ap.add_argument("--expect", required=True)
    ap.add_argument("--steps")
    ap.add_argument("--stat")
    ap.add_argument("--rc", type=int)
    a = ap.parse_args(argv)
    c = check(a.case, Path(a.file).read_text(errors="replace"), json.loads(Path(a.expect).read_text()),
              Path(a.steps).read_text(errors="replace") if a.steps else "",
              co.load_stat(a.stat) if a.stat else None, a.rc)
    for ok, msg in c.results:
        print(f"  {'PASS' if ok else 'FAIL'}  [{a.case}] {msg}")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
