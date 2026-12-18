#!/usr/bin/env python3
"""Chấm điểm độ chính xác phát hiện (mục 4.3.2) từ một hoặc nhiều thư mục kết quả.

  score_detection.py DIR [DIR...] [--pad 1.0] [--service httpd]

Mỗi DIR (do run-detection.sh tạo) có cases.jsonl (mỗi dòng một lần chạy một ca, cửa sổ [t0, t1]
theo /proc/uptime của guest) và agent.jsonl (log của agent). Một lần chạy được coi là BỊ PHÁT
HIỆN khi trong [t0 - pad, t1 + pad] có ít nhất một event policy_decision deny/would_deny của dịch
vụ. Không tin cờ nào của script chạy: chỉ đối chiếu log agent với nhãn của ca.

  ca tấn công:   phát hiện -> TP, không -> FN
  ca bình thường: phát hiện -> FP, không -> TN    (ca idle tính riêng: số cảnh báo / giờ)

Ghi vào từng DIR: report.md, per-case.csv, runs.csv, summary.json. Nhiều DIR -> thêm bảng so sánh
in ra stdout. Chỉ dùng thư viện chuẩn.
"""
from __future__ import annotations

import argparse
import collections
import csv
import json
import math
import sys
from pathlib import Path

ALERT = {"deny", "would_deny"}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (math.nan, math.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def pct(x: float) -> str:
    return "—" if x != x else f"{100 * x:.1f}%"


def load_jsonl(p: Path) -> list[dict]:
    out = []
    if not p.exists():
        return out
    for line in p.read_text(errors="replace").splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def mode_of(runs: list[dict], meta: dict) -> str:
    return meta.get("mode") or (runs[0].get("mode") if runs else "?")


def score(d: Path, pad: float, service: str) -> dict:
    runs = [r for r in load_jsonl(d / "cases.jsonl") if r.get("label") in ("attack", "benign")]
    meta = next((r for r in load_jsonl(d / "cases.jsonl") if r.get("label") == "meta"), {})
    ev = load_jsonl(d / "agent.jsonl")
    if not ev:
        sys.exit(f"{d}: thiếu hoặc rỗng agent.jsonl")
    dec = [e for e in ev if e.get("event_type") == "policy_decision" and e.get("decision") in ALERT
           and (service is None or e.get("service_id") == service) and e.get("monotonic_ns")]
    last_metrics = next((e["metrics"] for e in reversed(ev) if isinstance(e.get("metrics"), dict)), {})
    used = set()
    for r in runs:
        lo, hi = float(r["t0"]) - pad, float(r["t1"]) + pad
        mine = [i for i, e in enumerate(dec) if lo <= e["monotonic_ns"] / 1e9 <= hi]
        used.update(mine)
        r["_alerts"] = [dec[i] for i in mine]
        r["_detected"] = bool(mine)
        r["_rules"] = sorted({str(dec[i].get("rule_id")) for i in mine})
    unassigned = [e for i, e in enumerate(dec) if i not in used]

    scored = [r for r in runs if r.get("group") != "idle"]
    idle = [r for r in runs if r.get("group") == "idle"]
    atk = [r for r in scored if r["label"] == "attack"]
    inscope = [r for r in atk if str(r.get("expected")) != "-"]
    ben = [r for r in scored if r["label"] == "benign"]
    tp = sum(r["_detected"] for r in atk)
    fn = len(atk) - tp
    fp = sum(r["_detected"] for r in ben)
    tn = len(ben) - fp
    tp_in = sum(r["_detected"] for r in inscope)
    prec = tp / (tp + fp) if tp + fp else math.nan
    tpr = tp / len(atk) if atk else math.nan
    fpr = fp / len(ben) if ben else math.nan
    f1 = 2 * prec * tpr / (prec + tpr) if prec == prec and tpr == tpr and prec + tpr else math.nan
    # mục tiêu tấn công (enforce: tỷ lệ chặn = mục tiêu không đạt / ca có kiểm mục tiêu)
    goal_checked = [r for r in atk if r.get("goal") is not None]
    goal_hit = sum(bool(r.get("goal")) for r in goal_checked)
    func_checked = [r for r in ben if r.get("functional_ok") is not None]
    func_ok = sum(bool(r.get("functional_ok")) for r in func_checked)
    idle_alerts = sum(len(r["_alerts"]) for r in idle)
    idle_hours = sum(float(r["t1"]) - float(r["t0"]) for r in idle) / 3600

    # bảng theo ca
    by = collections.OrderedDict()
    for r in sorted(runs, key=lambda x: (x["label"] != "attack", str(x["case"]))):
        c = by.setdefault(r["case"], {"case": r["case"], "label": r["label"], "group": r.get("group"),
                                      "expected": str(r.get("expected")), "runs": 0, "detected": 0,
                                      "rules": collections.Counter(), "goal_hit": 0, "goal_checked": 0,
                                      "func_ok": 0, "func_checked": 0, "alerts": 0, "detail": r.get("detail", "")})
        c["runs"] += 1
        c["detected"] += r["_detected"]
        c["alerts"] += len(r["_alerts"])
        c["rules"].update(str(e.get("rule_id")) for e in r["_alerts"])
        if r["label"] == "attack" and r.get("goal") is not None:
            c["goal_checked"] += 1
            c["goal_hit"] += bool(r["goal"])
        if r["label"] == "benign" and r.get("functional_ok") is not None:
            c["func_checked"] += 1
            c["func_ok"] += bool(r["functional_ok"])
    mism = []
    if mode_of(runs, meta) == "audit":
        # audit không chặn: ca tấn công không đạt mục tiêu ở lượt này là ca hỏng (payload bị cắt,
        # công cụ không có trên firmware...), cần sửa trước khi dùng số liệu của ca đó
        for c in by.values():
            if c["label"] == "attack" and c["goal_checked"] and c["goal_hit"] < c["goal_checked"]:
                mism.append(f"{c['case']}: ở audit mục tiêu chỉ đạt {c['goal_hit']}/{c['goal_checked']} "
                            f"lần — kiểm tra payload hoặc công cụ trên firmware trước khi tính ca này")
    for c in by.values():
        exp = set(c["expected"].split(",")) if c["expected"] not in ("-", "None") else set()
        seen = set(c["rules"])
        if c["label"] == "attack" and seen - exp:
            mism.append(f"{c['case']}: luật ngoài dự kiến {sorted(seen - exp)}")

    mode = meta.get("mode") or (runs[0].get("mode") if runs else "?")
    pset = meta.get("set") or (runs[0].get("set") if runs else "?")
    summary = {
        "dir": str(d), "mode": mode, "set": pset, "pad_s": pad,
        "attack_runs": len(atk), "attack_runs_in_scope": len(inscope), "benign_runs": len(ben),
        "TP": tp, "FN": fn, "FP": fp, "TN": tn,
        "TPR": tpr, "TPR_ci95": wilson(tp, len(atk)),
        "TPR_in_scope": tp_in / len(inscope) if inscope else math.nan,
        "TPR_in_scope_ci95": wilson(tp_in, len(inscope)),
        "FPR": fpr, "FPR_ci95": wilson(fp, len(ben)), "precision": prec, "F1": f1,
        "attack_goal_reached": goal_hit, "attack_goal_checked": len(goal_checked),
        "benign_functional_ok": func_ok, "benign_functional_checked": len(func_checked),
        "idle_hours": idle_hours, "idle_alerts": idle_alerts,
        "idle_alerts_per_hour": idle_alerts / idle_hours if idle_hours else math.nan,
        "decisions_total": len(dec), "decisions_unassigned": len(unassigned),
        "rule_mismatch": mism,
        "agent_metrics_last": {k: last_metrics.get(k) for k in
                               ("events_emitted", "ringbuf_lost", "pol_deny", "pol_would_deny",
                                "pol_evt_lost", "pol_incomplete_audit", "lineage_create_fail")
                               if k in last_metrics},
    }

    # ---- ghi file
    with open(d / "runs.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["case", "label", "group", "rep", "t0", "t1", "detected", "rules", "goal",
                    "functional_ok", "http_code"])
        for r in runs:
            w.writerow([r["case"], r["label"], r.get("group"), r.get("rep"), r["t0"], r["t1"],
                        int(r["_detected"]), " ".join(r["_rules"]), r.get("goal"),
                        r.get("functional_ok"), r.get("http_code")])
    with open(d / "per-case.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["case", "label", "group", "expected", "runs", "detected", "rules",
                    "goal_reached", "goal_checked", "functional_ok", "functional_checked"])
        for c in by.values():
            w.writerow([c["case"], c["label"], c["group"], c["expected"], c["runs"], c["detected"],
                        " ".join(f"{k}×{v}" for k, v in sorted(c["rules"].items())),
                        c["goal_hit"], c["goal_checked"], c["func_ok"], c["func_checked"]])
    (d / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2,
                                               default=lambda x: None))

    lines = [f"# Độ chính xác phát hiện — bộ luật {pset}, chế độ {mode}", ""]
    lines += ["## Theo từng ca", "",
              "| Ca | Nhãn | Nhóm | Luật dự kiến | Số lần chạy | Số lần phát hiện | Luật ghi nhận | "
              "Mục tiêu tấn công đạt / chức năng hoạt động |",
              "|---|---|---|---|---|---|---|---|"]
    for c in by.values():
        res = (f"{c['goal_hit']}/{c['goal_checked']}" if c["label"] == "attack"
               else f"{c['func_ok']}/{c['func_checked']}" if c["func_checked"] else "—")
        rules = ", ".join(f"{k} ×{v}" for k, v in sorted(c["rules"].items())) or "—"
        lines.append(f"| {c['case']} | {'tấn công' if c['label'] == 'attack' else 'bình thường'} | "
                     f"{c['group']} | {c['expected']} | {c['runs']} | {c['detected']} | {rules} | {res} |")
    ci = lambda t: f"[{pct(t[0])}; {pct(t[1])}]"
    lines += ["", "## Ma trận nhầm lẫn", "",
              "| | Hệ thống báo | Hệ thống không báo |", "|---|---|---|",
              f"| Ca tấn công ({len(atk)} lần) | TP = {tp} | FN = {fn} |",
              f"| Ca bình thường ({len(ben)} lần) | FP = {fp} | TN = {tn} |", "",
              "## Chỉ số", "",
              "| Chỉ số | Giá trị | Khoảng tin cậy 95% (Wilson) |", "|---|---|---|",
              f"| Tỷ lệ phát hiện TPR (mọi ca tấn công) | {pct(tpr)} | {ci(summary['TPR_ci95'])} |",
              f"| Tỷ lệ phát hiện trong phạm vi luật | {pct(summary['TPR_in_scope'])} | {ci(summary['TPR_in_scope_ci95'])} |",
              f"| Tỷ lệ phát hiện sai FPR | {pct(fpr)} | {ci(summary['FPR_ci95'])} |",
              f"| Độ chính xác (precision) | {pct(prec)} | |",
              f"| F1 | {'—' if f1 != f1 else f'{f1:.3f}'} | |"]
    if goal_checked:
        lines.append(f"| Ca tấn công đạt mục tiêu | {goal_hit}/{len(goal_checked)} | |")
    if func_checked:
        lines.append(f"| Thao tác bình thường hoạt động | {func_ok}/{len(func_checked)} | |")
    if idle:
        lines.append(f"| Cảnh báo khi chạy nền | {idle_alerts} trong {idle_hours:.2f} giờ "
                     f"({'—' if not idle_hours else f'{idle_alerts / idle_hours:.2f}'}/giờ) | |")
    lines += ["", "## Kiểm tra dữ liệu", "",
              f"- Quyết định deny/would_deny của {service}: {len(dec)}; không thuộc cửa sổ ca nào: "
              f"{len(unassigned)} (nếu lớn: đồng hồ guest lệch, tăng --pad hoặc kiểm tra lại)."]
    for u in unassigned[:10]:
        lines.append(f"  - t={u['monotonic_ns'] / 1e9:.3f}s rule={u.get('rule_id')} "
                     f"{u.get('decision')} {((u.get('target') or {}).get('path'))}")
    for m in mism:
        lines.append(f"- {m}")
    if summary["agent_metrics_last"]:
        lines.append(f"- Bộ đếm cuối của agent: {summary['agent_metrics_last']}")
    (d / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return summary


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dirs", nargs="+")
    ap.add_argument("--pad", type=float, default=1.0)
    ap.add_argument("--service", default="httpd")
    a = ap.parse_args()
    sums = [score(Path(x), a.pad, a.service) for x in a.dirs]
    if len(sums) > 1:
        print("\n## So sánh các lượt\n")
        print("| Bộ luật | Chế độ | TP | FN | FP | TN | TPR | FPR | Tấn công đạt mục tiêu |")
        print("|---|---|---|---|---|---|---|---|---|")
        for s in sums:
            print(f"| {s['set']} | {s['mode']} | {s['TP']} | {s['FN']} | {s['FP']} | {s['TN']} | "
                  f"{pct(s['TPR'])} | {pct(s['FPR'])} | {s['attack_goal_reached']}/{s['attack_goal_checked']} |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
