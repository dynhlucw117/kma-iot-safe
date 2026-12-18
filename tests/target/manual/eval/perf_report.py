#!/usr/bin/env python3
"""Tổng hợp số đo hiệu năng (mục 4.3.3).

  perf_report.py latency DIR [DIR...]   # từ bench-httpd.sh
  perf_report.py events  DIR [DIR...]   # từ bench-events.sh

latency: độ trễ yêu cầu httpd theo cấu hình C0–C3 (trung vị, p95, trung bình), mức tăng so với C0
  tính theo từng vòng (trung vị cấu hình / trung vị C0 cùng vòng) để loại trôi giữa các vòng, số
  yêu cầu mỗi giây khi gửi song song, bộ đếm của agent trong lúc đo.
events: theo (kích thước ring buffer, số tiến trình): số lời gọi sinh ra, số event ghi được, số bản
  ghi mất, tốc độ sinh tải, tốc độ agent ghi event (từ agent_health mỗi giây), thời gian xả hàng đợi.

Ghi report.md và *.csv vào từng DIR; vẽ PNG nếu có matplotlib (không bắt buộc). Chỉ cần thư viện
chuẩn để tính số.
"""
from __future__ import annotations

import csv
import json
import statistics as st
import sys
from collections import defaultdict
from pathlib import Path


def q(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    if not xs:
        return float("nan")
    k = (len(xs) - 1) * p
    f = int(k)
    c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


def mean_sd(xs: list[float]) -> tuple[float, float]:
    if not xs:
        return float("nan"), float("nan")
    return st.mean(xs), (st.stdev(xs) if len(xs) > 1 else 0.0)


def fmt(x: float, d: int = 2) -> str:
    return "—" if x != x else f"{x:.{d}f}"


def md_table(head: list[str], rows: list[list]) -> list[str]:
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + \
           ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]


def try_plot():
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        return plt
    except Exception:
        return None


CFG_NAME = {"C0": "C0 – không chạy agent", "C1": "C1 – chỉ quan sát", "C2": "C2 – audit",
            "C3": "C3 – enforce"}


# ------------------------------------------------------------------ latency
def latency(d: Path) -> list[str]:
    seq = defaultdict(list)                  # (cfg, url) -> [ms]
    by_round = defaultdict(list)             # (round, cfg, url) -> [ms]
    errors = defaultdict(int)
    for r in csv.DictReader(open(d / "latency.csv", encoding="utf-8")):
        ok = r["http_code"][:1] in ("2", "3") and r["time_s"]
        key = (r["config"], r["url"])
        if not ok:
            errors[key] += 1
            continue
        ms = float(r["time_s"]) * 1000
        if r["kind"] == "seq":
            seq[key].append(ms)
            by_round[(r["round"], r["config"], r["url"])].append(ms)
    cfgs = sorted({k[0] for k in seq})
    urls = sorted({k[1] for k in seq})
    rounds = sorted({k[0] for k in by_round}, key=int)
    lines = ["# Độ trễ xử lý yêu cầu httpd", ""]
    meta = d / "meta.json"
    if meta.exists():
        m = json.loads(meta.read_text())
        lines += [f"Cấu hình đo: {m.get('rounds')} vòng × {m.get('n')} yêu cầu tuần tự mỗi URL, "
                  f"{m.get('par_n')} yêu cầu với {m.get('par')} luồng song song; guest "
                  f"{m.get('guest_cpus')} vCPU, nhân {m.get('guest_kernel')}.", ""]
    out_rows = []
    for url in urls:
        rows = []
        for c in cfgs:
            xs = seq.get((c, url), [])
            ov = []
            if c != "C0":
                for rd in rounds:
                    a, b = by_round.get((rd, c, url)), by_round.get((rd, "C0", url))
                    if a and b:
                        ov.append((st.median(a) / st.median(b) - 1) * 100)
            ovm, ovs = mean_sd(ov)
            row = [CFG_NAME.get(c, c), len(xs), fmt(st.median(xs) if xs else float("nan")),
                   fmt(q(xs, 0.95)), fmt(st.mean(xs) if xs else float("nan")),
                   "—" if c == "C0" else f"{fmt(ovm, 1)} ± {fmt(ovs, 1)}", errors.get((c, url), 0)]
            rows.append(row)
            out_rows.append([url] + row)
        lines += [f"## URL `{url}` — yêu cầu tuần tự", ""]
        lines += md_table(["Cấu hình", "Số mẫu", "Trung vị (ms)", "p95 (ms)", "Trung bình (ms)",
                           "Tăng so với C0 (%, TB ± ĐLC theo vòng)", "Lỗi"], rows)
        lines.append("")
    with open(d / "latency-summary.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["url", "config", "n", "median_ms", "p95_ms", "mean_ms", "overhead_pct", "errors"])
        w.writerows(out_rows)

    # song song
    par = defaultdict(list)
    if (d / "par.csv").exists():
        for r in csv.DictReader(open(d / "par.csv", encoding="utf-8")):
            wall = float(r["wall_s"] or 0)
            if wall > 0:
                par[(r["config"], r["url"])].append(int(r["ok"]) / wall)
    if par:
        rows = []
        for url in urls:
            base = st.mean(par[("C0", url)]) if par.get(("C0", url)) else float("nan")
            for c in cfgs:
                m, s = mean_sd(par.get((c, url), []))
                rows.append([url, CFG_NAME.get(c, c), f"{fmt(m)} ± {fmt(s)}",
                             "—" if c == "C0" or base != base else fmt((m / base - 1) * 100, 1)])
        lines += ["## Số yêu cầu mỗi giây khi gửi song song", ""]
        lines += md_table(["URL", "Cấu hình", "Yêu cầu/giây (TB ± ĐLC)", "Thay đổi so với C0 (%)"], rows)
        lines.append("")

    # bộ đếm agent
    am = d / "agent-metrics.csv"
    if am.exists():
        agg = defaultdict(lambda: defaultdict(int))
        for r in csv.DictReader(open(am, encoding="utf-8")):
            for k in ("events_emitted", "ringbuf_lost", "pol_would_deny", "pol_deny", "pol_evt_lost"):
                agg[r["config"]][k] += int(r[k] or 0)
        if agg:
            lines += ["## Bộ đếm của agent trong lúc đo (cộng các vòng)", ""]
            lines += md_table(["Cấu hình", "Event ghi", "Mất ở ring buffer", "would_deny", "deny",
                               "Mất event quyết định"],
                              [[CFG_NAME.get(c, c)] + [agg[c][k] for k in ("events_emitted", "ringbuf_lost",
                               "pol_would_deny", "pol_deny", "pol_evt_lost")] for c in sorted(agg)])
            lines += ["", "would_deny/deny khác 0 ở đây nghĩa là yêu cầu web bình thường bị luật bắt nhầm.", ""]
    ob = d / "observer-bench.json"
    if ob.exists():
        o = json.loads(ob.read_text())
        ns = o.get("ns_per_call", {})
        lines += ["## Chi phí mỗi lời gọi hệ thống (bench-getppid)", ""]
        lines += md_table(["Trạng thái", "ns/lời gọi"], [[k, v] for k, v in ns.items()])
        lines.append("")

    plt = try_plot()
    if plt and urls:
        for url in urls:
            data = [seq.get((c, url), []) for c in cfgs]
            fig, ax = plt.subplots(figsize=(6.4, 3.2), dpi=200)
            ax.boxplot(data, showfliers=False, medianprops=dict(color="#1A1A1A"),
                       boxprops=dict(color="#555555"), whiskerprops=dict(color="#555555"),
                       capprops=dict(color="#555555"))
            ax.set_xticks(range(1, len(cfgs) + 1))
            ax.set_xticklabels([CFG_NAME.get(c, c).replace(" – ", "\n") for c in cfgs])
            ax.set_ylabel("Độ trễ (ms)")
            ax.spines[["top", "right"]].set_visible(False)
            ax.grid(axis="y", color="#E5E5E5", lw=0.6)
            fig.tight_layout()
            slug = url.strip("/").replace("/", "_").replace(".", "_") or "root"
            name = f"latency_{slug}.png"
            fig.savefig(d / name)
            plt.close(fig)
            lines.append(f"Biểu đồ: {name}")
    return lines


# ------------------------------------------------------------------ events
def events(d: Path) -> list[str]:
    res = []
    for r in csv.DictReader(open(d / "runs.csv", encoding="utf-8")):
        p, n = int(r["procs"]), int(r["n"])
        a, b = float(r["gen_start"]), float(r["gen_end"])
        ev = 0
        health = []
        metrics = {}
        for line in open(d / r["log"], errors="replace"):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            t = e.get("event_type")
            if t == "syscall" and (e.get("syscall") or {}).get("name") == "getppid":
                ev += 1
            if isinstance(e.get("metrics"), dict):
                metrics = e["metrics"]
                if e.get("monotonic_ns") is not None:
                    health.append((e["monotonic_ns"] / 1e9, e["metrics"].get("events_emitted", 0)))
        gen = p * n
        lost = int(metrics.get("ringbuf_lost", 0))
        dur = max(b - a, 1e-9)
        final = health[-1][1] if health else ev
        t_done = next((t for t, v in health if v >= final), b)
        rates = [(v2 - v1) / (t2 - t1) for (t1, v1), (t2, v2) in zip(health, health[1:])
                 if t2 > t1 and t2 >= a and t1 <= t_done + 1]
        res.append({"kb": int(r["ringbuf_kb"]), "p": p, "n": n, "rep": int(r["rep"]), "generated": gen,
                    "captured": ev, "lost": lost, "gen_s": dur, "gen_rate": gen / dur,
                    "captured_pct": 100 * ev / gen, "lost_pct": 100 * lost / gen,
                    "agent_peak_rate": max(rates) if rates else float("nan"),
                    "agent_mean_rate": ev / max(t_done - a, 1e-9), "drain_s": max(0.0, t_done - b)})
    with open(d / "events-runs.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(res[0]) if res else ["kb"])
        w.writeheader()
        w.writerows(res)
    groups = defaultdict(list)
    for x in res:
        groups[(x["kb"], x["p"])].append(x)
    rows = []
    for (kb, p), xs in sorted(groups.items()):
        def ms(k, dd=0):
            m, s = mean_sd([x[k] for x in xs])
            return f"{fmt(m, dd)} ± {fmt(s, dd)}"
        rows.append([kb, p, xs[0]["generated"], len(xs), ms("gen_rate"), ms("captured_pct", 2),
                     ms("lost_pct", 2), ms("agent_mean_rate"), ms("agent_peak_rate"), ms("drain_s", 1)])
    lines = ["# Tốc độ xử lý sự kiện", ""]
    lines += md_table(["Ring buffer (KiB)", "Số tiến trình", "Lời gọi sinh ra", "Số lần lặp",
                       "Tốc độ sinh tải (lời gọi/s)", "Event ghi được (%)", "Mất ở ring buffer (%)",
                       "Tốc độ agent ghi TB (event/s)", "Tốc độ agent ghi đỉnh (event/s)",
                       "Thời gian xả sau tải (s)"], rows)
    lines += ["", "Giá trị: trung bình ± độ lệch chuẩn qua các lần lặp."]
    plt = try_plot()
    if plt and res:
        fig, ax = plt.subplots(figsize=(6.4, 3.0), dpi=200)
        for kb in sorted({x["kb"] for x in res}):
            pts = sorted((x["gen_rate"], x["lost_pct"]) for x in res if x["kb"] == kb)
            ax.plot([a for a, _ in pts], [b for _, b in pts], marker="o", lw=1, label=f"{kb} KiB")
        ax.set_xlabel("Tốc độ sinh tải (lời gọi/s)")
        ax.set_ylabel("Bản ghi mất (%)")
        ax.spines[["top", "right"]].set_visible(False)
        ax.grid(color="#E5E5E5", lw=0.6)
        ax.legend(frameon=False, title="Ring buffer")
        fig.tight_layout()
        fig.savefig(d / "events-loss.png")
        plt.close(fig)
        lines.append("Biểu đồ: events-loss.png")
    return lines


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[0] not in ("latency", "events"):
        print(__doc__)
        return 2
    fn = latency if argv[0] == "latency" else events
    for x in argv[1:]:
        d = Path(x)
        lines = fn(d)
        (d / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
