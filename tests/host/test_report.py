"""P5-S1: scripts/py/report.py (bảng bằng chứng) và scripts/demo.sh (cú pháp).

Dương: fixture thật (demo, policy, bpf-ls) cho ra bảng đúng; HTML tự chứa (không URL ngoài, có đủ bốn
mục, chuỗi được escape). Âm: ma trận demo bị sửa một quyết định / một errno / thêm quyết định cho httpd
-> báo lệch, exit 1."""
import json
import shutil
import subprocess

import pytest

import report as rp
from conftest import FIXTURES, ROOT

DEMO = FIXTURES / "demo"
POL = FIXTURES / "policy"


def test_demo_script_syntax():
    subprocess.run(["bash", "-n", str(ROOT / "scripts" / "demo.sh")], check=True)


# ------------------------------------------------------------------ demo
def test_demo_fixture_matches_expectation():
    rows, bad = rp.demo_matrix(DEMO)
    assert bad == []
    by = {r["scenario"]: r for r in rows}
    assert set(by) == set(rp.DEMO)
    assert by["exec-path"]["modes"]["enforce"]["decisions"] == [("deny", 701)]
    assert by["exec-path"]["modes"]["enforce"]["result"] == "exit 42 EPERM"
    assert by["connect"]["modes"]["audit"]["result"] == "ECONNREFUSED"
    assert by["taint-exec"]["modes"]["audit"]["decisions"] == [("would_deny", 703), ("would_deny", 704)]
    assert by["exec-path32"]["abi"] == "arm-eabi"
    assert all(by[n]["modes"]["none"]["decisions"] == [] for n in by)
    assert all(m["events"] > 0 for r in rows for m in r["modes"].values())   # quan sát ở cả 3 chế độ


def _copy_demo(tmp_path):
    d = tmp_path / "demo"
    shutil.copytree(DEMO, d)
    return d


def _rewrite(path, fn):
    lines = path.read_text().splitlines()
    path.write_text("\n".join(json.dumps(fn(json.loads(ln))) for ln in lines) + "\n")


def test_demo_detects_wrong_decision(tmp_path):
    d = _copy_demo(tmp_path)
    _rewrite(d / "enforce.jsonl", lambda e: {**e, "rule_id": 999}
             if e.get("event_type") == "policy_decision" and e.get("rule_id") == 702 else e)
    _, bad = rp.demo_matrix(d)
    assert any("enforce/connect: quyết định" in b for b in bad)


def test_demo_detects_wrong_errno(tmp_path):
    d = _copy_demo(tmp_path)
    s = (d / "audit.steps").read_text().replace("ret=-1 errno=111", "ret=-1 errno=1")
    (d / "audit.steps").write_text(s)
    _, bad = rp.demo_matrix(d)
    assert any(b.startswith("audit/connect") and "errno 1" in b for b in bad)


def test_demo_detects_httpd_decision_and_router(tmp_path):
    d = _copy_demo(tmp_path)
    ev = next(json.loads(ln) for ln in (d / "audit.jsonl").read_text().splitlines()
              if '"policy_decision"' in ln)
    ev.update(service_id="httpd", process={**ev["process"], "tgid": 1})
    with open(d / "audit.jsonl", "a") as f:
        f.write(json.dumps(ev) + "\n")
    (d / "none.router").write_text("302\n000\n")
    _, bad = rp.demo_matrix(d)
    assert any("quyết định cho httpd" in b for b in bad)
    assert any(b.startswith("none: router") for b in bad)


def test_demo_cli_exit_codes(tmp_path, capsys):
    assert rp.main(["demo", str(DEMO), "--md", str(tmp_path / "m.md"), "--csv", str(tmp_path / "m.csv")]) == 0
    out = capsys.readouterr().out
    assert "khớp kỳ vọng" in out and (tmp_path / "m.md").read_text().startswith("| kịch bản |")
    d = _copy_demo(tmp_path)
    (d / "enforce.steps").unlink()
    assert rp.main(["demo", str(d)]) == 1


# ------------------------------------------------------------------ cases
LOG = """[test.sh] target: tests/target/s13-p3-exec.sh
  PASS  push
  87 điều kiện PASS [exec64]
  PASS  exec64: event khớp
  FAIL  bad-x
=== s16-p4-taint
  INFO  [main] lineage_create_fail=1
  SKIP  x
  97 điều kiện PASS [main]
=== rc s16-p4-taint 0
"""


def test_parse_cases():
    s = rp.parse_cases(LOG)
    assert [x["script"] for x in s] == ["s13-p3-exec", "s16-p4-taint"]
    assert (s[0]["PASS"], s[0]["FAIL"], s[0]["cases"], s[0]["rc"]) == (2, 1, [("exec64", 87)], None)
    assert (s[1]["INFO"], s[1]["SKIP"], s[1]["rc"], s[1]["cases"]) == (1, 1, 0, [("main", 97)])
    head, body = rp.cases_table(s)
    assert body[1][-1] == "main 97" and head[0] == "script"


# ------------------------------------------------------------------ counters, progsize
def test_counters_from_fixture():
    c = rp.counters(POL / "flags-main.jsonl")
    assert c["metrics"]["ringbuf_lost"] == 0
    assert c["decisions"].get("deny", 0) >= 3 and c["metrics"]["pol_deny"] == c["decisions"]["deny"]


def test_progsize_from_fixture():
    rows = rp.progsize(DEMO / "enforce-bpf-ls.json")
    names = {r["name"] for r in rows}
    assert {"kis_pol_exec", "kis_pol_mmap", "kis_pol_listen", "kis_taint_open", "kis_obs_enter"} <= names
    assert all(r["xlated"] > 0 for r in rows)


def test_md_csv_escape():
    md = rp.to_md(["a", "b"], [["x|y", "z"]])
    assert "x\\|y" in md and md.count("\n") == 3
    assert rp.to_csv(["a"], [["1,2"]]) == 'a\r\n"1,2"\r\n'


# ------------------------------------------------------------------ html
def _evidence(tmp_path):
    ev = tmp_path / "evidence"
    shutil.copytree(DEMO, ev / "demo")
    (ev / "policy").mkdir()
    shutil.copy(POL / "flags-main.jsonl", ev / "policy" / "flags-main.jsonl")
    (ev / "target.log").write_text(LOG)
    return ev


def test_html_self_contained(tmp_path):
    ev = _evidence(tmp_path)
    page = rp.html_report(ev)
    assert page.startswith("<!doctype html>") and "<style>" in page
    assert "http://" not in page and "https://" not in page and "<script" not in page
    for title in rp.TITLES.values():
        assert title in page
    assert "demo khớp kỳ vọng" in page and "kis_pol_listen" in page and "s16-p4-taint" in page


def test_html_escapes_user_strings(tmp_path):
    page = rp.render_html([("t", rp._html_table(["h"], [["<b>x</b>"]]))])
    assert "&lt;b&gt;x&lt;/b&gt;" in page and "<b>x</b>" not in page


def test_all_writes_files(tmp_path, capsys):
    ev = _evidence(tmp_path)
    assert rp.main(["all", "--evidence", str(ev)]) == 0
    out = ev / "report"
    for n in ("demo", "cases", "counters", "progsize"):
        assert (out / f"{n}.md").exists() and (out / f"{n}.csv").exists()
    assert (out / "report.html").read_text().startswith("<!doctype html>")


@pytest.mark.parametrize("missing", ["demo", "target.log"])
def test_all_without_some_inputs(tmp_path, missing):
    ev = _evidence(tmp_path)
    p = ev / missing
    shutil.rmtree(p) if p.is_dir() else p.unlink()
    assert rp.main(["all", "--evidence", str(ev)]) == 0
    assert "Chưa có dữ liệu" in (ev / "report" / "report.html").read_text()
