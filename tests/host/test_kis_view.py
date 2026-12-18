"""Phase 1 S2: CLI viewer scripts/py/kis_view.py.

Dương: event thật (fixtures/observe/*) render được, lọc đúng, --json giữ nguyên event,
--follow đọc dòng ghi thêm. Âm: event sai schema / dòng không phải JSON bị đếm không hợp lệ
(--strict exit 1), thiếu --min-match exit 4, chuỗi ESC trong comm không lọt ra terminal.
Dòng đang ghi dở (chưa có '\\n') khi --follow KHÔNG bị tính không hợp lệ."""
import json
import subprocess
import sys
import time

import pytest

from conftest import FIXTURES, ROOT

VIEW = ROOT / "scripts" / "py" / "kis_view.py"
OBS = FIXTURES / "observe"


def view(*args, stdin=None):
    return subprocess.run([sys.executable, str(VIEW), *map(str, args)], input=stdin,
                          capture_output=True, text=True, timeout=60)


def lines(case):
    return (OBS / f"{case}.jsonl").read_text().splitlines()


def summary_counts(out):
    """'-- V event hợp lệ, I không hợp lệ, M khớp bộ lọc' -> (V, I, M)"""
    s = next(l for l in out.splitlines() if l.startswith("-- "))
    nums = [int(w) for w in s.replace(",", " ").split() if w.isdigit()]
    return tuple(nums[:3])


# ------------------------------------------------------------------ dương
@pytest.mark.parametrize("case", ["exec32", "sel32", "httpd-default", "health"])
def test_real_fixtures_all_valid(case):
    r = view(OBS / f"{case}.jsonl", "--strict")
    n = len(lines(case))
    assert r.returncode == 0, r.stderr
    assert summary_counts(r.stdout) == (n, 0, n)
    assert r.stderr == ""


def test_filter_arm32_exec():
    r = view(OBS / "exec32.jsonl", "--abi", "arm-eabi", "--op", "process.exec",
             "--min-match", "1", "--no-summary")
    out = r.stdout.splitlines()
    assert r.returncode == 0 and len(out) == 1
    assert "arm-eabi" in out[0] and "execve(11)" in out[0] and "/bin/true" in out[0]
    assert "ret=-" in out[0] and out[0].rstrip().endswith("observed")


def test_exit_event_shows_code_not_ret():
    out = view(OBS / "sel32.jsonl", "--name", "exit", "--no-summary").stdout.splitlines()
    assert len(out) == 1 and "exit(1)" in out[0] and "code=0" in out[0]


def test_json_passthrough_is_subset_of_input():
    r = view(OBS / "sel64.jsonl", "--json", "--type", "syscall")
    got = [json.loads(l) for l in r.stdout.splitlines()]
    want = [json.loads(l) for l in lines("sel64") if json.loads(l)["event_type"] == "syscall"]
    assert got == want and got
    assert "event hợp lệ" in r.stderr          # tổng hợp sang stderr, stdout chỉ JSONL


def test_stdin_input():
    r = view("-", "--abi", "aarch64", "--no-summary", stdin=(OBS / "sel32.jsonl").read_text())
    assert r.returncode == 0
    assert r.stdout and all("aarch64" in l for l in r.stdout.splitlines())


def test_follow_reads_appended_lines(tmp_path):
    f = tmp_path / "live.jsonl"
    src = lines("sel64")
    f.write_text("\n".join(src[:3]) + "\n")
    p = subprocess.Popen([sys.executable, str(VIEW), str(f), "--follow", "--max-idle", "1.5"],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.6)
    with f.open("a") as fh:
        fh.write("\n".join(src[3:]) + "\n")
    out, err = p.communicate(timeout=30)
    assert p.returncode == 0, err
    assert summary_counts(out) == (len(src), 0, len(src))


def test_follow_partial_line_kept_not_invalid(tmp_path):
    """Nửa dòng (agent đang ghi) không bị báo lỗi; ghi nốt thì được đếm đúng một lần."""
    f = tmp_path / "live.jsonl"
    src = lines("sel64")
    last = src[-1]
    half = len(last) // 2
    f.write_text("\n".join(src[:-1]) + "\n" + last[:half])
    p = subprocess.Popen([sys.executable, str(VIEW), str(f), "--follow", "--max-idle", "1.5",
                          "--strict"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.8)                             # viewer đã đọc tới nửa dòng và đang chờ
    with f.open("a") as fh:
        fh.write(last[half:] + "\n")
    out, err = p.communicate(timeout=30)
    assert p.returncode == 0, err
    assert "không hợp lệ:" not in err
    assert summary_counts(out) == (len(src), 0, len(src))
    assert "dòng dở" not in out


def test_follow_partial_line_at_stop_reported_not_invalid(tmp_path):
    """Dừng khi dòng cuối vẫn dở: báo số byte dở, không tính không hợp lệ, --strict vẫn exit 0."""
    f = tmp_path / "live.jsonl"
    src = lines("sel64")
    f.write_text("\n".join(src[:-1]) + "\n" + src[-1][:40])
    r = view(f, "--follow", "--max-idle", "0.5", "--strict")
    assert r.returncode == 0, r.stderr
    assert summary_counts(r.stdout) == (len(src) - 1, 0, len(src) - 1)
    assert "40 byte dòng dở" in r.stdout


def test_follow_truncated_file_restarts(tmp_path):
    f = tmp_path / "live.jsonl"
    src = lines("sel64")
    f.write_text("\n".join(src) + "\n")
    p = subprocess.Popen([sys.executable, str(VIEW), str(f), "--follow", "--max-idle", "1.5"],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.6)
    f.write_text(src[0] + "\n")                 # agent khởi động lại, log ghi đè
    out, err = p.communicate(timeout=30)
    assert "thu ngắn" in err
    assert summary_counts(out)[0] == len(src) + 1


# ------------------------------------------------------------------ âm
def test_schema_violation_counted_and_strict_fails():
    src = [json.loads(l) for l in lines("sel64")]
    src[3]["decision"] = "maybe"
    r = view("-", "--strict", stdin="\n".join(json.dumps(e) for e in src) + "\n")
    assert r.returncode == 1
    assert summary_counts(r.stdout) == (len(src) - 1, 1, len(src) - 1)
    assert f"sequence {src[3]['sequence']}" in r.stderr and "decision" in r.stderr


def test_broken_json_line_counted():
    src = lines("sel64")
    src.insert(2, '{"event_id": "x",')
    r = view("-", stdin="\n".join(src) + "\n")
    assert r.returncode == 0                    # không --strict: chỉ đếm và báo
    assert summary_counts(r.stdout)[1] == 1 and "JSON hỏng" in r.stderr


def test_min_match_not_met():
    r = view(OBS / "health.jsonl", "--op", "process.exec", "--min-match", "1")
    assert r.returncode == 4 and "cần ≥ 1" in r.stderr


def test_abi_filter_excludes_other_abi():
    out = view(OBS / "sel32.jsonl", "--abi", "aarch64", "--no-summary").stdout
    assert out and "arm-eabi" not in out


def test_escape_sequence_not_passed_to_terminal():
    src = [json.loads(l) for l in lines("sel64")]
    e = next(e for e in src if e["event_type"] == "syscall")
    e["process"]["comm"] = "\x1b[31mevil\x07"
    e["target"] = {"path": "/tmp/\x1b]0;x\x07é"}
    r = view("-", "--strict", stdin="\n".join(json.dumps(x) for x in src) + "\n")
    assert r.returncode == 0
    assert "\x1b" not in r.stdout and "\x07" not in r.stdout
    assert "\\x1b[31mevil\\x07" in r.stdout and "\\xe9" in r.stdout


def test_file_event_rendering():
    """P1-S3: event file hiển thị access, f_mode, dev/ino và đánh dấu path đọc lại."""
    src = [json.loads(l) for l in lines("sel64")]
    e = next(e for e in src if e["event_type"] == "syscall")
    e["syscall"] = {"id": 56, "name": "openat", "return_value": 3, "phase": "exit"}
    e["operation"] = "file.write"
    e["target"] = {"path": "/root/t/w.txt", "path_retry": True, "dfd": -100, "flags": 577,
                   "flags_decoded": ["O_WRONLY", "O_CREAT", "O_TRUNC"], "access": "write",
                   "mode": 416, "dev": "254:0", "inode": 12, "f_mode": ["write"]}
    r = view("-", "--strict", "--op", "file.write", "--no-summary",
             stdin="\n".join(json.dumps(x) for x in src) + "\n")
    assert r.returncode == 0, r.stderr
    out = r.stdout.strip()
    assert "openat(56)" in out and "file.write" in out and "/root/t/w.txt (retry)" in out
    assert "access=write f_mode=write" in out and "dev=254:0 ino=12" in out and "ret=3" in out


def test_net_event_rendering():
    """P1-S4: event mạng hiển thị đích theo tham số và socket do nhân resolve."""
    src = [json.loads(l) for l in lines("sel64")]
    e = next(e for e in src if e["event_type"] == "syscall")
    e["syscall"] = {"id": 202, "name": "accept", "return_value": 6, "phase": "exit"}
    e["operation"] = None
    e["target"] = {"fd": 4, "socket": {"family": "inet", "type": "stream", "protocol": "tcp",
                                       "laddr": "127.0.0.1", "lport": 57703,
                                       "raddr": "127.0.0.1", "rport": 38364}}
    r = view("-", "--strict", "--name", "accept", "--no-summary",
             stdin="\n".join(json.dumps(x) for x in src) + "\n")
    assert r.returncode == 0, r.stderr
    assert "sock=tcp 127.0.0.1:57703->127.0.0.1:38364" in r.stdout and "accept(202)" in r.stdout


# ------------------------------------------------------------------ Phase 2: lineage
LIN = FIXTURES / "lineage"


def test_lineage_fixture_valid_and_service_filter():
    """P2-S1: event lineage thật đạt schema; --service giữ event của dịch vụ, có cột lineage."""
    n = len((LIN / "tree32.jsonl").read_text().splitlines())
    r = view(LIN / "tree32.jsonl", "--strict", "--service", "svc-test", "--op", "process.exec",
             "--min-match", "2")
    assert r.returncode == 0, r.stderr
    assert summary_counts(r.stdout)[:2] == (n, 0)
    out = [l for l in r.stdout.splitlines() if "execve(11)" in l]
    assert any("/bin/true" in l and l.endswith(" d=3 fork live]") and "[svc-test root=" in l for l in out)


def test_lineage_service_filter_excludes_other_service():
    r = view(LIN / "tree64.jsonl", "--service", "httpd", "--type", "syscall", "--min-match", "1")
    assert r.returncode == 4 and summary_counts(r.stdout)[2] == 0


def test_lineage_health_shows_filter_and_unresolved():
    r = view(LIN / "unresolved.jsonl", "--strict", "--no-summary")
    assert r.returncode == 0, r.stderr
    assert "filter=lineage" in r.stdout and "svc-x(unresolved)" in r.stdout


def seeded_event(**seed):
    """agent_health status=seeded (P2-S2) dựng từ event health thật; fixture thật lấy ở s11."""
    ev = json.loads((LIN / "unresolved.jsonl").read_text().splitlines()[0])
    for k in ("services", "error"):
        ev.pop(k, None)
    s = {"passes": 4, "converged": False, "forced_final": True, "error": None,
         "pass": [{"records": 120, "procs": 90, "decisions": d, "deferred": f, "forced": x,
                   "created": d, "already": 0, "race_lost": 0}
                  for d, f, x in ((5, 1, 0), (1, 1, 0), (0, 1, 0), (1, 0, 1))],
         "roots": 1, "descendants": 4, "anchored": 0, "incomplete": 2, "incomplete_anchor": 0,
         "incomplete_exec": 0, "incomplete_session": 1, "incomplete_bound": 0,
         "incomplete_chain": 1, "records": 120, "procs": 90, "kthreads": 40, "exiting": 0,
         "already": 6, "live_anchor_skip": 0, "unrelated": 43, "read_err": 1,
         "decisions_cleared": {"before": 0, "after": 1}, "duration_ms": 80,
         "incomplete_tasks": [{"tgid": 812, "comm": "sh", "service_id": "svc-test",
                               "root_tgid": 800, "depth": 1, "reason": "session"},
                              {"tgid": 813, "comm": "x\u001b[2J", "service_id": None,
                               "root_tgid": 0, "depth": 0, "reason": "chain"}],
         "incomplete_truncated": False}
    s.update(seed)
    ev.update(status="seeded", filter="lineage", seed=s)
    return json.dumps(ev) + "\n"


def test_seeded_health_rendered():
    r = view("-", "--strict", "--no-summary", stdin=seeded_event())
    assert r.returncode == 0, r.stderr
    out = r.stdout
    assert "[health seeded]" in out and "passes=4 converged=False" in out
    assert "deferred=1/1/1/0" in out and "FORCED_FINAL" in out
    assert "incomplete tgid=812 sh svc=svc-test d=1 reason=session" in out
    assert "svc=? d=0 reason=chain" in out and "\x1b" not in out


@pytest.mark.parametrize("bad", [{"forced_final": None}, {"pass": [{"records": 1}]},
                                 {"incomplete_tasks": [{"tgid": 1}]}, {"passes": 5}])
def test_seeded_schema_violation(bad):
    r = view("-", "--strict", "--no-summary", stdin=seeded_event(**bad))
    assert r.returncode == 1


# ------------------------------------------------------------------ Phase 3: quyết định policy
POL = FIXTURES / "policy"


def test_policy_fixture_valid_and_decision_rendered():
    r = view(POL / "exec64.jsonl", "--strict", "--type", "policy_decision", "--no-summary")
    out = r.stdout.splitlines()
    assert r.returncode == 0 and len(out) == 5, r.stderr
    a = next(l for l in out if "deny-a64" in l and " d=2 " in l)
    assert "rule=101 v=1 audit high would_deny" in a and "dev=254:0" in a
    assert any("rule=103 v=1 audit info allow" in l for l in out)


def test_policy_filters_decision_and_rule():
    r = view(POL / "exec64.jsonl", "--decision", "would_deny", "--rule", "105", "--no-summary",
             "--min-match", "1")
    out = r.stdout.splitlines()
    assert r.returncode == 0 and len(out) == 1 and "conf-d64" in out[0] and "critical" in out[0]
    assert view(POL / "exec64.jsonl", "--decision", "deny", "--min-match", "1").returncode == 4


def test_policy_deployment_and_health_rendered():
    out = view(POL / "exec64.jsonl", "--type", "policy_deployment", "--no-summary").stdout
    assert "[policy activated] v=1 active=1" in out and "exec=4" in out
    assert "unresolved svc-test /tmp/kma-iot-safe-test/khong-ton-tai (enoent)" in out
    h = view(POL / "exec64.jsonl", "--type", "agent_health", "--no-summary").stdout
    assert "policy=v1/audit" in h


def test_policy_rejected_rendered():
    out = view(POL / "bad-sum.jsonl", "--strict", "--no-summary").stdout
    assert "[policy rejected]" in out and "error=checksum" in out and "active=None" in out


@pytest.mark.parametrize("bad", [
    {"rule_id": None},                                  # would_deny phải có rule_id
    {"mode": "enforce"},                                # would_deny là audit
    {"decision": "deny", "decision_errno": None},       # deny phải có errno âm
    {"decision": "error_allow"},                        # error_allow không được mang rule_id
])
def test_policy_decision_schema_violation(bad):
    ev = next(json.loads(l) for l in (POL / "exec64.jsonl").read_text().splitlines()
              if '"policy_decision"' in l)
    ev.update(bad)
    r = view("-", "--strict", stdin=json.dumps(ev) + "\n")
    assert r.returncode == 1 and summary_counts(r.stdout) == (0, 1, 0)


# ------------------------------------------------------------------ Phase 4 (P4-S1): trạng thái
# Lượt chạy tay thật trên guest (policy enforce: rule 401 exec target_taint, 402 mmap target_taint)
TAINT = POL / "taint-manual.jsonl"


def test_taint_fixture_valid_and_state_rendered():
    r = view(TAINT, "--strict", "--decision", "deny", "--no-summary")
    out = r.stdout.splitlines()
    assert r.returncode == 0 and len(out) == 4, r.stderr
    ex = [l for l in out if "process.exec" in l]
    assert len(ex) == 3 and all("rule=401 v=1 enforce critical errno=-1" in l for l in ex)
    assert all("state=exec_tainted:written_by_service" in l and "taint=svc-test" in l for l in ex)
    mm = next(l for l in out if "memory.executable" in l)
    assert "rule=402" in mm and "state=mmap_tainted:written_by_service" in mm


@pytest.mark.parametrize("bad", [
    {"reason": "khac"},                                 # reason ngoài enum
    {"required_flags": None},                           # thiếu trường bắt buộc
    {"target_taint": ["la"]},
])
def test_matched_state_schema_violation(bad):
    ev = next(json.loads(l) for l in TAINT.read_text().splitlines()
              if '"matched_state":{' in l)
    ms = ev["matched_state"]
    for k, v in bad.items():
        if v is None:
            del ms[k]
        else:
            ms[k] = v
    r = view("-", "--strict", stdin=json.dumps(ev) + "\n")
    assert r.returncode == 1 and summary_counts(r.stdout) == (0, 1, 0)


# ------------------------------------------------------------------ Phase 4 (P4-S2): cờ hành vi
FLAGS = POL / "flags-manual.jsonl"


def test_flags_fixture_valid_and_listen_rendered():
    r = view(FLAGS, "--strict", "--decision", "deny", "--no-summary")
    out = r.stdout.splitlines()
    assert r.returncode == 0, r.stderr
    ls = next(l for l in out if "network.listen" in l)
    assert "rule=501" in ls and "state=flags:spawned_shell" in ls and "flags=spawned_shell" in ls
    ex = next(l for l in out if "process.exec" in l and "rule=502" in l)
    assert "state=exec_tainted:written_by_service+connected_external" in ex
    assert "flags=connected_external" in ex


def test_flags_health_shows_shells():
    out = view(FLAGS, "--type", "agent_health", "--no-summary").stdout
    assert "fakesh" in out
