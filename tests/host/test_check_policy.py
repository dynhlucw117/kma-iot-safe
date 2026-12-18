"""P3-S1: bộ kiểm quyết định policy (tests/target/policy/check_policy.py).

Dương: output thật của `kis_agent observe --service ... --policy` trên 6.6.86-ac15-lsm
(fixtures/policy/, từ tests/target/s13-p3-exec.sh). Âm: mỗi sai lệch — trộn version, thiếu
rule_id, quyết định ở bước âm, sai rule/depth/dev, deny ở audit, exec bị chặn ở audit, quyết định
đến sau khi exec xong, bộ đếm lệch, policy bị từ chối mà agent vẫn chạy — phải FAIL."""
import copy
import importlib.util
import json
import sys

import pytest

from conftest import FIXTURES, ROOT

sys.path.insert(0, str(ROOT / "tests" / "target" / "observer"))
_spec = importlib.util.spec_from_file_location(
    "check_policy", ROOT / "tests" / "target" / "policy" / "check_policy.py")
cp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cp)
import check_observe as co  # noqa: E402

POL = FIXTURES / "policy"


def load(name):
    return [json.loads(ln) for ln in (POL / f"{name}.jsonl").read_text().splitlines()]


def run(case, name, events=None, steps=None, expect=None, rc=None):
    text = "\n".join(json.dumps(e) for e in (events if events is not None else load(name)))
    exp = expect or json.loads((POL / f"{name}.expect.json").read_text())
    st = steps if steps is not None else (
        (POL / f"{name}.steps").read_text() if (POL / f"{name}.steps").exists() else "")
    stat = co.load_stat(str(POL / f"{name}.stat")) if (POL / f"{name}.stat").exists() else None
    return cp.check(case, text, exp, st, stat, rc)


def failed(c):
    return "\n".join(c.failed)


def decision(evs, step_pid):
    return next(e for e in evs if e.get("event_type") == "policy_decision"
                and e["process"]["tgid"] == step_pid)


def pid_of(name, step):
    return cp.parse_steps((POL / f"{name}.steps").read_text())[step]["pid"]


# ------------------------------------------------------------------ dương
@pytest.mark.parametrize("name,case", [("exec64", "exec64"), ("exec32", "exec32"),
                                       ("main", "run"), ("audit", "run"),
                                       ("taint-main", "run"), ("flags-main", "run"),
                                       ("flags-arm32", "run")])
def test_real_runs_pass(name, case):
    c = run(case, name)
    assert not c.failed, failed(c)
    assert len(c.results) > 40


@pytest.mark.parametrize("name", ["bad-sum", "bad-alias", "bad-link"])
def test_real_rejected_pass(name):
    c = run("rejected", name, rc=2)
    assert not c.failed, failed(c)


def test_parse_steps():
    s = cp.parse_steps((POL / "exec64.steps").read_text())
    assert list(s) == ["tree-a", "root-a", "tree-b", "root-b", "tree-c", "tree-d", "tree-o", "unrel-a"]
    assert all(v["rc"] == 0 and v["pid"] for v in s.values())


# ------------------------------------------------------------------ âm: exec64
def mutate(fn):
    evs = load("exec64")
    fn(evs)
    return run("exec64", "exec64", events=evs)


def test_fail_mixed_version():
    c = mutate(lambda evs: decision(evs, pid_of("exec64", "tree-a")).update(policy_version=2))
    assert "policy_version=1" in failed(c)


def test_fail_missing_rule_id():
    c = mutate(lambda evs: decision(evs, pid_of("exec64", "tree-a")).pop("rule_id"))
    assert "schema" in failed(c)


def test_fail_decision_on_negative_step():
    def fn(evs):
        d = copy.deepcopy(decision(evs, pid_of("exec64", "tree-a")))
        d["process"]["tgid"] = d["process"]["pid"] = pid_of("exec64", "tree-b")
        evs.insert(evs.index(decision(evs, pid_of("exec64", "tree-a"))) + 1, d)
        for i, e in enumerate(evs):
            e["sequence"] = i
    c = mutate(fn)
    assert "tree-b: (âm)" in failed(c) and "bước dương" in failed(c)


def test_fail_wrong_rule_conflict():
    c = mutate(lambda evs: decision(evs, pid_of("exec64", "tree-d")).update(rule_id=106))
    assert "tree-d:" in failed(c)


def test_fail_wrong_depth():
    c = mutate(lambda evs: decision(evs, pid_of("exec64", "tree-a"))["process"]["lineage"].update(depth=1))
    assert "tree-a: depth" in failed(c)


def test_fail_wrong_dev():
    c = mutate(lambda evs: decision(evs, pid_of("exec64", "tree-a"))["target"].update(dev="0:25"))
    assert "tree-a: dev/inode" in failed(c)


def test_fail_no_deployment():
    c = mutate(lambda evs: evs.remove(next(e for e in evs if e["event_type"] == "policy_deployment")))
    assert "policy_deployment" in failed(c)


def test_fail_deny_in_audit():
    c = mutate(lambda evs: decision(evs, pid_of("exec64", "tree-a")).update(
        decision="deny", mode="enforce", decision_errno=-1))
    assert "không có deny ở audit" in failed(c)


def test_fail_exec_blocked_in_audit():
    st = (POL / "exec64.steps").read_text().replace("rc tree-a 0", "rc tree-a 42")
    c = run("exec64", "exec64", steps=st)
    assert "tree-a: exec thành công" in failed(c)


def test_fail_decision_after_exec():
    def fn(evs):
        d = decision(evs, pid_of("exec64", "tree-a"))
        evs.remove(d)
        evs.insert(len(evs) - 1, d)
        for i, e in enumerate(evs):
            e["sequence"] = i
    c = mutate(fn)
    assert "trước khi exec hoàn tất" in failed(c)


def test_fail_counter_mismatch():
    c = mutate(lambda evs: evs[-1]["metrics"].update(pol_would_deny=99))
    assert "pol_would_deny" in failed(c)


def test_fail_wrong_abi_32():
    evs = load("exec32")
    next(e for e in evs if e.get("event_type") == "policy_decision").update(abi="aarch64",
                                                                             architecture="aarch64")
    c = run("exec32", "exec32", events=evs)
    assert "abi=arm-eabi" in failed(c)


# ------------------------------------------------------------------ âm: rejected
def test_fail_rejected_wrong_rc():
    assert "agent exit 0" in failed(run("rejected", "bad-sum", rc=0))


def test_fail_rejected_but_activated():
    evs = load("bad-alias")
    evs[0]["policy"].update(status="activated", active_version=4, error=None)
    assert "status=activated" in failed(run("rejected", "bad-alias", events=evs, rc=2))


def test_fail_rejected_but_started():
    evs = load("bad-alias") + [dict(load("exec64")[0], sequence=1)]
    assert "không có started" in failed(run("rejected", "bad-alias", events=evs, rc=2))


def test_fail_rejected_wrong_code():
    exp = {"error_code": "checksum", "version": 4}
    assert "error.code" in failed(run("rejected", "bad-alias", expect=exp, rc=2))


# ------------------------------------------------------------------ âm: miền connect + enforce (main)
def mutate_main(fn):
    evs = load("main")
    fn(evs)
    return run("run", "main", events=evs)


def conn_decision(evs, step):
    pid = pid_of("main", step)
    return next(e for e in evs if e.get("event_type") == "policy_decision"
                and e["process"]["tgid"] == pid and e.get("operation") == "network.connect")


def test_fail_deny_without_errno():
    c = mutate_main(lambda evs: conn_decision(evs, "conn-enf").update(decision_errno=None))
    assert "decision_errno=-1" in failed(c)


def test_fail_deny_errno_positive():
    c = mutate_main(lambda evs: conn_decision(evs, "conn-enf").update(decision_errno=1))
    assert "decision_errno=-1" in failed(c)


def test_fail_wrong_connect_target():
    c = mutate_main(lambda evs: conn_decision(evs, "conn-enf")["target"].update(daddr="10.0.0.1"))
    assert "conn-enf:" in failed(c)


def test_fail_wrong_protocol():
    c = mutate_main(lambda evs: conn_decision(evs, "conn-enf")["target"].update(protocol="udp"))
    assert "conn-enf:" in failed(c)


def test_fail_deny_mode_audit():
    def fn(evs):
        e = conn_decision(evs, "conn-enf")
        e.update(mode="audit")
    c = mutate_main(fn)
    assert "conn-enf: mode=" in failed(c)


def test_fail_connect_errno_mismatch():
    # log báo connect của allow-exc bị EPERM, nhưng ca này phải là 111 (không chặn)
    steps = (POL / "main.steps").read_text().replace(
        "connect tcp 127.66.1.1 7 pid=", "connect tcp 127.66.1.1 7 X=").splitlines()
    # tìm dòng connect allow-exc, đổi errno 111 -> 1
    out = [ln.replace("7 X=", "7 pid=").replace("errno=111", "errno=1") if "7 X=" in ln else ln
           for ln in steps]
    c = run("run", "main", steps="\n".join(out) + "\n")
    assert "allow-exc: connect errno" in failed(c)


def test_fail_incomplete_audit_counter():
    c = mutate_main(lambda evs: evs[-1]["metrics"].update(pol_incomplete_audit=5))
    assert "pol_incomplete_audit" in failed(c)


def test_fail_prev_ret_nonzero():
    c = mutate_main(lambda evs: evs[-1]["metrics"].update(pol_prev_ret=1))
    assert "pol_prev_ret" in failed(c)


def test_fail_v4mapped_wrong_family():
    c = mutate_main(lambda evs: conn_decision(evs, "v4mapped")["target"].update(family="inet"))
    assert "v4mapped:" in failed(c)


def test_audit_run_has_no_enforce():
    def fn(evs):
        e = next(e for e in evs if e.get("event_type") == "policy_decision")
        e.update(decision="deny", mode="enforce", decision_errno=-1)
    c = run("run", "audit", events=load("audit"))
    assert not c.failed, failed(c)
    c2 = run("run", "audit", events=(lambda e: (fn(e), e)[1])(load("audit")))
    assert "INV-3" in failed(c2)


# ------------------------------------------------------------------ P3-S3: vòng đời policy (s15)
import gzip  # noqa: E402

import jsonschema  # noqa: E402

SCHEMA = json.loads((ROOT / "schemas" / "event.schema.json").read_text())


def load_any(name):
    gz = POL / f"{name}.jsonl.gz"
    raw = gzip.decompress(gz.read_bytes()).decode() if gz.exists() else (POL / f"{name}.jsonl").read_text()
    return [json.loads(l) for l in raw.splitlines() if l.strip()]


def schema_ok(evs):
    v = jsonschema.Draft202012Validator(SCHEMA)
    return [e.get("sequence") for e in evs for _ in v.iter_errors(e)]


def deps(evs):
    return [e["policy"] for e in evs if e.get("event_type") == "policy_deployment"]


def decs(evs):
    return [e for e in evs if e.get("event_type") == "policy_decision"]


@pytest.mark.parametrize("name", ["swap", "failopen", "httpd-real"])
def test_s15_fixtures_schema(name):
    assert schema_ok(load_any(name)) == []


def test_s15_swap_atomic_versions():
    evs = load_any("swap")
    d = deps(evs)
    acts = [p["version"] for p in d if p["status"] == "activated"]
    rejs = [(p["error"] or {}).get("code") for p in d if p["status"] == "rejected"]
    assert acts == [1, 2, 3, 4], acts
    assert "stale_version" in rejs and any(c in ("checksum", "format") for c in rejs)
    # previous_version chuỗi đúng; mỗi quyết định mang version active, không giảm
    assert [p["previous_version"] for p in d if p["status"] == "activated"] == [None, 1, 2, 3]
    dv = [e["policy_version"] for e in decs(evs)]
    assert dv == sorted(dv) and set(dv) <= {1, 2, 3, 4}
    # mọi deny là enforce; mọi would_deny là audit (version nằm trong entry, không trộn)
    assert all(e["mode"] == "enforce" for e in decs(evs) if e["decision"] == "deny")
    assert all(e["mode"] == "audit" for e in decs(evs) if e["decision"] == "would_deny")


def test_s15_failopen_error_allow():
    evs = load_any("failopen")
    d = decs(evs)
    assert d and d[-1]["decision"] == "error_allow"
    assert d[-1]["rule_id"] is None and d[-1]["policy_version"] is None
    m = next(e for e in evs if e.get("status") == "stopped")["metrics"]
    assert m["pol_err"] >= 1 and m["pol_deny"] == 0


def test_s15_httpd_no_decisions():
    evs = load_any("httpd-real")
    acts = [p["version"] for p in deps(evs) if p["status"] == "activated"]
    assert acts[:2] == [1, 2]
    assert [e for e in decs(evs) if e.get("service_id") == "httpd"] == []


@pytest.mark.parametrize("mut,substr", [
    (lambda e: e.update(policy_version=99), "monoton"),          # version giảm/trộn
    (lambda e: e.update(mode="audit"), "enforce"),               # deny mà audit
])
def test_s15_swap_negatives(mut, substr):
    # kiểm bằng chính bất biến trong test (không phải checker): một deny bị sửa -> vi phạm
    evs = load_any("swap")
    deny = [e for e in decs(evs) if e["decision"] == "deny"]
    if substr == "enforce":
        deny[0]["mode"] = "audit"
        assert not all(e["mode"] == "enforce" for e in decs(evs) if e["decision"] == "deny")
    else:
        # chèn version lớn rồi nhỏ -> không đơn điệu
        dv = [e["policy_version"] for e in decs(evs)]
        dv_bad = dv + [1]
        assert dv_bad != sorted(dv_bad)


def test_parse_steps_phase4_lines():
    """P4: PID theo loại thao tác (exec qua 'seq child', mmap, listen) và errno của từng dòng."""
    text = ("step a\nseq child pid=41 ppid=40 exec /t/x\n"
            "helper abi=aarch64 execv /t/x: errno=1\nrc a 42\n"
            "step b\nmmap x /t/x pid=50 ret=-1 errno=1\nrc b 0\n"
            "step c\nlisten 127.0.0.1 0 pid=60 ret=-1 errno=1\nrc c 0\n"
            "step d\nsh: /t/x: Operation not permitted\nseq child pid=70 ppid=69 exec /bin/sh\nrc d 126\n")
    s = cp.parse_steps(text)
    assert s["a"]["pids"]["exec"] == 41 and s["a"]["exec_errno"] == 1 and s["a"]["rc"] == 42
    assert s["b"]["pids"]["mmap"] == 50 and s["b"]["mmap"] == {"prot": "x", "ret": -1, "errno": 1}
    assert s["c"]["pids"]["listen"] == 60 and s["c"]["listen"]["errno"] == 1
    assert s["d"]["exec_errno"] == 1 and s["d"]["pids"]["exec"] == 70
