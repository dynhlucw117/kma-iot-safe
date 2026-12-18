"""Compiler policy (P3-S1, scripts/py/policy.py): validate có mã lỗi máy đọc được, phân tầng,
tiền-giải-quyết xung đột, định dạng .kpol, và tra bảng đã compile khớp hàm D brute-force."""
import copy
import json
import random

import pytest

import policy as pol
from conftest import ROOT

CAPS = json.loads(next(ROOT.glob("target/*/capabilities.json")).read_text())
SVCS = {"httpd", "svc-test"}


def rule(rid, path="/bin/x", **kw):
    r = {"id": rid, "version": 1, "name": f"r{rid}", "enabled": True, "mode": "audit",
         "subject": {"service_id": "svc-test", "include_descendants": True},
         "operation": "process.exec", "conditions": {"path": path},
         "action": "deny", "log": True, "severity": "high", "priority": 100}
    for k, v in kw.items():
        if k in ("include_root", "include_descendants", "service_id", "uid", "executable"):
            r["subject"][k] = v
        elif k == "conditions":
            r["conditions"] = v
        else:
            r[k] = v
    return r


def pkg(*rules, version=1, global_mode="audit"):
    return {"policy_version": version, "global_mode": global_mode, "rules": list(rules)}


def codes(p, services=SVCS, caps=CAPS):
    return sorted({e.code for e in pol.validate_package(p, services, caps)})


# ------------------------------------------------------------------ dương
def test_example_compiles():
    p = json.loads((ROOT / "examples" / "policy-exec-audit.json").read_text())
    c = pol.compile_package(p, {"httpd"}, CAPS)
    assert (c.total, c.kernel, c.detection_skipped, c.disabled) == (2, 1, 1, 0)
    root, desc = c.exec[("httpd", "/usr/sbin/utelnetd")]
    assert root == desc == (pol.Cand(0, 0, pol.Dec(3001, "deny", "audit", "high", True)),)


def test_capabilities_real_file():
    assert pol.capable("process.exec", CAPS)
    assert not pol.capable("kernel.module_unload", CAPS)   # audit_only
    assert not pol.capable("kernel.module_load", CAPS)     # trigger_verified=false


def test_path_in_one_entry_per_path():
    c = pol.compile_package(pkg(rule(1, conditions={"path_in": ["/a", "/b"]}),
                                rule(2, conditions={"path": "/c", "path_in": ["/d"]})), SVCS, CAPS)
    assert sorted(c.exec) == [("svc-test", p) for p in ("/a", "/b", "/c", "/d")]


def test_disabled_rule_skipped_without_semantic_check():
    c = pol.compile_package(pkg(rule(1), rule(2, enabled=False, service_id="khong-co",
                                               operation="file.open")), SVCS, CAPS)
    assert (c.kernel, c.disabled) == (1, 1)


def test_detection_rule_not_in_kernel():
    a = rule(5, conditions={"command_contains": "wget"}, action="alert")
    c = pol.compile_package(pkg(a), SVCS, CAPS)
    assert c.exec == {} and c.detection_skipped == 1 and c.kernel == 0


# ------------------------------------------------------------------ âm: mỗi mã lỗi
def test_reject_not_object():                                       # AC-RUL-001
    assert codes("rules") == ["schema"]
    assert codes({"policy_version": 1}) == ["schema"]


def test_reject_schema_error_carries_rule_id():
    r = rule(7)
    del r["severity"]
    errs = pol.validate_package(pkg(r), SVCS, CAPS)
    assert [(e.code, e.rule_id) for e in errs] == [("schema", 7)]


def test_reject_bad_version_and_mode():
    assert codes({"policy_version": 0, "rules": []}) == ["schema"]
    assert codes({"policy_version": 1, "global_mode": "off", "rules": []}) == ["schema"]


def test_reject_unsupported_operation():
    assert codes(pkg(rule(1, operation="file.open"))) == ["unsupported_operation"]
    assert codes(pkg(rule(1, operation="network.bind",
                          conditions={"destination_port": 23}))) == ["unsupported_operation"]
    # network.listen là kernel op từ P4-S2 (chỉ theo cờ); điều kiện cổng không hợp lệ cho nó
    assert codes(pkg(rule(1, operation="network.listen",
                          conditions={"destination_port": 23}))) == ["unsupported_condition"]
    assert codes(pkg(rule(1, operation="network.sendmsg",
                          conditions={"destination_port": 23}))) == ["unsupported_operation"]


@pytest.mark.parametrize("cond", [
    {"path_prefix": "/tmp"},
    {"path": "/x", "target_taint": ["downloaded"]},
    {"path": "/x", "require_flags": ["wrote_tmp"]},
    {"path": "/x", "exclude_flags": ["wrote_tmp"]},
    {"path": "/x", "protocol": "tcp"},
])
def test_reject_unsupported_condition(cond):
    assert codes(pkg(rule(1, conditions=cond))) == ["unsupported_condition"]


@pytest.mark.parametrize("subj", [{"uid": 0}, {"executable": "/bin/httpd"}])
def test_reject_unsupported_subject(subj):
    assert codes(pkg(rule(1, **subj))) == ["unsupported_condition"]


def test_reject_whitelist():
    assert codes(pkg(rule(1, policy_mode="whitelist"))) == ["whitelist_unsupported"]


def test_reject_detection_enforce():                                # AC-RUL-003
    a = rule(1, conditions={"command_contains": "wget"}, action="alert", mode="enforce")
    assert codes(pkg(a)) == ["not_enforceable"]


def test_reject_enforce_without_capability():                       # AC-RUL-002, INV-6
    caps = copy.deepcopy(CAPS)
    caps["operations"]["process.exec"]["trigger_verified"] = False
    assert codes(pkg(rule(1, mode="enforce")), caps=caps) == ["capability"]


def test_enforce_accepted_when_capable():                            # P3-S2
    assert codes(pkg(rule(1, mode="enforce"))) == []


def test_reject_unknown_service():
    assert codes(pkg(rule(1, service_id="nginx"))) == ["unknown_service"]


def test_reject_relative_path():
    assert codes(pkg(rule(1, path="bin/sh"))) == ["relative_path"]
    assert codes(pkg(rule(1, conditions={"path_in": ["/ok", "rel"]}))) == ["relative_path"]


def test_reject_duplicate_id():
    assert codes(pkg(rule(1, path="/a"), rule(1, path="/b"))) == ["duplicate_rule_id"]


def test_reject_empty_scope():
    assert codes(pkg(rule(1, include_root=False, include_descendants=False))) == ["empty_scope"]


def test_reject_missing_target():
    assert codes(pkg(rule(1, conditions={"protocol": "any"}))) == ["unsupported_condition"]


def test_reject_too_many_entries():
    rules = [rule(i + 1, conditions={"path_in": [f"/p{i}/{j}" for j in range(64)]})
             for i in range(17)]                                     # 1088 > 1024
    with pytest.raises(pol.CompileError) as e:
        pol.compile_package(pkg(*rules), SVCS, CAPS)
    assert [x.code for x in e.value.errors] == ["too_many_entries"]


def test_compile_raises_with_all_errors():
    with pytest.raises(pol.CompileError) as e:
        pol.compile_package(pkg(rule(1, path="rel"), rule(2, service_id="x")), SVCS, CAPS)
    assert sorted((x.rule_id, x.code) for x in e.value.errors) == [(1, "relative_path"),
                                                                   (2, "unknown_service")]


# ------------------------------------------------------------------ xung đột (docs/04 §6)
def winner(*rules, depth=1, path="/bin/x"):
    c = pol.compile_package(pkg(*rules), SVCS, CAPS)
    return pol.lookup(c, "svc-test", depth, "process.exec", path)


def test_conflict_same_priority_deny_wins():                        # AC-RUL-006
    assert winner(rule(1, action="allow"), rule(2)).rule_id == 2
    assert winner(rule(2), rule(1, action="allow")).rule_id == 2


def test_conflict_same_priority_same_action_lowest_id():
    assert winner(rule(9), rule(4), rule(6)).rule_id == 4


def test_conflict_higher_priority_allow_beats_deny():
    w = winner(rule(1, priority=100), rule(2, action="allow", priority=101))
    assert (w.rule_id, w.action) == (2, "allow")


def test_conflict_order_independent():
    rs = [rule(i, action=random.Random(i).choice(["deny", "allow"]), priority=i % 3)
          for i in range(1, 9)]
    ids = {winner(*random.Random(s).sample(rs, len(rs))).rule_id for s in range(10)}
    assert len(ids) == 1


def test_scopes_root_and_descendants_separate():
    rs = [rule(1, include_root=False, include_descendants=True, action="deny"),
          rule(2, include_root=True, include_descendants=False, action="allow")]
    assert winner(*rs, depth=0).rule_id == 2
    assert winner(*rs, depth=3).rule_id == 1
    assert winner(rule(3, include_root=False), depth=0) is None


def test_include_root_default_true():
    assert winner(rule(1), depth=0).rule_id == 1


def test_global_mode_folded():
    for gm, rm, want in [("audit", "enforce", "audit"), ("enforce", "audit", "audit"),
                         ("enforce", "enforce", "enforce"), ("audit", "audit", "audit")]:
        c = pol.compile_package(pkg(rule(1, mode=rm), global_mode=gm), SVCS, CAPS)
        assert c.exec[("svc-test", "/bin/x")][1][0].dec.mode == want, (gm, rm)


def test_oracle_random_packages():
    """Tra bảng đã compile == D brute-force trên mọi (svc, path, depth) của 300 gói ngẫu nhiên."""
    paths = ["/a", "/b", "/c", "/d"]
    for seed in range(300):
        rnd = random.Random(seed)
        rules = []
        for i in range(rnd.randint(1, 8)):
            root, desc = rnd.choice([(True, True), (True, False), (False, True)])
            rules.append(rule(rnd.randint(1, 50) * 100 + i, service_id=rnd.choice(sorted(SVCS)),
                              conditions={"path_in": rnd.sample(paths, rnd.randint(1, 3))},
                              action=rnd.choice(["deny", "allow"]), priority=rnd.randint(0, 3),
                              include_root=root, include_descendants=desc,
                              severity=rnd.choice(pol.SEVERITIES), log=rnd.random() < .5,
                              enabled=rnd.random() < .9))
        p = pkg(*rules)
        c = pol.compile_package(p, SVCS, CAPS)
        for svc in SVCS:
            for path in paths + ["/khac"]:
                for depth in (0, 1, 5):
                    assert pol.lookup(c, svc, depth, "process.exec", path) == \
                        pol.reference_decide(p, CAPS, svc, depth, "process.exec", path), (seed, svc, path, depth)


# ------------------------------------------------------------------ .kpol
def test_serialize_format_and_checksum():
    c = pol.compile_package(pkg(rule(2, path="/b"), rule(1, path="/a", include_root=False),
                                version=7), SVCS, CAPS)
    text = pol.serialize(c)
    lines = text.splitlines()
    assert lines[:3] == ["kpol 2", "policy 7 audit", "info 2 2 0 0"]
    assert lines[3] == "exec svc-test /a - 1:deny:audit:high:1:0:0"
    assert lines[4] == "exec svc-test /b 2:deny:audit:high:1:0:0 2:deny:audit:high:1:0:0"
    end = lines[5].split()
    body = text[:text.rindex("end ")].encode()
    assert end[:2] == ["end", "2"] and int(end[2], 16) == pol.fnv1a64(body)


def test_fnv1a64_known_vector():
    assert pol.fnv1a64(b"") == 0xcbf29ce484222325
    assert pol.fnv1a64(b"a") == 0xaf63dc4c8601ec8c


def test_path_encoding():
    assert pol.encode_path("/a b/%x/é") == "/a%20b/%25x/%C3%A9"
    assert pol.encode_path("/usr/sbin/a-b_c.d+e") == "/usr/sbin/a-b_c.d+e"


def test_serialize_deterministic():
    rs = [rule(i, path=f"/p{i % 5}") for i in range(1, 20)]
    a = pol.serialize(pol.compile_package(pkg(*rs), SVCS, CAPS))
    b = pol.serialize(pol.compile_package(pkg(*reversed(rs)), SVCS, CAPS))
    assert a == b


# ------------------------------------------------------------------ CLI
def test_cli_compile_and_reject(tmp_path, capsys):
    svc = tmp_path / "svc.json"
    svc.write_text(json.dumps({"version": 1, "services": [
        {"service_id": "svc-test", "exe": "/x", "root": "/"}]}))
    good, bad, out = tmp_path / "good.json", tmp_path / "bad.json", tmp_path / "p.kpol"
    good.write_text(json.dumps(pkg(rule(1))))
    bad.write_text(json.dumps(pkg(rule(1, service_id="httpd"))))
    assert pol.main(["compile", str(good), "--services", str(svc), "--out", str(out)]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True
    assert out.read_text().startswith("kpol 2\n")
    out.unlink()
    assert pol.main(["compile", str(bad), "--services", str(svc), "--out", str(out)]) == 1
    r = json.loads(capsys.readouterr().out)
    assert r["valid"] is False and r["errors"][0]["code"] == "unknown_service"
    assert not out.exists()
    (tmp_path / "junk.json").write_text("{không phải json")
    assert pol.main(["validate", str(tmp_path / "junk.json"), "--services", str(svc)]) == 1
    assert json.loads(capsys.readouterr().out)["errors"][0]["code"] == "json"
