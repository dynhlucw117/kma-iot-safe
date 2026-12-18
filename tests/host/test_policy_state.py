"""Phase 4 (docs/03b §2–§4, docs/04 §5–§6): điều kiện trạng thái trong compiler.

Ứng viên đã xếp hạng (req, excl, quyết định) cho mỗi (khóa, phạm vi), khóa wildcard "*" cho rule
không đích được đẩy vào mọi entry path; tra bảng đã compile (lookup = đường của nhân) phải bằng
hàm D brute-force (reference_decide) trên MỌI vector trạng thái."""
import random
import re

import pytest

import policy as pol
from conftest import ROOT
from test_policy import CAPS, SVCS, codes, pkg, rule

T = pol.TAINT_BITS["written_by_service"]
CE = pol.FLAG_BITS["connected_external"]
SH = pol.FLAG_BITS["spawned_shell"]


def taint(rid, op="process.exec", path=None, **kw):
    cond = {"target_taint": ["written_by_service"]}
    if path:
        cond["path"] = path
    return rule(rid, operation=op, conditions=cond, **kw)


# ------------------------------------------------------------------ hằng dùng chung với nhân
def test_state_bits_match_kernel_header():
    h = (ROOT / "bpf" / "include" / "kis_policy.h").read_text()
    defs = {m[0]: int(m[1]) for m in re.findall(r"#define KIS_ST_(\w+)\s+\(1u << (\d+)\)", h)}
    for name, bit in pol.FLAG_BITS.items():
        assert 1 << defs[name.upper()] == bit, name
    assert 1 << defs["TAINT_WRITTEN"] == pol.TAINT_BITS["written_by_service"]
    assert 1 << defs["TAINT_DOWNLOADED"] == pol.TAINT_BITS["downloaded"]
    assert int(re.search(r"#define KIS_POL_CANDS\s+(\d+)", h)[1]) == pol.CANDS


# ------------------------------------------------------------------ validate
def test_taint_rule_without_path_accepted():
    assert codes(pkg(taint(1))) == []
    assert codes(pkg(taint(1, op="memory.executable"))) == []
    assert codes(pkg(taint(1, op="memory.executable", path="/lib/x.so", mode="enforce"))) == []


def test_reject_downloaded_taint():                                    # chưa đặt được trong nhân
    r = rule(1, conditions={"target_taint": ["downloaded"]})
    assert codes(pkg(r)) == ["unsupported_condition"]


def test_flags_accepted_p4s2():                                        # P4-S2
    assert codes(pkg(rule(1, conditions={"require_flags": ["spawned_shell"]}))) == []
    assert codes(pkg(rule(1, conditions={"target_taint": ["written_by_service"],
                                         "exclude_flags": ["connected_external"]}))) == []
    assert codes(pkg(rule(1, operation="network.connect",
                          conditions={"destination_cidr": "0.0.0.0/0",
                                      "require_flags": ["connected_external"]}))) == []


def test_wrote_tmp_unsupported():                                     # trùng nghĩa taint, backlog
    assert codes(pkg(rule(1, conditions={"require_flags": ["wrote_tmp"]}))) == ["unsupported_condition"]


def test_listen_requires_flags():                                     # AC-DET-004
    assert codes(pkg(rule(1, operation="network.listen",
                          conditions={"require_flags": ["spawned_shell"]}, mode="enforce"))) == []
    assert codes(pkg(rule(1, operation="network.listen",
                          conditions={"exclude_flags": ["spawned_shell"]}))) == ["missing_target"]
    assert codes(pkg(rule(1, operation="network.listen",
                          conditions={"destination_port": 23}))) == ["unsupported_condition"]


def test_contradictory_flags():
    assert codes(pkg(rule(1, conditions={"path": "/x", "require_flags": ["spawned_shell"],
                                         "exclude_flags": ["spawned_shell"]}))) == ["contradictory_state"]


def test_listen_compiles_to_wildcard():
    c = pol.compile_package(pkg(rule(1, operation="network.listen",
                                     conditions={"require_flags": ["spawned_shell"]}, mode="enforce"),
                                global_mode="enforce"), SVCS, CAPS)
    assert list(c.listen) == [("svc-test", "*")]
    cand = c.listen[("svc-test", "*")][0][0]
    assert cand.req == SH and cand.excl == 0 and cand.dec.mode == "enforce"
    assert "listen svc-test * 1:deny:enforce:high:1:4:0 1:deny:enforce:high:1:4:0" in pol.serialize(c)


def test_connect_flag_candidate():
    c = pol.compile_package(pkg(rule(1, operation="network.connect",
                                     conditions={"destination_cidr": "0.0.0.0/0",
                                                 "require_flags": ["connected_external"]})), SVCS, CAPS)
    (svc, pr, po, net), v = next(iter(c.net.items()))
    assert v[0][0].req == CE


def test_target_taint_on_connect_rejected_by_schema():                 # docs/03b §4
    r = rule(1, operation="network.connect",
             conditions={"destination_cidr": "10.0.0.0/8", "target_taint": ["written_by_service"]})
    assert codes(pkg(r)) == ["schema"]


def test_reject_exec_without_target():
    assert codes(pkg(rule(1, operation="memory.executable", conditions={"path_in": ["rel"]}))) == \
        ["relative_path"]
    # cấu trúc tối thiểu không đích, không trạng thái dương: schema chặn conditions rỗng
    assert codes(pkg(rule(1, conditions={}))) == ["schema"]


def test_reject_too_many_candidates():
    rs = [taint(i, priority=10 + i) for i in range(1, 6)]           # 5 rule taint cùng khóa
    with pytest.raises(pol.CompileError) as e:
        pol.compile_package(pkg(*rs), SVCS, CAPS)
    assert {x.code for x in e.value.errors} == {"too_many_state_candidates"}


def test_mmap_enforce_capable():                                       # INV-6: memory.executable
    assert pol.capable("memory.executable", CAPS)
    assert codes(pkg(taint(1, op="memory.executable", mode="enforce"))) == []


# ------------------------------------------------------------------ compile
def test_wildcard_pushed_into_path_entries():
    c = pol.compile_package(pkg(taint(1, priority=300), rule(2, path="/bin/x", priority=100)),
                            SVCS, CAPS)
    root, desc = c.exec[("svc-test", "/bin/x")]
    assert [(x.dec.rule_id, x.req) for x in root] == [(1, T), (2, 0)]
    assert [x.dec.rule_id for x in c.exec[("svc-test", "*")][0]] == [1]


def test_candidates_cut_after_unconditional():
    c = pol.compile_package(pkg(rule(2, path="/bin/x", priority=500, action="allow"),
                                taint(1, priority=300)), SVCS, CAPS)
    assert [x.dec.rule_id for x in c.exec[("svc-test", "/bin/x")][0]] == [2]   # taint không thắng nổi
    assert pol.lookup(c, "svc-test", 1, "process.exec", "/bin/x", T).rule_id == 2
    assert pol.lookup(c, "svc-test", 1, "process.exec", "/khac", T).rule_id == 1
    assert pol.lookup(c, "svc-test", 1, "process.exec", "/khac", 0) is None


def test_exec_and_mmap_separate_tables():
    c = pol.compile_package(pkg(taint(1), taint(2, op="memory.executable")), SVCS, CAPS)
    assert list(c.exec) == [("svc-test", "*")] and list(c.mmap) == [("svc-test", "*")]
    assert pol.lookup(c, "svc-test", 0, "memory.executable", "/x", T).rule_id == 2
    assert pol.lookup(c, "svc-test", 0, "process.exec", "/x", T).rule_id == 1


def test_serialize_wildcard_and_candidates():
    c = pol.compile_package(pkg(taint(1, priority=300, mode="enforce"), rule(2, path="/a"),
                                global_mode="enforce"), SVCS, CAPS)
    lines = pol.serialize(c).splitlines()
    assert f"exec svc-test /a 1:deny:enforce:high:1:{T:x}:0,2:deny:audit:high:1:0:0 " \
           f"1:deny:enforce:high:1:{T:x}:0,2:deny:audit:high:1:0:0" in lines
    assert f"exec svc-test * 1:deny:enforce:high:1:{T:x}:0 1:deny:enforce:high:1:{T:x}:0" in lines
    assert pol.encode_path("/a*b") == "/a%2Ab"                       # "*" của path thật bị mã hoá


def test_explain_shows_state():
    c = pol.compile_package(pkg(taint(1)), SVCS, CAPS)
    assert "+written_by_service" in pol.explain(c)


def test_oracle_random_state_packages():
    """lookup (ứng viên + wildcard) == D brute-force trên mọi (svc, op, path, depth, taint)."""
    paths = ["/a", "/b"]
    for seed in range(300):
        rnd = random.Random(seed)
        rules = []
        for i in range(rnd.randint(1, 6)):
            root, desc = rnd.choice([(True, True), (True, False), (False, True)])
            op = rnd.choice(["process.exec", "memory.executable"])
            cond = {}
            if rnd.random() < .6:
                cond["path_in"] = rnd.sample(paths, rnd.randint(1, 2))
            if not cond or rnd.random() < .5:
                cond["target_taint"] = ["written_by_service"]
            rq = rnd.sample(["connected_external", "spawned_shell"], rnd.randint(0, 2))
            if rq:
                cond["require_flags"] = rq
            ex = [f for f in ["loaded_tainted"] if rnd.random() < .4]
            if ex:
                cond["exclude_flags"] = ex
            rules.append(rule(rnd.randint(1, 50) * 100 + i, service_id=rnd.choice(sorted(SVCS)),
                              operation=op, conditions=cond, include_root=root,
                              include_descendants=desc, action=rnd.choice(["deny", "allow"]),
                              priority=rnd.randint(0, 3), log=rnd.random() < .5))
        p = pkg(*rules)
        try:
            c = pol.compile_package(p, SVCS, CAPS)
        except pol.CompileError as e:
            assert {x.code for x in e.errors} == {"too_many_state_candidates"}
            continue
        for svc in SVCS:
            for op in ("process.exec", "memory.executable"):
                for path in paths + ["/khac"]:
                    for depth in (0, 2):
                        for st in (0, T, T | CE, CE | SH,
                                   T | SH | pol.FLAG_BITS["loaded_tainted"]):
                            assert pol.lookup(c, svc, depth, op, path, st) == \
                                pol.reference_decide(p, CAPS, svc, depth, op, path, st), \
                                (seed, svc, op, path, depth, st)
