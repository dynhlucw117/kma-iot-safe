"""P3-S2: miền connect của compiler (scripts/py/policy.py) — LPM theo CIDR + cổng IPv4.

Nhân tra tối đa hai lần (proto, port) rồi (proto, any) trên các entry đã compile. Test chứng minh
thuật toán push-down: mô phỏng đúng hai lần tra LPM đó (policy.lookup) phải bằng D brute-force
(policy.reference_decide) trên lưới địa chỉ/cổng biên và các gói ngẫu nhiên; kèm ca âm cho mọi
điều kiện mạng chưa hỗ trợ."""
import ipaddress
import random

import pytest

import policy as pol
from test_policy import CAPS, SVCS, codes, pkg, rule


def net(rid, cidr=None, port=None, proto=None, **kw):
    cond = {}
    if cidr is not None:
        cond["destination_cidr"] = cidr
    if port is not None:
        cond["destination_port"] = port
    if proto is not None:
        cond["protocol"] = proto
    return rule(rid, operation="network.connect", conditions=cond, **kw)


def decide(rules, proto, port, addr, depth=1, svc="svc-test", global_mode="audit"):
    p = pkg(*rules, global_mode=global_mode)
    c = pol.compile_package(p, SVCS, CAPS)
    got = pol.lookup(c, svc, depth, "network.connect", (proto, port, addr))
    assert got == pol.reference_decide(p, CAPS, svc, depth, "network.connect", (proto, port, addr))
    return got


# ------------------------------------------------------------------ dương
def test_cidr_port_proto_basic():
    rs = [net(1, "10.0.0.0/8", 80, "tcp")]
    assert decide(rs, "tcp", 80, "10.1.2.3").rule_id == 1
    assert decide(rs, "tcp", 81, "10.1.2.3") is None
    assert decide(rs, "udp", 80, "10.1.2.3") is None
    assert decide(rs, "tcp", 80, "11.0.0.1") is None


def test_defaults_any():
    rs = [net(1, "192.0.2.0/24")]                        # mọi cổng, mọi proto
    for proto in pol.PROTOS:
        assert decide(rs, proto, 9, "192.0.2.200").rule_id == 1
    assert decide([net(2, port=23)], "other", 23, "8.8.8.8").rule_id == 2   # mọi địa chỉ


def test_allow_exception_inside_deny():                  # AC-ENF-004 (phần blacklist)
    rs = [net(1, "127.66.0.0/16", 7, "tcp"),
          net(2, "127.66.1.1/32", 7, "tcp", action="allow", priority=200)]
    assert decide(rs, "tcp", 7, "127.66.1.1").action == "allow"
    assert decide(rs, "tcp", 7, "127.66.1.2").rule_id == 1


def test_pushdown_broad_high_priority_beats_narrow():
    """Rule rộng (port any, /8) priority cao phải thắng rule hẹp (port 80, /24) dù trie (tcp, 80)
    tìm thấy prefix /24 trước."""
    rs = [net(1, "10.0.0.0/8", priority=500), net(2, "10.1.1.0/24", 80, "tcp", action="allow")]
    assert decide(rs, "tcp", 80, "10.1.1.9").rule_id == 1
    assert decide(rs, "tcp", 80, "10.9.9.9").rule_id == 1


def test_pushdown_narrow_cidr_in_broad_dimension():
    """Rule port-any /16 priority cao, rule cổng 80 /0 priority thấp: địa chỉ trong /16 cổng 80 phải
    ra rule /16 — trie (tcp, 80) phải chứa cả prefix /16 của rule port any."""
    rs = [net(1, "0.0.0.0/0", 80, "tcp", action="allow", priority=10),
          net(2, "10.1.0.0/16", priority=100)]
    assert decide(rs, "tcp", 80, "10.1.2.3").rule_id == 2
    assert decide(rs, "tcp", 80, "10.2.0.1").rule_id == 1
    assert decide(rs, "tcp", 22, "10.1.2.3").rule_id == 2


def test_proto_any_pushed_into_proto_specific_trie():
    rs = [net(1, "10.0.0.0/8", 53, "udp", action="allow", priority=10),
          net(2, "10.5.0.0/16", 53, "any", priority=20)]
    assert decide(rs, "udp", 53, "10.5.1.1").rule_id == 2
    assert decide(rs, "udp", 53, "10.6.1.1").rule_id == 1
    assert decide(rs, "tcp", 53, "10.6.1.1") is None


def test_nested_cidr_and_edges():
    rs = [net(1, "0.0.0.0/0", priority=1), net(2, "10.0.0.0/8", action="allow", priority=2),
          net(3, "10.1.2.3/32", priority=3)]
    assert decide(rs, "tcp", 1, "10.1.2.3").rule_id == 3
    assert decide(rs, "tcp", 1, "10.1.2.4").rule_id == 2
    assert decide(rs, "tcp", 1, "11.0.0.0").rule_id == 1
    assert decide(rs, "tcp", 65535, "255.255.255.255").rule_id == 1


def test_scopes_and_services_separate():
    rs = [net(1, "10.0.0.0/8", include_root=False),
          net(2, "10.0.0.0/8", service_id="httpd", action="allow")]
    assert decide(rs, "tcp", 1, "10.0.0.1", depth=0) is None
    assert decide(rs, "tcp", 1, "10.0.0.1", depth=2).rule_id == 1
    assert decide(rs, "tcp", 1, "10.0.0.1", svc="httpd").rule_id == 2


def test_enforce_folded_for_connect():
    rs = [net(1, "10.0.0.0/8", mode="enforce")]
    assert decide(rs, "tcp", 1, "10.0.0.1", global_mode="enforce").mode == "enforce"
    assert decide(rs, "tcp", 1, "10.0.0.1", global_mode="audit").mode == "audit"


def test_only_needed_tries_emitted():
    c = pol.compile_package(pkg(net(1, "10.0.0.0/8", 80, "tcp")), SVCS, CAPS)
    assert list(c.net) == [("svc-test", "tcp", 80, "10.0.0.0/8")]
    c = pol.compile_package(pkg(net(1, "10.0.0.0/8", 80), net(2, "10.1.0.0/16")), SVCS, CAPS)
    assert {k[1:3] for k in c.net} == {(p, q) for p in pol.PROTOS for q in (0, 80)}


def test_oracle_grid_and_random():
    """Gói ngẫu nhiên (CIDR lồng nhau, cổng/proto any, hai phạm vi, hai dịch vụ): mô phỏng hai lần
    tra LPM == D brute-force trên lưới địa chỉ biên + mẫu ngẫu nhiên."""
    nets = ["0.0.0.0/0", "10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.3/32", "192.0.2.0/24",
            "10.128.0.0/9"]
    ports = [None, 22, 80, 53]
    addrs = ["10.1.2.3", "10.1.2.4", "10.1.3.1", "10.200.0.1", "10.0.0.0", "10.255.255.255",
             "192.0.2.1", "8.8.8.8", "0.0.0.0", "255.255.255.255"]
    for seed in range(200):
        rnd = random.Random(seed)
        rules = []
        for i in range(rnd.randint(1, 7)):
            root, desc = rnd.choice([(True, True), (True, False), (False, True)])
            cidr, port, proto = (rnd.choice(nets + [None]), rnd.choice(ports),
                                 rnd.choice([None, "tcp", "udp", "any"]))
            if cidr is None and port is None and proto is None:
                proto = "any"                       # conditions cần ≥ 1 trường (schema)
            rules.append(net(i + 1, cidr, port, proto,
                             service_id=rnd.choice(sorted(SVCS)), include_root=root,
                             include_descendants=desc, action=rnd.choice(["deny", "allow"]),
                             priority=rnd.randint(0, 3), log=rnd.random() < .5))
        p = pkg(*rules)
        c = pol.compile_package(p, SVCS, CAPS)
        extra = [str(ipaddress.IPv4Address(rnd.getrandbits(32))) for _ in range(5)]
        for svc in SVCS:
            for proto in pol.PROTOS:
                for port in (22, 80, 53, 443):
                    for addr in addrs + extra:
                        for depth in (0, 3):
                            t = (proto, port, addr)
                            assert pol.lookup(c, svc, depth, "network.connect", t) == \
                                pol.reference_decide(p, CAPS, svc, depth, "network.connect", t), \
                                (seed, svc, t, depth)


def test_serialize_net_lines():
    c = pol.compile_package(pkg(net(5, "127.66.0.0/16", 7, "tcp"), rule(6)), SVCS, CAPS)
    lines = pol.serialize(c).splitlines()
    assert "net svc-test tcp 7 127.66.0.0/16 5:deny:audit:high:1:0:0 5:deny:audit:high:1:0:0" in lines
    assert lines[-1].split()[:2] == ["end", "2"]


# ------------------------------------------------------------------ âm
@pytest.mark.parametrize("kw,code", [
    ({"cidr": "10.1.2.3/8"}, "bad_cidr"),                 # bit host
    ({"cidr": "10.0.0.0/33"}, "bad_cidr"),
    ({"cidr": "khong-phai-ip"}, "bad_cidr"),
    ({"cidr": "2001:db8::/32"}, "unsupported_condition"),  # IPv6 backlog
    ({"port": 0}, "bad_port"),
])
def test_reject_bad_net_condition(kw, code):
    assert codes(pkg(net(1, **kw))) == [code]


def test_reject_inet6_and_port_range_and_path():
    r = net(1, "10.0.0.0/8")
    r["conditions"]["address_family"] = "inet6"
    assert codes(pkg(r)) == ["unsupported_condition"]
    r = net(1)
    r["conditions"] = {"destination_port_range": {"from": 1, "to": 9}}
    assert codes(pkg(r)) == ["unsupported_condition"]
    assert codes(pkg(net(1, "10.0.0.0/8") | {"conditions": {"destination_port": 80,
                                                             "path": "/x"}})) == ["unsupported_condition"]


def test_too_many_net_entries():
    # 800 rule cổng (2 cổng) + 200 rule mọi cổng, proto any: 3 × (800 + 2×200 + 200) = 4200 > 4096
    rs = [net(i + 1, f"10.{i // 256}.{i % 256}.0/24", 1000 + i % 2, "any") for i in range(800)]
    rs += [net(2000 + i, f"11.{i // 256}.{i % 256}.0/24", None, "any") for i in range(200)]
    with pytest.raises(pol.CompileError) as e:
        pol.compile_package(pkg(*rs), SVCS, CAPS)
    assert [x.code for x in e.value.errors] == ["too_many_entries"]
