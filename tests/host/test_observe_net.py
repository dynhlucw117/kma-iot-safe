"""Phase 1 S4: quan sát mạng — bộ kiểm tests/target/observer/check_observe.py.

Dương: output thật của tests/target/s9-p1-net.sh (fixtures/observe/netops32|64, net-unsel,
httpd-net) + port listen helper in ra từ getsockname (netops*.port — nguồn độc lập).
Âm: thứ tự byte (skc_num HOST order; skc_dport/sin_port NETWORK order), msghdr compat giải mã
như 64-bit, event gửi thiếu đích, peer accept lệch client, sai bảng ABI, operation sai,
protocol lệch type, event mạng khi không chọn — đều phải FAIL."""
import copy
import importlib.util
import json

import pytest

from conftest import FIXTURES, ROOT

_spec = importlib.util.spec_from_file_location(
    "check_observe", ROOT / "tests" / "target" / "observer" / "check_observe.py")
co = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(co)

OBS = FIXTURES / "observe"


def events(case):
    return [json.loads(line) for line in (OBS / f"{case}.jsonl").read_text().splitlines()]


def port(case):
    return int((OBS / f"{case}.port").read_text().strip())


def run(case, evs, p=None):
    text = "\n".join(json.dumps(e) for e in evs) + "\n"
    if p is None and case.startswith("netops"):
        p = port(case)
    return co.check(case, text, port=p or 0).failed


def ev(evs, name, pred=lambda e: True):
    return next(e for e in co.nets(evs) if e["syscall"]["name"] == name and pred(e))


def swap16(v):
    return ((v & 0xff) << 8) | (v >> 8)


# ------------------------------------------------------------------ dương
@pytest.mark.parametrize("case", ["netops64", "netops32", "net-unsel", "httpd-net"])
def test_real_output_passes(case):
    assert run(case, events(case)) == []


@pytest.mark.parametrize("case", ["netops64", "netops32"])
def test_port_from_helper_matches_kernel_lport(case):
    """port helper (getsockname) = lport của listen (skc_num) — không phải giá trị byte-swap."""
    lst = ev(events(case), "listen")
    assert lst["target"]["socket"]["lport"] == port(case) != swap16(port(case))


def test_compat_sendmsg_decoded_in_real_output():
    """ARM32: msghdr compat {u32 msg_name; s32 namelen@4} -> đích 127.0.0.1:47003."""
    e = ev(events("netops32"), "sendmsg")
    assert e["abi"] == "arm-eabi" and e["syscall"]["id"] == 296
    assert (e["target"]["daddr"], e["target"]["dport"]) == ("127.0.0.1", 47003)


# ------------------------------------------------------------------ âm: thứ tự byte
@pytest.mark.parametrize("case", ["netops64", "netops32"])
def test_lport_byte_swapped_fails(case):
    """lport bị ntohs nhầm (skc_num vốn là HOST order) phải FAIL."""
    evs = events(case)
    for e in co.nets(evs):
        sk = e["target"].get("socket") or {}
        if sk.get("lport"):
            sk["lport"] = swap16(sk["lport"])
    failed = run(case, evs)
    assert any("[listen]" in m for m in failed) and any("[bind0]" in m for m in failed)


def test_rport_not_converted_fails():
    """rport không ntohs (skc_dport là NETWORK order) -> peer accept lệch client."""
    evs = events("netops64")
    for e in co.nets(evs):
        sk = e["target"].get("socket") or {}
        if sk.get("rport"):
            sk["rport"] = swap16(sk["rport"])
    failed = run("netops64", evs)
    assert any("[cli]" in m for m in failed) and any("[acc]" in m for m in failed)


def test_dport_not_converted_fails():
    evs = events("netops32")
    t = ev(evs, "sendto", lambda e: e["target"].get("family") == "inet")["target"]
    t["dport"] = swap16(t["dport"])
    assert any("[sendto]" in m for m in run("netops32", evs))


def test_helper_port_mismatch_fails():
    assert any("[listen]" in m for m in run("netops64", events("netops64"), port("netops64") + 1))


# ------------------------------------------------------------------ âm: ngữ nghĩa
def test_compat_msghdr_as_64bit_fails():
    """msghdr compat đọc như native (msg_name 64-bit) cho đích rác/không có -> FAIL."""
    evs = events("netops32")
    t = ev(evs, "sendmsg")["target"]
    t.update(daddr=None, dport=None, family=None, family_nr=None)
    failed = run("netops32", evs)
    assert any("[sendmsg]" in m for m in failed)
    assert any("thiếu đích" in m for m in failed)


def test_destless_send_event_fails():
    """Gửi trên socket đã connect không được sinh event (chỉ đếm send_nodest)."""
    evs = events("netops64")
    e = copy.deepcopy(ev(evs, "sendto", lambda e: e["target"].get("family") == "inet"))
    e["target"].update(daddr=None, dport=None, family=None, family_nr=None)
    evs.insert(len(evs) - 1, e)
    for i, x in enumerate(evs):
        x["sequence"] = i
    evs[-1]["metrics"]["events_emitted"] += 1
    evs[-1]["metrics"]["events_net"] += 1
    assert any("thiếu đích" in m for m in run("netops64", evs))


def test_accept_peer_mismatch_fails():
    evs = events("netops32")
    ev(evs, "accept")["target"]["socket"]["rport"] += 1
    assert any("[acc] rport" in m for m in run("netops32", evs))


def test_connect_wrong_abi_table_fails():
    """connect của task ARM32 mang số AArch64 (203) phải FAIL."""
    evs = events("netops32")
    ev(evs, "connect")["syscall"]["id"] = 203
    assert any("bảng của chính ABI" in m for m in run("netops32", evs))


def test_accept_with_operation_fails():
    evs = events("netops64")
    ev(evs, "accept")["operation"] = "network.connect"
    assert any("operation khớp syscall" in m for m in run("netops64", evs))


def test_protocol_type_mismatch_fails():
    evs = events("netops64")
    ev(evs, "sendto", lambda e: e["target"].get("family") == "inet")["target"]["socket"]["protocol"] = "tcp"
    assert any("protocol khớp type" in m for m in run("netops64", evs))


def test_unsel_with_net_event_fails():
    evs = events("net-unsel")
    extra = copy.deepcopy(ev(events("netops64"), "connect"))
    extra["process"] = evs[1]["process"]
    evs.insert(len(evs) - 1, extra)
    for i, x in enumerate(evs):
        x["sequence"] = i
    evs[-1]["metrics"]["events_emitted"] += 1
    assert any("0 event mạng" in m for m in run("net-unsel", evs))


def test_httpd_peer_missing_fails():
    evs = events("httpd-net")
    ev(evs, "accept")["target"]["socket"]["raddr"] = None
    assert any("peer do nhân resolve" in m for m in run("httpd-net", evs))
