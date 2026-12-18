"""Phase 1 S1: bộ chọn syscall, exit/exit_group, metric định kỳ, mất event đo được.

Dương: output thật của `kis_agent observe` (fixtures/observe/{sel,all}{32,64},health,
httpd-default từ tests/target/s6-p1-select.sh). Ca loss (13 MB) kiểm bằng dữ liệu tổng
hợp từ sel64. Âm: mỗi sai lệch — getppid lọt qua tập default, syscall ngoài tập, exit
không có exit code, sai số theo bảng ABI, mất event không được đếm, thiếu metric định kỳ —
phải FAIL. Tập default chỉ có một nguồn: macro KIS_OBS_SYSCALLS_DEFAULT."""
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
RELEASE = "6.6.86-ac15-lsm"


def events(case):
    return [json.loads(line) for line in (OBS / f"{case}.jsonl").read_text().splitlines()]


def run(case, evs):
    return co.check(case, "\n".join(json.dumps(e) for e in evs) + "\n")


def renumber(evs):
    for i, e in enumerate(evs):
        e["sequence"] = i
    evs[-1]["metrics"]["events_emitted"] = len(co.syscalls(evs))
    return evs


def insert_syscall(evs, name, nr, abi):
    """Chèn một event syscall phase=exit cùng task với event syscall đầu tiên của abi."""
    base = next(e for e in co.syscalls(evs) if e["abi"] == abi)
    ev = copy.deepcopy(base)
    ev["syscall"] = {"id": nr, "name": name, "return_value": 0, "phase": "exit"}
    ev["operation"], ev["target"] = None, None
    evs.insert(len(evs) - 1, ev)
    return renumber(evs)


# ------------------------------------------------------------------ dương
@pytest.mark.parametrize("case", ["sel32", "sel64", "all32", "all64", "health", "httpd-default"])
def test_real_output_passes(case):
    c = co.check(case, (OBS / f"{case}.jsonl").read_text())
    assert c.failed == [] and c.results


def test_default_set_exists_in_target_tables():
    """Mọi tên trong tập default có trong bảng syscall của ít nhất một ABI kernel đích."""
    tables = co.load_table(RELEASE)
    names = {abi: set(t.values()) for abi, t in tables.items()}
    default = co.default_syscalls()
    assert {"execve", "openat", "connect", "exit_group"} <= default
    assert "getppid" not in default
    assert not [n for n in default if not any(n in v for v in names.values())]
    # open/creat/fork/vfork chỉ có ở arm-eabi — đúng lý do phải tra theo từng ABI
    assert {"open", "creat", "fork", "vfork"} <= names["arm-eabi"] - names["aarch64"]


# Biến thể tương đương của từng thao tác trong tập default. Mọi tên có trong bảng của một ABI
# phải nằm trong tập default — nếu không, task ở ABI đó né quan sát bằng biến thể còn lại.
EQUIVALENTS = {
    "process.exec": ["execve", "execveat"],
    "file.open": ["open", "creat", "openat", "openat2"],
    "network": ["socket", "connect", "bind", "listen", "accept", "accept4"],
    "network.sendmsg": ["sendto", "sendmsg", "sendmmsg"],
    "process.exit": ["exit", "exit_group"],
    "lineage": ["clone", "clone3", "fork", "vfork"],
    "fs.mount": ["mount", "move_mount", "umount2"],
    "kernel.module": ["init_module", "finit_module", "delete_module"],
}
# Loại trừ có chủ đích (docs/03 §2.7): không mang địa chỉ đích / chỉ là bước chuẩn bị
EXCLUDED = {"socketpair", "send", "recv", "fsopen", "fsconfig", "fsmount", "open_tree"}


@pytest.mark.parametrize("abi", ["arm-eabi", "aarch64"])
def test_default_covers_equivalent_variants_per_abi(abi):
    names = set(co.load_table(RELEASE)[abi].values())
    default = co.default_syscalls()
    missing = {op: [n for n in ns if n in names and n not in default]
               for op, ns in EQUIVALENTS.items()}
    assert not {op: m for op, m in missing.items() if m}
    # mỗi nhóm có ít nhất một tên tồn tại ở ABI này (không nhóm nào rỗng do gõ sai tên)
    assert all(any(n in names for n in ns) for ns in EQUIVALENTS.values())
    assert not EXCLUDED & default


def test_firmware_uclibc_exits_with_exit_not_exit_group():
    """Bằng chứng thật: busybox ARM32 (uClibc) kết thúc bằng exit (nr 1), mở file bằng open (5)."""
    sc = co.syscalls(events("sel32"))
    ex = [e for e in sc if e["syscall"]["name"] in ("exit", "exit_group")]
    assert ex and ex[-1]["abi"] == "arm-eabi" and ex[-1]["syscall"]["id"] == 1
    assert ex[-1]["syscall"]["exit_code"] == 0
    assert any(e["syscall"]["name"] == "open" and e["syscall"]["id"] == 5 for e in sc)


def test_synthetic_loss_passes():
    evs = events("sel64")
    evs[0]["ringbuf_bytes"] = 4096
    evs[-1]["metrics"]["ringbuf_lost"] = co.LOSS_BURST
    assert run("loss", evs).failed == []


# ------------------------------------------------------------------ âm
@pytest.mark.parametrize("case,abi,nr", [("sel32", "arm-eabi", 64), ("sel64", "aarch64", 173)])
def test_getppid_leaking_through_default_fails(case, abi, nr):
    failed = run(case, insert_syscall(events(case), "getppid", nr, abi)).failed
    assert any("không có event getppid" in m for m in failed)
    assert any("thuộc tập default" in m for m in failed)


def test_exit_without_code_fails():
    evs = events("sel64")
    e = next(e for e in co.syscalls(evs) if e["syscall"]["name"] == "exit_group")
    del e["syscall"]["exit_code"]
    failed = run("sel64", evs).failed
    assert any("exit_code=None" in m for m in failed)
    assert any("events_proc_exit" in m for m in failed)


def test_exit_group_decoded_with_wrong_table_fails():
    """exit_group của task ARM32 mang số AArch64 (94) phải FAIL (94 ở arm-eabi là fchmod)."""
    evs = events("sel32")
    e = next(e for e in co.syscalls(evs) if e["syscall"]["name"] in ("exit", "exit_group"))
    e["syscall"]["id"], e["syscall"]["name"] = 94, "exit_group"
    assert run("sel32", evs).failed


def test_all_with_wrong_getppid_number_fails():
    evs = events("all32")
    next(e for e in co.syscalls(evs) if e["syscall"]["name"] == "getppid")["syscall"]["id"] = 173
    assert any("getppid id=64" in m for m in run("all32", evs).failed)


def test_loss_not_counted_fails():
    evs = events("sel64")
    evs[0]["ringbuf_bytes"] = 4096
    failed = run("loss", evs).failed
    assert any("ringbuf_lost=0 > 0" in m for m in failed)
    assert any("không mất event âm thầm" in m for m in failed)


def test_lost_events_in_normal_case_fail():
    evs = events("sel32")
    evs[-1]["metrics"]["ringbuf_lost"] = 1
    assert any("ringbuf_lost=1" in m for m in run("sel32", evs).failed)


def test_missing_periodic_health_fails():
    evs = [e for e in events("health") if e.get("status") != "running"]
    for i, e in enumerate(evs):
        e["sequence"] = i
    failed = run("health", evs).failed
    assert any("event running" in m for m in failed)


def test_httpd_default_with_io_fails():
    evs = insert_syscall(events("httpd-default"), "recv", 291, "arm-eabi")
    assert any("không có syscall IO" in m for m in run("httpd-default", evs).failed)


# ------------------------------------------------------------------ P2-S3 gộp S4: start-agent lineage
def lineage_pids():
    return {int(p) for p in (OBS / "httpd-lineage.pids").read_text().split()}


def run_lineage(evs, pids=None):
    return co.check("httpd-default", "\n".join(json.dumps(e) for e in evs) + "\n",
                    pids=lineage_pids() if pids is None else pids)


def test_httpd_lineage_real_output_passes():
    """Log thật của start-agent ở bộ lọc lineage (--service httpd, httpd được seed)."""
    c = run_lineage(events("httpd-lineage"))
    assert c.failed == [] and c.results


def test_httpd_lineage_root_not_httpd_fails():
    assert any("thuộc pidof httpd" in m for m in run_lineage(events("httpd-lineage"), pids={1}).failed)


def test_httpd_lineage_missing_service_id_fails():
    evs = events("httpd-lineage")
    e = co.syscalls(evs)[0]
    e["service_id"], e["tracking_state"] = None, "incomplete"
    e["process"]["lineage"]["source"] = "incomplete"
    assert any("service_id=httpd" in m for m in run_lineage(evs).failed)


def test_httpd_lineage_census_without_httpd_fails():
    evs = events("httpd-lineage")
    h = next(e for e in evs if e.get("status") == "running")
    h["census"]["by_service"]["httpd"] = {"tasks": 0, "procs": 0}
    assert any("census: httpd" in m for m in run_lineage(evs).failed)
