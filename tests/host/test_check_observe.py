"""Phase 0 S5: bộ kiểm event observer (tests/target/observer/check_observe.py).

Dương: output thật của `kis_agent observe` trên 6.6.86-ac15-lsm build #2
(fixtures/observe/*.jsonl, từ tests/target/s5-observe.sh) qua mọi ca. Âm: mỗi sai lệch —
ABI sai, số syscall tra nhầm bảng, event rò từ tgid không watch, argv cắt sai, lost > 0,
JSON/schema hỏng, ca âm có event — phải FAIL, không chỉnh test cho khớp."""
import importlib.util
import json

import pytest

from conftest import FIXTURES, ROOT

_spec = importlib.util.spec_from_file_location(
    "check_observe", ROOT / "tests" / "target" / "observer" / "check_observe.py")
co = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(co)

OBS = FIXTURES / "observe"
HELPER32 = "/tmp/kma-iot-safe-test/kis_exec_helper32"
HELPER64 = "/tmp/kma-iot-safe-test/kis_exec_helper64"


def events(case):
    return [json.loads(line) for line in (OBS / f"{case}.jsonl").read_text().splitlines()]


def text(evs):
    return "\n".join(json.dumps(e, ensure_ascii=False) for e in evs) + "\n"


def run(case, evs, helper=""):
    return co.check(case, text(evs), helper)


def find(evs, pred):
    return next(e for e in evs if pred(e))


def is_exec(abi, path):
    return lambda e: (e.get("syscall") or {}).get("phase") == "enter" and e["abi"] == abi \
        and e["target"]["path"] == path


# ------------------------------------------------------------------ dương
@pytest.mark.parametrize("case,helper", [
    ("exec32", HELPER32), ("exec64", HELPER64), ("argv32", ""), ("argv64", ""),
    ("none", ""), ("httpd", ""), ("max5", ""), ("exec32fw", ""),
])
def test_real_output_passes(case, helper):
    c = co.check(case, (OBS / f"{case}.jsonl").read_text(), helper)
    assert c.failed == [] and c.results


def test_expected_capture_limits():
    argv, trunc = co.expected_capture(["true"] + co.LONG_ARGS)
    assert [len(a) for a in argv] == [4, 127, 127, 127, 122] and trunc
    assert sum(len(a) + 1 for a in argv) == co.ARGS
    assert co.expected_capture(["true"]) == (["true"], False)
    # đúng 8 tham số ngắn: không truncated; 9 tham số: truncated (còn argv[8])
    assert co.expected_capture(["x"] * 8) == (["x"] * 8, False)
    assert co.expected_capture(["x"] * 9) == (["x"] * 8, True)
    # tham số đúng 127 ký tự chạm giới hạn 128 -> đánh dấu bảo thủ
    assert co.expected_capture(["y" * 127])[1] is True


# ------------------------------------------------------------------ âm
def test_arm32_exec_reported_as_aarch64_fails():
    evs = events("exec32")
    e = find(evs, is_exec("arm-eabi", "/bin/true"))
    e["abi"], e["architecture"] = "aarch64", "aarch64"
    assert any("process.exec abi=arm-eabi" in m for m in run("exec32", evs, HELPER32).failed)


def test_wrong_table_decode_fails():
    """Số 221 của task ARM32 là fcntl64 — tra nhầm bảng AArch64 thành execve phải FAIL."""
    evs = events("exec32")
    e = find(evs, lambda e: e.get("abi") == "arm-eabi" and e["syscall"]["phase"] == "exit")
    e["syscall"]["id"], e["syscall"]["name"] = 221, "execve"
    assert any("bảng của chính ABI" in m for m in run("exec32", evs, HELPER32).failed)


def test_abi_inferred_at_exit_fails():
    """Exit của exec helper32 phải giữ ABI entry (aarch64), không suy lại thành arm-eabi."""
    evs = events("exec32")
    i = evs.index(find(evs, is_exec("aarch64", HELPER32)))
    ex = find(evs[i + 1:], lambda e: e.get("syscall", {}).get("phase") == "exit")
    ex["abi"], ex["architecture"], ex["syscall"]["id"] = "arm-eabi", "arm", 11
    assert any("quy tắc 18" in m for m in run("exec32", evs, HELPER32).failed)


def test_leak_from_unwatched_tgid_fails():
    evs = events("exec64")
    find(evs, lambda e: e["event_type"] == "syscall")["process"]["tgid"] = 1
    assert any("rò tgid [1]" in m for m in run("exec64", evs, HELPER64).failed)


def test_wrong_truncation_fails():
    evs = events("argv32")
    e = find(evs, lambda e: (e.get("syscall") or {}).get("argv", [None])[0] == "true")
    e["syscall"]["argv"].append("e" * 127)
    e["syscall"]["args_truncated"] = False
    failed = run("argv32", evs).failed
    assert any("cắt đúng giới hạn" in m for m in failed)
    assert any("args_truncated" in m for m in failed)


def test_lost_events_fail():
    evs = events("httpd")
    evs[-1]["metrics"]["ringbuf_lost"] = 3
    assert any("ringbuf_lost=3" in m for m in run("httpd", evs).failed)


def test_emitted_mismatch_fails():
    evs = events("exec64")
    del evs[5]
    for i, e in enumerate(evs):
        e["sequence"] = i
    assert any("events_emitted" in m for m in run("exec64", evs, HELPER64).failed)


def test_schema_violation_fails():
    evs = events("exec64")
    evs[3]["decision"] = "maybe"
    assert any("schema" in m for m in run("exec64", evs, HELPER64).failed)


def test_broken_json_line_fails():
    t = (OBS / "exec64.jsonl").read_text().replace('"sequence":7,', '"sequence":7,{', 1)
    assert any("JSON hỏng" in m for m in co.check("exec64", t, HELPER64).failed)


def test_unwatched_case_with_event_fails():
    evs = events("none")
    ev = dict(events("exec64")[3])
    ev["process"] = dict(ev["process"], tgid=2147483647)
    evs.insert(1, ev)
    for i, e in enumerate(evs):
        e["sequence"] = i
    evs[-1]["metrics"]["events_emitted"] = 1
    assert any("0 event syscall" in m for m in run("none", evs).failed)


def test_httpd_without_accept_fails():
    evs = [e for e in events("httpd") if (e.get("syscall") or {}).get("name") not in co.HTTPD_ACCEPT]
    for i, e in enumerate(evs):
        e["sequence"] = i
    evs[-1]["metrics"]["events_emitted"] = len(co.syscalls(evs))
    assert any("accept" in m for m in run("httpd", evs).failed)


def test_max_events_overrun_fails():
    """--max-events 5 mà agent in 6 event (hoặc dừng vì lý do khác) phải FAIL."""
    evs = events("max5")
    extra = dict(co.syscalls(evs)[-1])
    evs.insert(len(evs) - 1, extra)
    evs[-1]["reason"] = "signal"
    for i, e in enumerate(evs):
        e["sequence"] = i
    evs[-1]["metrics"]["events_emitted"] = 6
    failed = run("max5", evs).failed
    assert any("đúng 5 event" in m for m in failed)
    assert any("reason=signal" in m for m in failed)


# ------------------------------------------------------------------ exec32fw (P1-S2, exit criterion)
def fw_exec(evs):
    return find(evs, lambda e: e.get("operation") == "process.exec"
                and e["target"]["path"] == "/bin/true")


def test_exec32fw_reported_as_aarch64_fails():
    evs = events("exec32fw")
    e = fw_exec(evs)
    e["abi"], e["architecture"], e["syscall"]["id"] = "aarch64", "aarch64", 221
    assert any("task arm-eabi" in m for m in run("exec32fw", evs).failed)


def test_exec32fw_duplicate_exec_event_fails():
    """AC-OBS-001: một lần exec phải sinh đúng MỘT event process.exec."""
    evs = events("exec32fw")
    evs.insert(evs.index(fw_exec(evs)) + 1, dict(fw_exec(evs)))
    for i, e in enumerate(evs):
        e["sequence"] = i
    evs[-1]["metrics"]["events_emitted"] += 1
    assert any("đúng một process.exec" in m for m in run("exec32fw", evs).failed)


def test_exec32fw_argv_as_64bit_pointers_fails():
    """argv giải mã sai độ rộng con trỏ (đọc như 64-bit) cho ra rác/rỗng -> FAIL."""
    evs = events("exec32fw")
    fw_exec(evs)["syscall"]["argv"] = []
    assert any("con trỏ 32-bit" in m for m in run("exec32fw", evs).failed)

