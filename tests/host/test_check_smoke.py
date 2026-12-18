"""Phase 0 S3: bộ kiểm output kis_lsm_smoke (tests/target/lsm-smoke/check_smoke.py).

Dương: output thật của một lượt PASS cho cả hai ABI. Âm: mỗi sai lệch (đặc biệt ô
ARM32 có event báo ABI aarch64) phải FAIL — không chỉnh test cho khớp."""
import copy
import importlib.util
import json

import pytest

from conftest import ROOT

_spec = importlib.util.spec_from_file_location(
    "check_smoke", ROOT / "tests" / "target" / "lsm-smoke" / "check_smoke.py")
cs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cs)


def run_output(abi: str) -> list[dict]:
    """Bản rút gọn output thật của kis_lsm_smoke trên 6.6.86-ac15-lsm build #2."""
    ev = {"previous_ret": 0, "abi": abi, "tgid": 4148, "comm": "kis_exec_helper", "ino": 158946,
          "dev": 29, "rule_id": "S3-SMOKE-EXEC", "policy_version": 1}

    def case(name, exit_, n, **event):
        r = {"case": name, "abi": abi, "exit": exit_, "events": n, "invalid_events": 0}
        if n:
            r["event"] = {**ev, **event}
        return r

    return [
        case("baseline", 0, 0),
        case("audit", 0, 1, decision="would_deny", mode="audit", hook_ret=0),
        case("deny", 42, 1, decision="deny", mode="enforce", hook_ret=-1),
        case("neg_unarmed", 0, 0),
        case("neg_system_binary", 0, 0),
        {"summary": "lsm/bprm_check_security", "abi": abi, "stage": "done", "error": 0,
         "lost_events": 0, "xlated_len": 1272, "jited_len": 1024},
    ]


def errs(records, abi):
    return "\n".join(cs.check(records, abi)[1])


def edit(records, case, fn):
    r = copy.deepcopy(records)
    fn(next(x for x in r if x.get("case") == case or x.get("summary") and case == "summary"))
    return r


# ------------------------------------------------------------------ dương
@pytest.mark.parametrize("abi", ["aarch64", "arm-eabi"])
def test_real_run_passes(abi):
    rows, e = cs.check(run_output(abi), abi)
    assert e == [] and len(rows) == 5 and all(r["ok"] for r in rows)


def test_parse_skips_helper_lines():
    text = "helper abi=arm-eabi pid=1 exec /x\n" + "\n".join(
        json.dumps(r) for r in run_output("arm-eabi"))
    assert len(cs.parse(text)) == 6


# ------------------------------------------------------------------ âm
@pytest.mark.parametrize("case", ["audit", "deny"])
def test_arm32_cell_with_aarch64_event_abi_fails(case):
    bad = edit(run_output("arm-eabi"), case, lambda r: r["event"].update(abi="aarch64"))
    assert "event abi aarch64 != arm-eabi" in errs(bad, "arm-eabi")


def test_deny_not_enforced_fails():
    bad = edit(run_output("aarch64"), "deny", lambda r: r.update(exit=0))
    assert "exit 0 != 42" in errs(bad, "aarch64")


def test_system_binary_matched_fails():
    bad = edit(run_output("arm-eabi"), "neg_system_binary", lambda r: r.update(events=1))
    assert "neg_system_binary: events 1 != 0" in errs(bad, "arm-eabi")


def test_overwritten_previous_denial_fails():
    bad = edit(run_output("aarch64"), "audit", lambda r: r["event"].update(previous_ret=-13))
    assert "previous_ret -13" in errs(bad, "aarch64")


def test_missing_rule_id_fails():
    bad = edit(run_output("aarch64"), "deny", lambda r: r["event"].pop("rule_id"))
    assert "rule_id" in errs(bad, "aarch64")


def test_lost_events_fails():
    bad = edit(run_output("aarch64"), "summary", lambda r: r.update(lost_events=3))
    assert "lost_events 3" in errs(bad, "aarch64")


def test_loader_aborted_fails():
    recs = [r for r in run_output("arm-eabi") if r.get("case") in (None, "baseline")]
    recs[-1].update(stage="load (verifier)", error=-22)
    e = errs(recs, "arm-eabi")
    assert "audit: thiếu kết quả" in e and "load (verifier)" in e
