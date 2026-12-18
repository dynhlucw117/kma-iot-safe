"""Phase 0 S4: capabilities.json (AC-ENV-004 runtime).

Dương: output thật của `kis_agent probe` trên 6.6.86-ac15-lsm build #2 (fixtures/
capabilities.raw.json) finalize hợp lệ; deferred_phase4 của hai hook module không làm
FAIL; file đã commit hợp lệ; một lần probe khác cùng năng lực thì diff rỗng. Âm: mỗi
sai lệch phải FAIL, không im lặng; năng lực khác bản commit thì diff FAIL; promote bản
không hợp lệ không ghi đè."""
import copy
import json

import pytest

import capabilities as cp
from conftest import FIXTURES, KERNEL, ROOT

TARGET = ROOT / "target" / KERNEL
REPORT = json.loads((TARGET / "target-report.json").read_text())


@pytest.fixture
def raw():
    return json.loads((FIXTURES / "capabilities.raw.json").read_text())


def finalize(raw_):
    caps, errs = cp.finalize(raw_, REPORT)
    assert errs == []
    return caps


def hook(raw_, name):
    return next(h for h in raw_["hooks"] if h["hook"] == name)


def errors(caps, report=None):
    return "\n".join(cp.validate(caps, report))


# ------------------------------------------------------------------ dương
def test_real_probe_output_passes(raw):
    caps = finalize(raw)
    assert cp.validate(caps, REPORT) == []
    assert caps["checks"] == [c for c in caps["checks"] if c["status"] == "pass"]


def test_module_hooks_deferred_do_not_fail(raw):
    caps = finalize(raw)
    deferred = {h["hook"] for h in caps["hooks"] if h["fired"] == "deferred_phase4"}
    assert deferred == {"kernel_read_file", "kernel_load_data"}
    op = caps["operations"]["kernel.module_load"]
    assert op["capability"] == "lsm" and op["trigger_verified"] is False


def test_module_unload_always_audit_only(raw):
    op = finalize(raw)["operations"]["kernel.module_unload"]
    assert op["capability"] == "audit_only" and op["hooks"] == []


def test_committed_capabilities_valid():
    """capabilities.json thật (promote chủ động bằng `make capabilities`)."""
    path = TARGET / "capabilities.json"
    assert path.is_file(), "chưa có capabilities.json — scripts/test.sh target rồi make capabilities"
    caps = json.loads(path.read_text())
    assert cp.validate(caps, REPORT) == []
    assert caps["kernel"]["release"] == KERNEL


# ------------------------------------------------------------------ âm
def test_attach_failure_is_audit_only_and_fails(raw):
    h = hook(raw, "socket_listen")
    for k in ("fired", "hits", "trigger", "trigger_ret", "xlated_len", "jited_len"):
        h.pop(k)
    h.update(attach_ok=False, stage="attach", error=-524, log_tail="")
    caps, _ = cp.finalize(raw, REPORT)
    assert caps["operations"]["network.listen"]["capability"] == "audit_only"
    assert "AC-ENV-004 fail" in errors(caps) and "socket_listen" in errors(caps)


def test_attached_but_not_fired_fails(raw):
    hook(raw, "ptrace_access_check").update(fired=False, hits=0)
    caps, _ = cp.finalize(raw, REPORT)
    assert "AC-ENV-004 fail" in errors(caps) and "ptrace_access_check" in errors(caps)


def test_deferred_on_non_module_hook_rejected(raw):
    hook(raw, "file_open").update(fired="deferred_phase4", hits=0)
    caps, _ = cp.finalize(raw, REPORT)
    assert "deferred_phase4 chỉ dành cho" in errors(caps)


def test_feature_failure_fails(raw):
    raw["features"]["inode_storage"] = {"ok": False, "detail": "lỗi ở load (-22)"}
    caps, _ = cp.finalize(raw, REPORT)
    assert "AC-ENV-004 fail" in errors(caps) and "inode_storage" in errors(caps)


def test_tampered_check_detected(raw):
    hook(raw, "bpf").update(fired=False)
    caps, _ = cp.finalize(raw, REPORT)
    caps["checks"][0]["status"] = "pass"
    assert "không khớp kết quả tính lại" in errors(caps)


def test_tampered_capability_detected(raw):
    caps = finalize(raw)
    caps["operations"]["kernel.module_unload"]["capability"] = "lsm"
    assert "operations: không khớp" in errors(caps)


def test_missing_hook_fails(raw):
    raw["hooks"] = [h for h in raw["hooks"] if h["hook"] != "task_alloc"]
    caps, _ = cp.finalize(raw, REPORT)
    e = errors(caps)
    assert "phải đúng 14 hook" in e and "task_alloc" in e


def test_other_kernel_build_rejected(raw):
    raw["kernel"]["version"] = "#1 SMP PREEMPT Thu Sep 18 2026"
    _, errs = cp.finalize(raw, REPORT)
    assert any("chạy lại collect-target.sh" in e for e in errs)


def test_other_btf_rejected(raw):
    raw["agent"]["btf_sha256"] = "0" * 64
    _, errs = cp.finalize(raw, REPORT)
    assert any("BTF" in e for e in errs)


def test_missing_feature_rejected_by_schema(raw):
    caps = finalize(raw)
    bad = copy.deepcopy(caps)
    bad["features"].pop("iter_task")
    assert errors(bad).startswith("schema:")


# ------------------------------------------------------- diff với bản commit + promote
COMMITTED = TARGET / "capabilities.json"


def committed():
    return json.loads(COMMITTED.read_text())


def write(path, caps):
    path.write_text(json.dumps(caps, ensure_ascii=False))
    return str(path)


def test_other_probe_run_same_capabilities(raw):
    """Fixture là một lần probe khác (pid, elapsed, detail khác) — năng lực phải khớp."""
    caps = finalize(raw)
    assert caps["agent"]["probe_tgid"] != committed()["agent"]["probe_tgid"]
    assert cp.capability_diff(caps, committed()) == []


def test_volatile_fields_ignored(raw):
    caps = finalize(raw)
    caps["generated_at"] = "2030-01-01T00:00:00+00:00"
    caps["kernel"]["boot_id"] = caps["report_ref"]["boot_id"] = "0" * 8
    caps["agent"].update(probe_tgid=1, elapsed_ms=1, git_rev="deadbee")
    for h in caps["hooks"]:
        h.update(hits=99, xlated_len=1, jited_len=1)
    caps["features"]["iter_task"]["detail"] = "đọc 7 task"
    assert cp.capability_diff(caps, committed()) == []


def test_diff_cli_pass(raw, tmp_path):
    new = write(tmp_path / "new.json", finalize(raw))
    assert cp.main(["diff", new, "--against", str(COMMITTED)]) == 0


@pytest.mark.parametrize("mutate,expect", [
    (lambda c: hook(c, "ptrace_access_check").update(fired=False),
     "hooks.ptrace_access_check.fired"),
    (lambda c: hook(c, "socket_listen").update(attach_ok=False),
     "hooks.socket_listen.attach_ok"),
    (lambda c: c["features"]["inode_storage"].update(ok=False), "features.inode_storage"),
    (lambda c: c.update(hooks=[h for h in c["hooks"] if h["hook"] != "task_alloc"]),
     "hooks.task_alloc: thiếu"),
    (lambda c: c["operations"]["network.listen"].update(capability="audit_only"),
     "operations.network.listen.capability"),
])
def test_capability_change_detected(raw, tmp_path, mutate, expect, capsys):
    caps = finalize(raw)
    mutate(caps)
    diff = cp.capability_diff(caps, committed())
    assert any(expect in d for d in diff), diff
    new = write(tmp_path / "new.json", caps)
    assert cp.main(["diff", new, "--against", str(COMMITTED)]) == 1
    assert expect in capsys.readouterr().err


def test_promote_valid_writes_dest(raw, tmp_path):
    src = write(tmp_path / "src.json", finalize(raw))
    dest = tmp_path / "dest.json"
    dest.write_text(COMMITTED.read_text())
    rc = cp.main(["promote", src, "--to", str(dest), "--report", str(TARGET / "target-report.json")])
    assert rc == 0 and dest.read_text() == (tmp_path / "src.json").read_text()


def test_promote_invalid_keeps_dest(raw, tmp_path):
    hook(raw, "ptrace_access_check").update(fired=False, hits=0)
    caps, _ = cp.finalize(raw, REPORT)
    src = write(tmp_path / "src.json", caps)
    dest = tmp_path / "dest.json"
    dest.write_text(COMMITTED.read_text())
    before = dest.read_bytes()
    rc = cp.main(["promote", src, "--to", str(dest), "--report", str(TARGET / "target-report.json")])
    assert rc == 1 and dest.read_bytes() == before
