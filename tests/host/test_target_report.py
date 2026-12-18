"""Phase 0 S1: target-report.json — test dương (report hợp lệ, report thật đã commit)
và test âm (mỗi sai lệch môi trường phải làm validate FAIL, không im lặng)."""
import json

import pytest

from conftest import KERNEL, ROOT, build_fixture_report, mutate, tr

TARGET = ROOT / "target" / KERNEL


# ------------------------------------------------------------------ dương
def test_fixture_report_valid(fixture_report):
    report, d = fixture_report
    assert tr.validate(report, d) == []
    status = {c["id"]: c["status"] for c in report["checks"]}
    assert status == {"AC-ENV-001": "pass", "AC-ENV-002": "pass", "AC-ENV-003": "pass",
                      "AC-ENV-004": "partial", "AC-ENV-005": "pass", "AC-HOST-006": "pass"}


def test_committed_target_report_valid():
    """Report thật của kernel đích (sinh bởi scripts/collect-target.sh)."""
    path = TARGET / "target-report.json"
    assert path.is_file(), "chưa có report — chạy scripts/collect-target.sh"
    report = json.loads(path.read_text())
    assert tr.validate(report, TARGET) == []
    assert report["kernel"]["release"] == KERNEL
    # vmlinux.btf không commit: bản clone mới không có file → chỉ kiểm hash khi có
    if (TARGET / "vmlinux.btf").is_file():
        assert tr.check_btf(TARGET) == []
    hooks = (TARGET / "hooks-btf.txt").read_text()
    for h in tr.REQUIRED_HOOKS:
        assert f"present\trequired\tbpf_lsm_{h}\t" in hooks


def test_report_valid_without_btf_file(fixture_report):
    """Bản clone mới: report + config đã commit, vmlinux.btf vắng mặt."""
    report, d = fixture_report
    (d / "vmlinux.btf").unlink()
    assert tr.validate(report, d) == []


def test_check_btf_matches(fixture_report):
    _, d = fixture_report
    assert tr.check_btf(d) == []
    assert tr.main(["check-btf", str(d)]) == 0


# ------------------------------------------------------------------ âm
def _errors(report, d=None):
    return "\n".join(tr.validate(report, d))


def test_lsm_without_bpf_fails(fixture_report):
    report, _ = fixture_report
    bad = mutate(report, lambda r: r["lsm"].update(active=["capability"], has_bpf=False))
    assert "AC-ENV-003 fail" in _errors(bad)


def test_wrong_kernel_release_fails(fixture_report):
    report, _ = fixture_report
    bad = mutate(report, lambda r: r["kernel"].update(release="6.1.187"))
    assert "AC-ENV-001 fail" in _errors(bad)


def test_missing_required_hook_fails(tmp_path):
    """Trường hợp thật trên kernel build không có CONFIG_SECURITY_NETWORK."""
    no_socket = [h for h in tr.REQUIRED_HOOKS if not h.startswith("socket_")]
    report = json.loads(build_fixture_report(tmp_path, hooks=no_socket).read_text())
    errs = _errors(report, tmp_path)
    assert "AC-ENV-004 fail" in errs and "socket_connect" in errs


def test_btf_sha_mismatch_fails(fixture_report):
    report, d = fixture_report
    bad = mutate(report, lambda r: r["btf"].update(guest_sha256="0" * 64))
    assert "AC-ENV-002 fail" in _errors(bad)
    # file BTF trên đĩa bị thay sau khi collect
    (d / "vmlinux.btf").write_bytes(b"other")
    assert "btf: sha256 file vmlinux.btf lệch" in _errors(report, d)


def test_check_btf_missing_file_fails(fixture_report):
    """build-bpf phải dừng khi chưa thu BTF (bản clone mới)."""
    _, d = fixture_report
    (d / "vmlinux.btf").unlink()
    assert "thiếu" in "\n".join(tr.check_btf(d))
    assert tr.main(["check-btf", str(d)]) == 1


def test_check_btf_mismatch_fails(fixture_report):
    """BTF cục bộ của kernel khác (vd. build cũ) không được dùng để sinh vmlinux.h."""
    _, d = fixture_report
    (d / "vmlinux.btf").write_bytes(b"btf-of-another-kernel")
    assert "lệch với report" in "\n".join(tr.check_btf(d))


def test_check_btf_without_report_fails(tmp_path):
    assert "target-report.json" in "\n".join(tr.check_btf(tmp_path))


def test_dhttpd_grouped_as_httpd_fails(fixture_report):
    report, _ = fixture_report
    bad = mutate(report, lambda r: r["services"]["httpd"].append(
        {k: v for k, v in r["services"]["excluded"][0].items() if k != "reason"}))
    assert "services.httpd: exe" in _errors(bad)


def test_tampered_check_status_fails(fixture_report):
    report, _ = fixture_report
    bad = mutate(report, lambda r: r["checks"][3].update(status="pass"))
    assert "không khớp kết quả tính lại" in _errors(bad)


@pytest.mark.parametrize("field", ["kernel", "services", "checks"])
def test_missing_required_field_rejected_by_schema(fixture_report, field):
    report, _ = fixture_report
    bad = mutate(report, lambda r: r.pop(field))
    assert _errors(bad).startswith("schema:")
