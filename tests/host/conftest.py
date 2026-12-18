import copy
import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "py"))

import target_report as tr  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
FW_ROOT = "/emux/firmware/AC15-K61/squashfs-root"
KERNEL = "6.6.86-ac15-lsm"


def _set(text: str, key: str, value: str) -> str:
    lines = [f"{key}={value}" if ln.startswith(key + "=") else ln for ln in text.splitlines()]
    return "\n".join(lines) + "\n"


def build_fixture_report(tmp_path: Path, hooks=None) -> Path:
    """Chạy `target_report.py build` trên output guest thật (fixtures/guest-env.txt)
    với BTF/config tổng hợp nhỏ; trả về đường report. `hooks` = hook có trong BTF giả."""
    hooks = tr.REQUIRED_HOOKS + tr.OPTIONAL_HOOKS if hooks is None else hooks
    btf = tmp_path / "vmlinux.btf"
    btf.write_bytes(b"fake-btf-for-test")
    cfg = tmp_path / "kernel.config"
    cfg.write_text("".join(f"{o}=y\n" for o in tr.REQUIRED_CONFIG if o not in tr.NOT_IN_KERNEL))
    funcs = tmp_path / "btf-funcs.txt"
    funcs.write_text("".join(f"[{i}] FUNC '{n}' type_id=1 linkage=static\n" for i, n in
                             enumerate([f"bpf_lsm_{h}" for h in hooks] + tr.BTF_SYMBOLS)))
    env = (FIXTURES / "guest-env.txt").read_text()
    env = _set(env, "btf.sha256", hashlib.sha256(btf.read_bytes()).hexdigest())
    env = _set(env, "config_gz.sha256", hashlib.sha256(cfg.read_bytes()).hexdigest())
    genv = tmp_path / "guest-env.txt"
    genv.write_text(env)
    out = tmp_path / "target-report.json"
    rc = tr.main([
        "build", "--guest-env", str(genv), "--btf", str(btf), "--config", str(cfg),
        "--config-source", "guest:/proc/config.gz", "--btf-funcs", str(funcs),
        "--router-url", "http://localhost:20080/", "--router-code", "302",
        "--expect-kernel", KERNEL, "--fw-root", FW_ROOT, "--git-rev", "test",
        "--out", str(out), "--hooks-out", str(tmp_path / "hooks-btf.txt"),
    ])
    assert rc == 0
    return out


@pytest.fixture
def fixture_report(tmp_path):
    import json
    path = build_fixture_report(tmp_path)
    return json.loads(path.read_text()), tmp_path


def mutate(report: dict, fn) -> dict:
    """Bản sao report đã sửa; checks được giữ nguyên để validate phải tự phát hiện."""
    r = copy.deepcopy(report)
    fn(r)
    return r
