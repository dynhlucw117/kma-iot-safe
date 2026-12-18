"""Phase 2 S1: cấu hình dịch vụ được bảo vệ (scripts/py/services.py, schemas/services.schema.json).

Dương: config/services.json đã commit (chỉ httpd) hợp lệ và sinh đúng tham số --service cho agent;
danh sách nhiều dịch vụ (httpd + dịch vụ test) cũng hợp lệ, giữ thứ tự. Âm: mọi
cấu hình sai (id trùng/sai pattern, exe tương đối hoặc chứa '@'/khoảng trắng, trường lạ, quá
16 dịch vụ, cùng executable identity cho hai id) bị từ chối với thông báo, không sinh tham số."""
import copy
import json
import subprocess
import sys

import pytest

import services as sv
from conftest import FW_ROOT, ROOT

CONFIG = ROOT / "config" / "services.json"
SCRIPT = ROOT / "scripts" / "py" / "services.py"


SVC_TEST = {"service_id": "svc-test", "exe": "/root/kma-iot-safe-test/kis_svc_test64", "root": "/"}


@pytest.fixture
def doc():
    return json.loads(CONFIG.read_text())


@pytest.fixture
def multi(doc):
    """Cấu hình nhiều dịch vụ: mô hình không giới hạn ở một dịch vụ (dịch vụ test của s10)."""
    m = copy.deepcopy(doc)
    m["services"].append(dict(SVC_TEST))
    return m


def test_committed_config_valid(doc):
    assert sv.validate(doc) == []
    assert [s["service_id"] for s in doc["services"]] == ["httpd"]


def test_agent_args(doc):
    assert sv.agent_args(doc) == ["--service", f"httpd=/bin/httpd@{FW_ROOT}"]


def test_multi_service_args(multi):
    assert sv.validate(multi) == []
    assert sv.agent_args(multi) == ["--service", f"httpd=/bin/httpd@{FW_ROOT}",
                                    "--service", f"svc-test={SVC_TEST['exe']}@/"]


def test_cli_args_and_rc(tmp_path, doc, multi):
    r = subprocess.run([sys.executable, str(SCRIPT), "args", str(CONFIG)], capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout.split() == sv.agent_args(doc)
    bad = copy.deepcopy(multi)
    bad["services"][1]["service_id"] = "httpd"
    f = tmp_path / "bad.json"
    f.write_text(json.dumps(bad))
    r = subprocess.run([sys.executable, str(SCRIPT), "args", str(f)], capture_output=True, text=True)
    assert r.returncode == 1 and r.stdout == "" and "trùng" in r.stderr
    f.write_text("{")
    r = subprocess.run([sys.executable, str(SCRIPT), "validate", str(f)], capture_output=True, text=True)
    assert r.returncode == 1


@pytest.mark.parametrize("mutate, needle", [
    (lambda d: d["services"][1].update(service_id="httpd"), "trùng"),
    (lambda d: d["services"][0].update(service_id="bad id"), "does not match"),
    (lambda d: d["services"][0].update(service_id=""), "does not match"),
    (lambda d: d["services"][0].update(exe="bin/httpd"), "does not match"),
    (lambda d: d["services"][0].update(exe="/bin/httpd@x"), "does not match"),
    (lambda d: d["services"][0].update(root="/a b"), "does not match"),
    (lambda d: d["services"][0].update(pid=1234), "Additional properties"),
    (lambda d: d["services"][0].pop("root"), "required"),
    (lambda d: d.update(version=2), "was expected"),
    (lambda d: d.update(services=[]), "should be non-empty"),
    (lambda d: d.update(services=[dict(d["services"][0], service_id=f"s{i}") for i in range(17)]),
     "too long"),
    # cùng executable identity (exe trong cùng root, kể cả root có '/' cuối) cho hai id
    (lambda d: d["services"][1].update(exe="/bin/httpd", root=FW_ROOT + "/"), "đã gán cho httpd"),
])
def test_invalid_rejected(multi, mutate, needle):
    mutate(multi)
    errs = sv.validate(multi)
    assert errs and any(needle in e for e in errs), errs
