"""Phase 1 S3: quan sát file và image sau exec — bộ kiểm tests/target/observer/check_observe.py.

Phần logic (không cần guest): quy ước operation theo flags user (docs/03 §2.8), đổi st_dev
userspace -> maj:min để so với s_dev của nhân (quy tắc 22), bất biến access <-> f_mode.
Phần fixture thật (fileops32/64, fw32, fileops-unsel) ở cuối file."""
import importlib.util
import json
import os

import pytest

from conftest import FIXTURES, ROOT

_spec = importlib.util.spec_from_file_location(
    "check_observe", ROOT / "tests" / "target" / "observer" / "check_observe.py")
co = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(co)

OBS = FIXTURES / "observe"


# ------------------------------------------------------------------ quy ước operation
@pytest.mark.parametrize("flags,op", [
    (0o0, "file.read"),                          # O_RDONLY
    (0o2000000, "file.read"),                    # O_RDONLY|O_CLOEXEC
    (0o1, "file.write"),                         # O_WRONLY
    (0o2, "file.write"),                         # O_RDWR -> write (access=read_write)
    (0o100, "file.write"),                       # O_RDONLY|O_CREAT
    (0o1000, "file.write"),                      # O_RDONLY|O_TRUNC
    (0o1101, "file.write"),                      # creat: O_WRONLY|O_CREAT|O_TRUNC
    (0o10000000, "file.open"),                   # O_PATH
    (0o10000000 | 0o2000000, "file.open"),       # O_PATH|O_CLOEXEC
])
def test_expected_file_op(flags, op):
    assert co.expected_file_op(flags) == op


def test_load_stat_converts_userspace_dev(tmp_path):
    """st_dev của stat() (mã hoá userspace) -> maj:min; 254:0 (rootfs ext2) và 0:NN (NFS)."""
    f = tmp_path / "stat.txt"
    f.write_text(f"/root/t/w.txt {os.makedev(254, 0)} 12\n/tmp/x/c.txt {os.makedev(0, 41)} 7\n")
    st = co.load_stat(str(f))
    assert st == {"w.txt": ("254:0", 12), "c.txt": ("0:41", 7)}
    # s_dev của nhân (MAJOR << 20) không phải st_dev: giải mã nó như st_dev cho major sai
    s_dev = 254 << 20
    assert (os.major(s_dev), os.minor(s_dev)) != (254, 0)


def file_event(seq, flags, access, ret=3, f_mode=None, name="openat", nr=56, abi="aarch64"):
    return {"event_type": "syscall", "sequence": seq, "abi": abi,
            "syscall": {"id": nr, "name": name, "return_value": ret, "phase": "exit"},
            "operation": co.expected_file_op(flags),
            "target": {"path": "/x", "flags": flags, "access": access,
                       "f_mode": f_mode, "dev": "254:0" if ret >= 0 else None,
                       "inode": 5 if ret >= 0 else None}}


def invariants(evs):
    c = co.Checker()
    co.check_file_invariants(c, evs)
    return c.failed


def test_invariants_pass_on_consistent_events():
    evs = [file_event(0, 0o1, "write", f_mode=["write"]),
           file_event(1, 0o2, "read_write", f_mode=["read", "write"]),
           file_event(2, 0o100, "read", f_mode=["read"]),   # O_RDONLY|O_CREAT: lệch có chủ đích
           file_event(3, 0, "read", ret=-2)]
    assert invariants(evs) == []


def test_fmode_mismatch_fails():
    assert any("f_mode của nhân khớp access" in m
               for m in invariants([file_event(0, 0, "read", f_mode=["read", "write"])]))


def test_write_fmode_reported_as_read_fails():
    e = file_event(0, 0o2, "read_write", f_mode=["read", "write"])
    e["operation"] = "file.read"
    failed = invariants([e])
    assert any("không báo thiếu ghi" in m for m in failed)
    assert any("operation theo flags" in m for m in failed)


def test_wrong_abi_table_fails():
    """openat của task ARM32 mang số AArch64 (56) phải FAIL."""
    e = file_event(0, 0, "read", f_mode=["read"], abi="arm-eabi")
    assert any("bảng của chính ABI" in m for m in invariants([e]))


def test_failed_open_with_inode_fails():
    e = file_event(0, 0, "read", ret=-2)
    e["target"]["inode"] = 9
    assert any("thất bại không có dev/inode" in m for m in invariants([e]))


# ------------------------------------------------------------------ fixture thật (s8-p1-file.sh)
HELPER = {"fileops64": "/tmp/kma-iot-safe-test/kis_exec_helper64",
          "fileops32": "/tmp/kma-iot-safe-test/kis_exec_helper32", "fw32": "", "fileops-unsel": ""}


def events(case):
    return [json.loads(line) for line in (OBS / f"{case}.jsonl").read_text().splitlines()]


def stat_of(case):
    f = OBS / f"stat-{case}.txt"
    return co.load_stat(str(f)) if f.exists() else None


def run(case, evs, st=None):
    text = "\n".join(json.dumps(e) for e in evs) + "\n"
    return co.check(case, text, HELPER[case], stat_of(case) if st is None else st).failed


def fe(evs, pred):
    return next(e for e in co.files(evs) if pred(e))


def base(e):
    return os.path.basename(e["target"].get("path") or "")


@pytest.mark.parametrize("case", ["fileops64", "fileops32", "fw32", "fileops-unsel"])
def test_real_output_passes(case):
    assert run(case, events(case)) == []


def test_real_rootfs_dev_conversion():
    """w.txt trên rootfs ext2: stat st_dev 65024 (0xfe00) <-> event s_dev "254:0"."""
    st = stat_of("fileops64")
    assert st["w.txt"][0] == "254:0"
    w = fe(events("fileops64"), lambda e: base(e) == "w.txt" and e["target"]["access"] == "write")
    assert w["target"]["dev"] == "254:0"


def test_retry_flag_missing_fails():
    evs = events("fileops32")
    del fe(evs, lambda e: e["target"].get("path_retry"))["target"]["path_retry"]
    assert any("[retry]" in m for m in run("fileops32", evs))


def test_retry_metric_missing_fails():
    evs = events("fileops64")
    evs[-1]["metrics"]["path_retry_ok"] = 0
    assert any("path_retry_ok" in m for m in run("fileops64", evs))


def test_rdwr_fmode_mismatch_fails():
    evs = events("fileops32")
    fe(evs, lambda e: e["target"]["access"] == "read_write")["target"]["f_mode"] = ["read"]
    failed = run("fileops32", evs)
    assert any("[rw]" in m for m in failed) and any("khớp access" in m for m in failed)


def test_creat_wrong_table_fails():
    """creat(8) của task ARM32 mà mang số khác bảng arm-eabi phải FAIL."""
    evs = events("fileops32")
    fe(evs, lambda e: e["syscall"]["name"] == "creat")["syscall"]["id"] = 85
    assert any("bảng của chính ABI" in m for m in run("fileops32", evs))


def test_image_abi_inferred_from_entry_fails():
    """AC-OBS-006: image_abi của exec agent -> helper32 phải là arm-eabi, không phải ABI entry."""
    evs = events("fileops32")
    ex = next(e for e in co.syscalls(evs) if (e.get("target") or {}).get("image_abi"))
    ex["target"]["image_abi"] = "aarch64"
    assert any("image_abi=arm-eabi" in m for m in run("fileops32", evs))


def test_raw_sdev_in_stat_fails():
    """stat ghi s_dev của nhân (254 << 20) thay vì st_dev userspace -> dev không khớp."""
    st = stat_of("fileops64")
    st["w.txt"] = (f"{os.major(254 << 20)}:{os.minor(254 << 20)}", st["w.txt"][1])
    assert any("[w] dev/ino" in m for m in run("fileops64", events("fileops64"), st))


def test_fw32_image_inode_mismatch_fails():
    st = stat_of("fw32")
    st["busybox"] = (st["busybox"][0], st["busybox"][1] + 1)
    assert any("khớp stat" in m for m in run("fw32", events("fw32"), st))


def test_unsel_with_file_event_fails():
    evs = events("fileops-unsel")
    extra = dict(fe(events("fileops64"), lambda e: base(e) == "w.txt"))
    extra["process"] = evs[1]["process"]
    evs.insert(len(evs) - 1, extra)
    for i, e in enumerate(evs):
        e["sequence"] = i
    evs[-1]["metrics"]["events_emitted"] += 1
    assert any("0 event file" in m for m in run("fileops-unsel", evs))
