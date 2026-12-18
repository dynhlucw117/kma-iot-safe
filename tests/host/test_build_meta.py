"""Phase 0 S2: build/metadata.json và kiểu artifact — test dương (mô tả `file` thật,
metadata hợp lệ) và test âm (artifact động/sai kiến trúc, metadata thiếu hoặc lệch BTF)."""
import copy

import pytest

import build_meta as bm

SHA_A = "a" * 64
SHA_B = "b" * 64

# Output `file -b` thật của artifact S2 (build/release) trên host build
DESC = {
    "agent": "ELF 64-bit LSB executable, ARM aarch64, version 1 (GNU/Linux), statically linked, "
             "for GNU/Linux 3.7.0, with debug_info, not stripped",
    "helper64": "ELF 64-bit LSB executable, ARM aarch64, version 1 (GNU/Linux), statically linked, "
                "for GNU/Linux 3.7.0, with debug_info, not stripped",
    "helper32": "ELF 32-bit LSB executable, ARM, EABI5 version 1 (SYSV), statically linked, "
                "for GNU/Linux 3.2.0, with debug_info, not stripped",
    "test_loader": "ELF 64-bit LSB executable, ARM aarch64, version 1 (GNU/Linux), statically linked, "
                   "for GNU/Linux 3.7.0, with debug_info, not stripped",
    "bpf": "ELF 64-bit LSB relocatable, eBPF, version 1 (SYSV), with debug_info, not stripped",
}


def sample_meta() -> dict:
    return {
        "metadata_version": 1,
        "built_at": "2026-10-05T08:32:37+00:00",
        "git_rev": "test",
        "kernel_release": "6.6.86-ac15-lsm",
        "btf": {"sha256": SHA_A, "source": "target/6.6.86-ac15-lsm/vmlinux.btf",
                "report_sha256": SHA_A},
        "toolchain": {"clang": "Ubuntu clang version 14.0.0", "gcc_aarch64": "aarch64-linux-gnu-gcc 11.4.0",
                      "gcc_arm32": "arm-linux-gnueabi-gcc 11.4.0", "pahole": "v1.25",
                      "bpftool": "bpftool v7.1.0"},
        "libbpf": {"version": "1.4.7", "deps_dir": "/deps",
                   "sha256": {"libbpf.a": SHA_A, "libelf.a": SHA_A, "libz.a": SHA_A}},
        "artifacts": [{"path": f"build/{k}", "kind": k, "sha256": SHA_A, "file": d}
                      for k, d in DESC.items()],
    }


def mutate(meta, fn):
    m = copy.deepcopy(meta)
    fn(m)
    return m


def errors(meta, **kw):
    return "\n".join(bm.validate(meta, **kw))


# ------------------------------------------------------------------ dương
@pytest.mark.parametrize("kind", sorted(DESC))
def test_real_file_desc_accepted(kind):
    assert bm.check_file_desc(kind, DESC[kind]) == []


def test_sample_metadata_valid():
    report = {"btf": {"sha256": SHA_A}, "kernel": {"release": "6.6.86-ac15-lsm"}}
    assert bm.validate(sample_meta(), report=report, stamp_sha=SHA_A) == []


# ------------------------------------------------------------------ âm
def test_dynamic_helper32_rejected():
    desc = DESC["helper32"].replace("statically linked",
                                    "dynamically linked, interpreter /lib/ld-linux.so.3")
    assert "statically linked" in "\n".join(bm.check_file_desc("helper32", desc))


def test_dynamic_test_loader_rejected():
    desc = DESC["test_loader"].replace("statically linked",
                                       "dynamically linked, interpreter /lib/ld-linux-aarch64.so.1")
    assert "statically linked" in "\n".join(bm.check_file_desc("test_loader", desc))


def test_x86_agent_rejected():
    desc = "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), statically linked"
    assert "ARM aarch64" in "\n".join(bm.check_file_desc("agent", desc))


def test_helper32_built_as_elf64_rejected():
    assert bm.check_file_desc("helper32", DESC["helper64"]) != []


def test_big_endian_bpf_rejected():
    desc = "ELF 64-bit MSB relocatable, eBPF, version 1 (SYSV), with debug_info, not stripped"
    assert "LSB" in "\n".join(bm.check_file_desc("bpf", desc))


def test_missing_pahole_rejected_by_schema():
    bad = mutate(sample_meta(), lambda m: m["toolchain"].pop("pahole"))
    assert errors(bad).startswith("schema:") and "pahole" in errors(bad)


def test_btf_sha_differs_from_report_rejected():
    bad = mutate(sample_meta(), lambda m: m["btf"].update(report_sha256=SHA_B))
    assert "lệch report" in errors(bad)


def test_report_changed_after_build_rejected():
    report = {"btf": {"sha256": SHA_B}, "kernel": {"release": "6.6.86-ac15-lsm"}}
    assert "build lại" in errors(sample_meta(), report=report)


def test_vmlinux_h_from_other_btf_rejected():
    assert "vmlinux.h" in errors(sample_meta(), stamp_sha=SHA_B)


def test_missing_artifact_kind_rejected():
    bad = mutate(sample_meta(), lambda m: m.update(
        artifacts=[a for a in m["artifacts"] if a["kind"] != "helper32"]))
    assert "thiếu loại helper32" in errors(bad)
