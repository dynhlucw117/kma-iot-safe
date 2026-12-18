"""Phase 0 S5: bảng syscall theo ABI sinh từ header kernel đích (quy tắc 17).

Dương: target/<release>/syscalls.json đã commit hợp lệ, số then chốt đúng; sinh lại từ
source kernel (nếu có KMA_KERNEL_SRC) cho đúng kết quả đã commit; header C chứa hằng cho
BPF. Âm: source sai phiên bản, header thiếu, trùng số, vượt cận, thiếu syscall bắt buộc."""
import copy
import json
import os
import shutil
from pathlib import Path

import pytest

import syscall_table as st
from conftest import KERNEL, ROOT

COMMITTED = ROOT / "target" / KERNEL / "syscalls.json"
SRC = Path(os.environ.get("KMA_KERNEL_SRC", Path.home() / "kernel-lab" / "linux-6.6.86"))
CC = os.environ.get("CC_A64", "aarch64-linux-gnu-gcc")
need_src = pytest.mark.skipif(not (SRC / "Makefile").is_file() or not shutil.which(CC),
                              reason="không có source kernel đích hoặc cross-compiler")


@pytest.fixture
def table():
    return json.loads(COMMITTED.read_text())


def nr(t, abi, name):
    return st.nr_of(t, abi, name)


# ------------------------------------------------------------------ dương
def test_committed_table_valid(table):
    assert st.check(table) == []
    assert table["kernel_release"] == KERNEL and table["tif_32bit"] == 22
    assert table["bounds"] == {"arm-eabi": 453, "aarch64": 453}


def test_key_numbers_per_abi(table):
    assert (nr(table, "arm-eabi", "execve"), nr(table, "aarch64", "execve")) == (11, 221)
    assert (nr(table, "arm-eabi", "getppid"), nr(table, "aarch64", "getppid")) == (64, 173)
    assert (nr(table, "arm-eabi", "execveat"), nr(table, "aarch64", "execveat")) == (387, 281)
    # cùng số 221 nhưng khác syscall: đây là lý do không dùng chung bảng giữa hai ABI
    assert table["tables"]["arm-eabi"]["221"] == "fcntl64"
    # syscall riêng ARM ngoài bảng chính
    assert table["tables"]["arm-eabi"][str(0xF0005)] == "set_tls"


def test_header_has_bpf_constants(table):
    h = st.c_header(table)
    for line in ("#define KIS_TIF_32BIT 22", "#define KIS_NR_A32_execve 11",
                 "#define KIS_NR_A64_execve 221", "#define KIS_NR_A32_exit_group 248",
                 "#define KIS_NR_A64_exit_group 94", "#define KIS_NR_A32_open 5",
                 "#define KIS_NR_A32_creat 8", "#define KIS_NR_A32_openat 322",
                 "#define KIS_NR_A64_openat 56", "#define KIS_NR_A64_openat2 437",
                 "#define KIS_NR_A32_socket 281", "#define KIS_NR_A64_socket 198",
                 "#define KIS_NR_A32_sendmsg 296", "#define KIS_NR_A64_sendmsg 211",
                 "#define KIS_NR_A32_sendmmsg 374", "#define KIS_NR_A64_sendmmsg 269",
                 "#define KIS_NR_A32_accept4 366", "#define KIS_NR_A64_accept4 242"):
        assert line in h
    assert "#ifndef __bpf__" in h and '{ 11, "execve" }' in h
    # AArch64 không có open/creat: không được phát hằng (BPF tra nhầm sẽ khớp số khác)
    assert "KIS_NR_A64_open " not in h and "KIS_NR_A64_creat" not in h


@need_src
def test_regenerate_matches_committed(table):
    fresh = st.generate(SRC, KERNEL, CC)
    assert fresh["tables"] == table["tables"] and fresh["bounds"] == table["bounds"]
    assert fresh["source"]["headers"] == table["source"]["headers"]


# ------------------------------------------------------------------ âm
def test_wrong_kernel_version_rejected(tmp_path):
    (tmp_path / "Makefile").write_text("VERSION = 6\nPATCHLEVEL = 1\nSUBLEVEL = 187\n")
    with pytest.raises(st.GenError, match="cần 6.6.86"):
        st.generate(tmp_path, KERNEL, CC)


def test_missing_header_rejected(tmp_path):
    (tmp_path / "Makefile").write_text("VERSION = 6\nPATCHLEVEL = 6\nSUBLEVEL = 86\n")
    with pytest.raises(st.GenError, match="thiếu header"):
        st.generate(tmp_path, KERNEL, CC)


def test_duplicate_name_fails(table):
    t = copy.deepcopy(table)
    t["tables"]["aarch64"]["400"] = "execve"
    assert any("trùng" in e for e in st.check(t))


def test_out_of_bound_fails(table):
    t = copy.deepcopy(table)
    t["tables"]["arm-eabi"]["460"] = "bogus"
    assert any("vượt cận" in e for e in st.check(t))


def test_missing_required_fails(table):
    t = copy.deepcopy(table)
    t["tables"]["arm-eabi"].pop("11")
    assert any("thiếu syscall bắt buộc execve" in e for e in st.check(t))


def test_duplicate_number_in_macros_rejected():
    with pytest.raises(st.GenError, match="trùng số"):
        st.nr_table({"__NR_a": "5", "__NR_b": "5"})


def test_unsupported_macro_expression_rejected():
    with pytest.raises(st.GenError, match="không hỗ trợ"):
        st.resolve("__NR_x", {"__NR_x": "(1 << 4)"})
