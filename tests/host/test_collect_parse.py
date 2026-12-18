"""Phase 0 S1: parse output guest và giải mã ELF header (AC-ENV-001, quy tắc 25/26)."""
from conftest import FIXTURES, FW_ROOT, tr

# 52 byte đầu của /bin/httpd firmware (ELF32 LE, EM_ARM, e_flags 0x05000002 = EABI5)
HTTPD_HDR = ("7f454c46010101000000000000000000"
             "0200280001000000b0f9000034000000"
             "141b0f00020000053400200007002800"
             "1c001b00")
# ELF64 LE AArch64 (e_machine 183)
AARCH64_HDR = "7f454c46020101000000000000000000" "0200b700010000000000000000000000" + "00" * 32


def test_parse_real_guest_output():
    env = tr.parse_guest_env((FIXTURES / "guest-env.txt").read_text())
    assert env["uname.r"] == "6.6.86-ac15-lsm"
    assert env["collect.status"] == "ok"
    insts = tr.instances(env)
    assert len(insts) == int(env["proc.count"]) == 2
    assert all(i["boot_id"] == env["boot_id"] for i in insts)
    assert all(i["starttime"] > 0 and i["exe_sha256"] for i in insts)


def test_classify_by_executable_identity():
    insts = tr.instances(tr.parse_guest_env((FIXTURES / "guest-env.txt").read_text()))
    svc = tr.classify(insts, FW_ROOT)
    assert [i["comm"] for i in svc["httpd"]] == ["httpd"]
    # dhttpd chứa "httpd" trong tên nhưng KHÔNG được gộp vào service httpd
    assert [i["comm"] for i in svc["excluded"]] == ["dhttpd"]
    assert "không khớp identity" in svc["excluded"][0]["reason"]


def test_elf_arm32_eabi_positive():
    e = tr.decode_elf(HTTPD_HDR)
    assert e == {"class": 32, "endian": "little", "machine": 40, "abi": "arm-eabi"}
    # header thật trong fixture cũng là ARM EABI
    insts = tr.instances(tr.parse_guest_env((FIXTURES / "guest-env.txt").read_text()))
    assert {i["elf"]["abi"] for i in insts} == {"arm-eabi"}


def test_elf_aarch64_not_arm32():
    e = tr.decode_elf(AARCH64_HDR)
    assert e["abi"] == "aarch64" and e["class"] == 64
    assert tr.decode_elf("00112233")["abi"] == "unknown"
    assert tr.decode_elf("not-hex")["abi"] == "unknown"


def test_config_parse_marks_missing_and_not_in_kernel():
    req = tr.parse_config("CONFIG_BPF=y\n# CONFIG_BPF_LSM is not set\nCONFIG_COMPAT=m\n")
    assert req["CONFIG_BPF"] == "y"
    assert req["CONFIG_COMPAT"] == "m"
    assert req["CONFIG_BPF_LSM"] == "missing"
    assert req["CONFIG_BPF_LSM_TASK_STORAGE"] == "not_in_kernel"
