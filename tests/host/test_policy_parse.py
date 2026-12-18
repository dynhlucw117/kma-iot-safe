"""P3-S1, P4-S1: pol_parse()/pol_dedup() (agent/policy.c) — agent đọc file .kpol chặt chẽ.

Biên dịch agent/policy.c bằng cc của host cùng tests/host/policy_harness.c. File .kpol dương sinh
bằng scripts/py/policy.py (round trip Python -> C), file âm sửa tay: mọi sai lệch phải bị từ
chối với mã lỗi của schemas/event.schema.json (policy.error.code), không nạp nửa chừng."""
import random
import shutil
import subprocess

import pytest

import policy as pol
from conftest import ROOT
from test_policy import CAPS, SVCS, pkg, rule

ACT = {"deny": 1, "allow": 2}
MODE = {"audit": 0, "enforce": 1}


@pytest.fixture(scope="module")
def harness(tmp_path_factory):
    cc = shutil.which("cc")
    if cc is None:
        pytest.fail("không có cc trên host để biên dịch agent/policy.c")
    out = tmp_path_factory.mktemp("pol") / "h"
    subprocess.run([cc, "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
                    f"-I{ROOT / 'agent'}", f"-I{ROOT / 'bpf' / 'include'}",
                    str(ROOT / "agent" / "policy.c"), str(ROOT / "tests" / "host" / "policy_harness.c"),
                    "-o", str(out)], check=True)
    return out


def run(harness, tmp_path, text, dedup=None):
    f = tmp_path / "p.kpol"
    f.write_bytes(text.encode() if isinstance(text, str) else text)
    args = [str(harness), str(f)] + (["dedup"] if dedup is not None else [])
    r = subprocess.run(args, input="".join(ln + "\n" for ln in dedup or []),
                       capture_output=True, text=True, check=True)
    return r.stdout.splitlines()


def mk(lines):
    """Gói các dòng thành .kpol có dòng end + checksum đúng."""
    body = "".join(ln + "\n" for ln in lines)
    n = sum(1 for ln in lines if ln.startswith(("exec ", "mmap ", "net ")))
    return body + f"end {n} {pol.fnv1a64(body.encode()):016x}\n"


HEAD = ["kpol 2", "policy 3 audit", "info 1 1 0 0"]
DEC = "7:deny:audit:high:1:0:0"
TAINT = 1 << 16


def err_code(out):
    assert out[0].startswith("err "), out
    return out[0].split()[1]


def cands_c(cs: tuple, version: int) -> str:
    """Ứng viên như harness in: rule:action:mode:severity:flags:version:req:excl, nối bằng ','."""
    if not cs:
        return "-"
    return ",".join(f"{x.dec.rule_id}:{ACT[x.dec.action]}:{MODE[x.dec.mode]}:"
                    f"{pol.SEVERITIES.index(x.dec.severity)}:{int(x.dec.log)}:{version}:"
                    f"{x.req:x}:{x.excl:x}" for x in cs)


# ------------------------------------------------------------------ dương
def test_parse_minimal(harness, tmp_path):
    out = run(harness, tmp_path, mk(HEAD + [f"exec svc-test /bin/x {DEC} -"]))
    assert out == ["ok 3 0 1 1 0 0 1 0", "exec svc-test /bin/x 7:1:0:3:1:3:0:0 - 0 0"]


def test_parse_state_candidates_and_wildcard(harness, tmp_path):                # P4-S1
    cs = f"9:deny:enforce:critical:1:{TAINT:x}:0,{DEC}"
    out = run(harness, tmp_path, mk(HEAD + [f"exec svc-test /bin/x {cs} -",
                                            f"exec svc-test * 9:deny:enforce:critical:1:{TAINT:x}:0 -",
                                            f"mmap svc-test * - 9:deny:audit:low:0:{TAINT:x}:4"]))
    assert out == ["ok 3 0 1 1 0 0 3 0",
                   "exec svc-test /bin/x 9:1:1:4:1:3:10000:0,7:1:0:3:1:3:0:0 - 0 0",
                   "exec svc-test * 9:1:1:4:1:3:10000:0 - 0 0",
                   "mmap svc-test * - 9:1:0:1:0:3:10000:4 0 0"]


def test_parse_empty_policy(harness, tmp_path):
    assert run(harness, tmp_path, mk(["kpol 2", "policy 9 enforce", "info 0 0 0 0"])) == \
        ["ok 9 1 0 0 0 0 0 0"]


def test_round_trip_python_to_c(harness, tmp_path):
    """Mọi entry của 50 gói ngẫu nhiên đi qua serialize (Python) -> pol_parse (C) nguyên vẹn."""
    for seed in range(50):
        rnd = random.Random(seed)
        rules = [rule(i + 1, service_id=rnd.choice(sorted(SVCS)),
                      conditions={"path_in": rnd.sample(["/a b", "/x/%y", "/é", "/usr/sbin/t+d"],
                                                        rnd.randint(1, 3))},
                      action=rnd.choice(["deny", "allow"]), priority=rnd.randint(0, 2),
                      include_root=rnd.random() < .7, include_descendants=True,
                      severity=rnd.choice(pol.SEVERITIES), log=rnd.random() < .5)
                 for i in range(rnd.randint(1, 6))]
        for j in range(rnd.randint(0, 2)):          # P4-S1: rule taint (wildcard hoặc có path), mmap
            cond = {"target_taint": ["written_by_service"]}
            if rnd.random() < .5:
                cond["path"] = "/a b"
            rules.append(rule(100 + j, conditions=cond, priority=rnd.randint(0, 2),
                              operation=rnd.choice(["process.exec", "memory.executable"])))
        c = pol.compile_package(pkg(*rules, version=seed + 1), SVCS, CAPS)
        out = run(harness, tmp_path, pol.serialize(c))
        assert out[0] == f"ok {seed + 1} 0 {c.total} {c.kernel} 0 0 {c.obj_entries()} 0"
        want = sorted(f"{dom} {s} {p} {cands_c(r, seed + 1)} {cands_c(d, seed + 1)} 0 0"
                      for dom in pol.OBJ_DOMAINS for (s, p), (r, d) in getattr(c, dom).items())
        assert sorted(out[1:]) == want, seed


PROTO_NR = {"tcp": 1, "udp": 2, "other": 3}


def test_round_trip_net(harness, tmp_path):
    """Entry net (push-down) đi qua serialize -> pol_parse nguyên vẹn, kể cả /0, /32, port any."""
    from test_policy_net import net
    rs = [net(1, "0.0.0.0/0", priority=1), net(2, "10.0.0.0/8", 80, "tcp", action="allow"),
          net(3, "10.1.2.3/32", 53, "udp", include_root=False), net(4, "192.0.2.0/24", proto="any"),
          rule(5)]
    c = pol.compile_package(pkg(*rs, version=12), SVCS, CAPS)
    out = run(harness, tmp_path, pol.serialize(c))
    assert out[0] == f"ok 12 0 5 5 0 0 1 {len(c.net)}"
    want = sorted(f"net {s} {PROTO_NR[pr]} {po} {n} {cands_c(r, 12)} {cands_c(d, 12)}"
                  for (s, pr, po, n), (r, d) in c.net.items())
    assert sorted(ln for ln in out if ln.startswith("net ")) == want


# ------------------------------------------------------------------ âm: định dạng
@pytest.mark.parametrize("lines", [
    ["kpol 1", "policy 3 audit", "info 1 1 0 0"],                 # format version (Phase 3)
    ["kpol 2", "policy 0 audit", "info 1 1 0 0"],                 # version 0
    ["kpol 2", "policy 03 audit", "info 1 1 0 0"],                # số 0 thừa
    ["kpol 2", "policy 4294967296 audit", "info 1 1 0 0"],        # tràn u32
    ["kpol 2", "policy 3 off", "info 1 1 0 0"],
    ["kpol 2", "info 1 1 0 0", "policy 3 audit"],                 # sai thứ tự
    ["kpol 2", "policy 3 audit", "info 1 2 0 0"],                 # kernel > total
    ["kpol 2", "policy 3 audit", "info 1 1 0"],
    HEAD + ["exec svc-test /bin/x - -"],                          # không rule nào
    HEAD + ["exec svc-test bin/x " + DEC + " -"],                 # path tương đối
    HEAD + ["exec svc-test /bin%2 " + DEC + " -"],                # %X cụt
    HEAD + ["exec svc-test /bin%2f " + DEC + " -"],               # hex thường
    HEAD + ["exec svc-test /bin%00x " + DEC + " -"],              # NUL trong path
    HEAD + ["exec svc-test /a b " + DEC + " -"],                  # dấu cách chưa mã hoá
    HEAD + ["exec svc-test /" + "a" * 255 + " " + DEC + " -"],    # 256 byte
    HEAD + ["exec svc!x /bin/x " + DEC + " -"],
    HEAD + ["exec svc-test /bin/x 0:deny:audit:high:1:0:0 -"],         # rule 0
    HEAD + ["exec svc-test /bin/x 7:drop:audit:high:1:0:0 -"],
    HEAD + ["exec svc-test /bin/x 7:deny:strict:high:1:0:0 -"],
    HEAD + ["exec svc-test /bin/x 7:deny:audit:urgent:1:0:0 -"],
    HEAD + ["exec svc-test /bin/x 7:deny:audit:high:2:0:0 -"],
    HEAD + ["exec svc-test /bin/x 7:deny:audit:high -"],
    HEAD + ["exec svc-test /bin/x 7:deny:audit:high:1:9 -"],
    HEAD + ["exec svc-test /bin/x " + DEC + " - extra"],
    HEAD + ["exec  svc-test /bin/x " + DEC + " -"],               # hai dấu cách
    HEAD + ["exec svc-test /bin/x " + DEC + " - "],               # dấu cách cuối dòng
    HEAD + ["listen svc-test * " + DEC + " -"],                  # bản ghi lạ (P4-S2)
    HEAD + ["exec svc-test /bin/x 7:deny:audit:high:1:0x1:0 -"],   # hex có 0x
    HEAD + ["exec svc-test /bin/x 7:deny:audit:high:1:A:0 -"],     # hex hoa
    HEAD + ["exec svc-test /bin/x 7:deny:audit:high:1:01:0 -"],    # số 0 thừa
    HEAD + ["exec svc-test /bin/x 7:deny:audit:high:1:20:0 -"],    # bit lạ
    HEAD + ["exec svc-test /bin/x 7:deny:audit:high:1:0:10000 -"], # taint trong excl
    HEAD + ["exec svc-test /bin/x 7:deny:audit:high:1:4:4 -"],     # vừa bắt buộc vừa cấm
    HEAD + ["exec svc-test /bin/x 7:deny:audit:high:1:0:0:0 -"],   # thừa trường
    HEAD + ["exec svc-test /bin/x " + DEC + ",8:deny:audit:high:1:10000:0 -"],  # vô điều kiện chưa cuối
    HEAD + ["exec svc-test /bin/x " + ",".join([f"{i}:deny:audit:high:1:10000:0" for i in range(1, 5)]
                                               + [DEC]) + " -"],  # 5 ứng viên
    HEAD + ["exec svc-test /bin/x " + DEC + ", -"],              # phẩy cuối
    HEAD + ["exec svc-test /bin/x 8:deny:audit:high:1:4:0,," + DEC + " -"],  # phẩy đôi
    HEAD + ["exec svc-test ** " + DEC + " -"],                    # wildcard sai
    HEAD + ["mmap svc-test * - -"],
    HEAD + ["net svc-test icmp 80 10.0.0.0/8 " + DEC + " -"],     # proto lạ
    HEAD + ["net svc-test tcp 65536 10.0.0.0/8 " + DEC + " -"],
    HEAD + ["net svc-test tcp 80 10.0.0.1/8 " + DEC + " -"],      # bit host
    HEAD + ["net svc-test tcp 80 10.0.0.0/33 " + DEC + " -"],
    HEAD + ["net svc-test tcp 80 10.0.0/8 " + DEC + " -"],         # 3 octet
    HEAD + ["net svc-test tcp 80 10.0.0.256/32 " + DEC + " -"],
    HEAD + ["net svc-test tcp 80 010.0.0.0/8 " + DEC + " -"],      # số 0 thừa
    HEAD + ["net svc-test tcp 80 10..0.0/8 " + DEC + " -"],
    HEAD + ["net svc-test tcp 80 10.0.0.0 " + DEC + " -"],         # thiếu /len
    HEAD + ["net svc-test tcp 80 10.0.0.0/8 - -"],
    HEAD + ["net svc-test tcp 80 10.0.0.0/8 " + DEC],             # thiếu trường
])
def test_reject_format(harness, tmp_path, lines):
    assert err_code(run(harness, tmp_path, mk(lines))) == "format"


def test_net_counts_in_end(harness, tmp_path):
    lines = HEAD + [f"exec svc-test /x {DEC} -", f"net svc-test tcp 7 127.66.0.0/16 {DEC} -"]
    out = run(harness, tmp_path, mk(lines))
    assert out[0] == "ok 3 0 1 1 0 0 1 1" and out[2] == "net svc-test 1 7 127.66.0.0/16 7:1:0:3:1:3:0:0 -"


def test_reject_end_count(harness, tmp_path):
    body = "".join(ln + "\n" for ln in HEAD + [f"exec svc-test /x {DEC} -"])
    text = body + f"end 2 {pol.fnv1a64(body.encode()):016x}\n"
    assert err_code(run(harness, tmp_path, text)) == "format"


def test_reject_checksum(harness, tmp_path):
    text = mk(HEAD + [f"exec svc-test /bin/x {DEC} -"]).replace("/bin/x", "/bin/y")
    assert err_code(run(harness, tmp_path, text)) == "checksum"


def test_reject_truncated(harness, tmp_path):
    text = mk(HEAD + [f"exec svc-test /bin/x {DEC} -"])
    assert err_code(run(harness, tmp_path, text[:text.rindex("end ")])) == "format"   # mất end
    assert err_code(run(harness, tmp_path, text[:-1])) == "format"                   # mất \n cuối
    assert err_code(run(harness, tmp_path, "")) == "format"


def test_reject_data_after_end(harness, tmp_path):
    text = mk(HEAD + [f"exec svc-test /bin/x {DEC} -"]) + f"exec svc-test /bin/z {DEC} -\n"
    assert err_code(run(harness, tmp_path, text)) == "format"


def test_reject_nul_byte(harness, tmp_path):
    text = mk(HEAD + [f"exec svc-test /bin/x {DEC} -"]).encode().replace(b"/bin/x", b"/bin\0x")
    assert err_code(run(harness, tmp_path, text)) == "format"


def test_reject_too_many_entries(harness, tmp_path):
    lines = HEAD + [f"exec svc-test /p{i} {DEC} -" for i in range(1025)]
    assert err_code(run(harness, tmp_path, mk(lines))) == "too_many_entries"
    ok = run(harness, tmp_path, mk(HEAD + [f"exec svc-test /p{i} {DEC} -" for i in range(1024)]))
    assert ok[0].startswith("ok ") and len(ok) == 1025


# ------------------------------------------------------------------ gộp trùng inode
LINES2 = HEAD + [f"exec svc-test /a {DEC} -", f"exec svc-test /b {DEC} -",
                 "exec svc-test /c 8:allow:audit:low:0:0:0 -"]


def test_dedup_same_decision_merged(harness, tmp_path):
    out = run(harness, tmp_path, mk(LINES2), dedup=["key 0 5 100 1", "key 1 5 100 1",
                                                    "key 2 5 200 1"])
    assert out[0].endswith(" 3 0 2")                       # 3 entry, nạp 2
    assert sorted(ln.split()[-1] for ln in out[1:]) == ["0", "0", "1"]


def test_dedup_conflict_rejects_policy(harness, tmp_path):            # hard link khác quyết định
    out = run(harness, tmp_path, mk(LINES2), dedup=["key 0 5 100 1", "key 2 5 100 1"])
    assert err_code(out) == "target_alias_conflict"


def test_dedup_other_service_same_inode_ok(harness, tmp_path):
    out = run(harness, tmp_path, mk(LINES2), dedup=["key 0 5 100 1", "key 2 5 100 2"])
    assert out[0].endswith(" 3 0 2")


def test_dedup_ignores_unresolved(harness, tmp_path):
    out = run(harness, tmp_path, mk(LINES2), dedup=["key 0 5 100 1", "unres 1 enoent",
                                                    "unres 2 enoent"])
    assert out[0].endswith(" 3 0 1")


def test_dedup_exec_and_mmap_same_inode_ok(harness, tmp_path):                  # P4-S1
    lines = HEAD + [f"exec svc-test /a {DEC} -", "mmap svc-test /a 8:allow:audit:low:0:0:0 -"]
    out = run(harness, tmp_path, mk(lines), dedup=["key 0 5 100 1", "key 1 5 100 1"])
    assert out[0].endswith(" 2 0 2")                       # khóa khác op: không xung đột


def test_round_trip_listen_flags(harness, tmp_path):                 # P4-S2
    r = rule(1, operation="network.listen", conditions={"require_flags": ["spawned_shell"]},
             mode="enforce")
    c = pol.compile_package(pkg(r, version=3, global_mode="enforce"), SVCS, CAPS)
    out = run(harness, tmp_path, pol.serialize(c))
    assert out[0] == "ok 3 1 1 1 0 0 1 0"
    sh = pol.FLAG_BITS["spawned_shell"]
    assert out[1] == f"listen svc-test * 1:1:1:3:1:3:{sh:x}:0 1:1:1:3:1:3:{sh:x}:0 0 0"
