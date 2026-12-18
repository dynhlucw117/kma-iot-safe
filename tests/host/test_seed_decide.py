"""Phase 2 S2: seed_decide() (agent/seed.c), bước DECIDE của seed dump -> decide -> apply.

Biên dịch agent/seed.c bằng cc của host cùng tests/host/seed_harness.c, đưa snapshot dựng tay
(cùng layout struct kis_seed_rec mà iterator dump sẽ ghi) và so quyết định với bảng đã duyệt
(docs/03b §6.1): gốc là nút khớp cao nhất, parent_exec_id == self_exec_id của gốc, bằng chứng
session cho mồ côi, cận 16, chuẩn hóa gốc về leader, mốc live không nhãn, bản ghi lệch hoãn ở
lượt chưa cuối và được chốt theo bảng ở lượt cuối."""
import shutil
import subprocess
from dataclasses import dataclass

import pytest

from conftest import ROOT

LIVE, SEEDED, INC = 1, 2, 3
O_SEED = 3
F_LABELED, F_SESS, F_KTHREAD, F_EXITING, F_EXE_ERR, F_ROOT_ERR = 1, 2, 4, 8, 16, 32

FW_ROOT = (0x11, 2)              # (s_dev, ino) root chroot firmware
GUEST_ROOT = (0xfe00000, 2)      # root của guest (ngoài chroot)
SVC_EXE = (0x10, 500)            # image dịch vụ test
OTHER_EXE = (0x10, 777)          # image khác (sh, cfmd, ...)
SVC_IDX = 1
SELF = 900                       # tgid agent


@pytest.fixture(scope="module")
def harness(tmp_path_factory):
    cc = shutil.which("cc")
    if cc is None:
        pytest.fail("không có cc trên host để biên dịch agent/seed.c")
    out = tmp_path_factory.mktemp("seed") / "h"
    subprocess.run([cc, "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
                    f"-I{ROOT / 'agent'}", f"-I{ROOT / 'bpf' / 'include'}",
                    str(ROOT / "agent" / "seed.c"), str(ROOT / "tests" / "host" / "seed_harness.c"),
                    "-o", str(out)], check=True)
    return out


@dataclass
class Dec:
    tgid: int
    start: int
    source: int
    svc: int
    depth: int
    root_tgid: int
    root_start: int
    origin: int
    reason: str
    comm: str


class Snap:
    """Snapshot dựng tay. Mặc định: start = tgid*1000, sid kế thừa cha, exec id = 1 (fork sau
    lần exec gần nhất của cha), image khác, root firmware. init (1), kthreadd (2) có sẵn."""

    def __init__(self):
        self.rows = []
        self.info = {}       # tgid -> (start, sid)
        self.proc(1, 0, sid=1, sess=True, comm="init")
        self.proc(2, 0, sid=0, flags=F_KTHREAD | F_EXE_ERR, comm="kthreadd")

    def proc(self, tgid, ppid, exe=OTHER_EXE, root=FW_ROOT, sid=None, sess=False, label=None,
             self_exec=1, parent_exec=1, start=None, pstart=None, flags=0, comm=None,
             threads=(), leader_flags=None):
        start = tgid * 1000 if start is None else start
        if pstart is None:
            pstart = self.info[ppid][0] if ppid in self.info else 0
        if sid is None:
            sid = tgid if sess else (self.info[ppid][1] if ppid in self.info else 0)
        self.info[tgid] = (start, sid)
        if label is not None:
            flags |= F_LABELED
        if sess:
            flags |= F_SESS
        src, svc, depth, rt, rs = label if label is not None else (0, 0, 0, 0, 0)
        for tid in (tgid, *threads):
            f = leader_flags if (tid == tgid and leader_flags is not None) else flags
            self.rows.append(
                f"rec {tid} {tgid} {ppid} {start} {pstart} {sid} {self_exec} {parent_exec} "
                f"{exe[0]} {exe[1]} {root[0]} {root[1]} {f} {comm or f'p{tgid}'} "
                f"{src} {svc} {depth} {rt} {rs}")
        return tgid

    def run(self, harness, final=False, self_tgid=SELF, svc=True):
        lines = [f"opt {self_tgid} {int(final)}"]
        if svc:
            lines.append(f"svc {SVC_EXE[0]} {SVC_EXE[1]} {FW_ROOT[0]} {FW_ROOT[1]} {SVC_IDX}")
        out = subprocess.run([str(harness)], input="\n".join(lines + self.rows) + "\n",
                             check=True, capture_output=True, text=True).stdout
        decs, stats, ret = {}, {}, None
        for line in out.splitlines():
            f = line.split()
            if f[0] == "dec":
                d = Dec(*map(int, f[1:9]), f[9], f[10])
                decs[d.tgid] = d
            elif f[0] == "stat":
                stats[f[1]] = int(f[2])
            elif f[0] == "ret":
                ret = int(f[1])
        assert ret == len(decs)
        return decs, stats


def seeded(d, depth, root, snap, reason):
    assert (d.source, d.svc, d.depth, d.root_tgid, d.root_start, d.origin, d.reason) == \
        (SEEDED, SVC_IDX, depth, root, snap.info[root][0], O_SEED, reason)


def incomplete(d, depth, root, snap, reason, svc=SVC_IDX):
    rs = snap.info[root][0] if root else 0
    assert (d.source, d.svc, d.depth, d.root_tgid, d.root_start, d.origin, d.reason) == \
        (INC, svc, depth, root, rs, O_SEED, reason)


# ------------------------------------------------------------------ dương: seeded
def test_hold_tree(harness):
    """sh (nohup) -> R(svc, setsid) -> C -> G (sh): R gốc depth 0, C/G con cháu seeded."""
    s = Snap()
    s.proc(50, 1, sess=True, comm="sh")
    s.proc(100, 50, exe=SVC_EXE, sess=True)
    s.proc(101, 100, exe=SVC_EXE)
    s.proc(102, 101)
    decs, st = s.run(harness)
    assert set(decs) == {100, 101, 102}
    seeded(decs[100], 0, 100, s, "root")
    seeded(decs[101], 1, 100, s, "descendant")
    seeded(decs[102], 2, 100, s, "descendant")
    assert (st["roots"], st["descendants"], st["incomplete"], st["deferred"]) == (1, 2, 0, 0)
    assert st["unrelated"] == 2          # init, sh


def test_root_thread_normalized_to_leader(harness):
    """Thread của gốc: một quyết định cho cả tiến trình, root_start_ns = start của leader."""
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True, threads=(103,))
    s.proc(101, 100)
    decs, st = s.run(harness)
    assert set(decs) == {100, 101}
    seeded(decs[100], 0, 100, s, "root")
    seeded(decs[101], 1, 100, s, "descendant")
    assert st["records"] == 2 + 3 and st["procs"] == 2 + 2


def test_root_leader_exiting_uses_live_thread(harness):
    """Leader đã thoát (zombie, mm NULL), thread còn sống: vẫn là gốc, chuẩn hóa về tgid/leader."""
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True, threads=(103,),
           leader_flags=F_SESS | F_EXITING | F_EXE_ERR)
    decs, _ = s.run(harness)
    seeded(decs[100], 0, 100, s, "root")


def test_daemon_parent_init(harness):
    """Quyết định (b): task tự mang image dịch vụ, cha là init -> gốc seeded complete."""
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True)
    decs, _ = s.run(harness)
    seeded(decs[100], 0, 100, s, "root")


def test_highest_match_is_root(harness):
    """Keep: cháu exec lại image dịch vụ vẫn thuộc gốc cao nhất."""
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True)
    s.proc(101, 100)
    s.proc(102, 101, exe=SVC_EXE)
    decs, st = s.run(harness)
    seeded(decs[102], 2, 100, s, "descendant")
    assert st["roots"] == 1


def test_seeded_anchor_from_previous_pass(harness):
    """Lượt sau: con sinh từ gốc đã seeded (mốc) -> kế thừa, depth = depth mốc + i."""
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True, label=(SEEDED, SVC_IDX, 0, 100, 100000))
    s.proc(101, 100, label=(SEEDED, SVC_IDX, 1, 100, 100000))
    s.proc(110, 101)
    s.proc(111, 110)
    s.proc(120, 100)
    decs, st = s.run(harness)
    assert set(decs) == {110, 111, 120}
    seeded(decs[110], 2, 100, s, "anchor")
    seeded(decs[111], 3, 100, s, "anchor")
    seeded(decs[120], 1, 100, s, "anchor")
    assert (st["already"], st["anchored"]) == (2, 3)


def test_err_below_root_does_not_defer(harness):
    """Nút đọc lỗi nằm DƯỚI gốc không làm gốc kém chắc chắn: không hoãn."""
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True)
    s.proc(101, 100, flags=F_EXE_ERR)
    s.proc(102, 101)
    decs, st = s.run(harness)
    seeded(decs[102], 2, 100, s, "descendant")
    assert st["deferred"] == 0 and st["read_err"] == 2


# ------------------------------------------------------------------ incomplete
def test_fork_before_root_exec_is_incomplete(harness):
    """pe != se: C fork trước lần exec gần nhất của R -> incomplete, cả cây con của C."""
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True, self_exec=3)
    s.proc(101, 100, parent_exec=2)
    s.proc(102, 101, parent_exec=1)
    s.proc(103, 100, parent_exec=3)
    decs, st = s.run(harness)
    seeded(decs[100], 0, 100, s, "root")
    incomplete(decs[101], 1, 100, s, "exec_id")
    incomplete(decs[102], 2, 100, s, "exec_id")
    seeded(decs[103], 1, 100, s, "descendant")
    assert (st["incomplete"], st["incomplete_exec"]) == (2, 2)


def test_seed_anchor_exec_id_mismatch(harness):
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True, self_exec=3, label=(SEEDED, SVC_IDX, 0, 100, 100000))
    s.proc(110, 100, parent_exec=2)
    decs, _ = s.run(harness)
    incomplete(decs[110], 1, 100, s, "exec_id")


def test_incomplete_anchor_inherited(harness):
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True, label=(SEEDED, SVC_IDX, 0, 100, 100000))
    s.proc(105, 1, sid=100, label=(INC, SVC_IDX, 1, 100, 100000))
    s.proc(106, 105)
    decs, st = s.run(harness)
    incomplete(decs[106], 2, 100, s, "anchor")
    assert st["incomplete_anchor"] == 1


def test_orphan_with_session(harness):
    """R setsid -> C -> G; C thoát, G về init: cùng SID với R -> incomplete, depth R + 1."""
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True)
    s.proc(102, 1, sid=100)
    s.proc(103, 102)
    decs, st = s.run(harness)
    seeded(decs[100], 0, 100, s, "root")
    incomplete(decs[102], 1, 100, s, "session")
    incomplete(decs[103], 1, 100, s, "session")
    assert st["incomplete_session"] == 2


def test_bound_16(harness):
    """Chuỗi không liên quan từ init: nút cách init > 16 -> incomplete service null; ≤ 16 -> không
    nhãn. Chuỗi có gốc dịch vụ ở độ sâu 2: nút ≤ 16 seeded, nút > 16 incomplete theo gốc."""
    s = Snap()
    prev = 1
    for k in range(1, 19):                      # c_k cách init k bước: tgid 200 + k
        prev = s.proc(200 + k, prev)
    prev = 1
    for k in range(1, 19):                      # d_k: d_2 là gốc dịch vụ, tgid 300 + k
        prev = s.proc(300 + k, prev, exe=SVC_EXE if k == 2 else OTHER_EXE, sess=(k == 2))
    decs, st = s.run(harness)
    for k in range(1, 17):
        assert 200 + k not in decs
    for k in (17, 18):
        incomplete(decs[200 + k], 0, 0, s, "bound", svc=0)
    assert 301 not in decs
    seeded(decs[302], 0, 302, s, "root")
    for k in range(3, 17):
        seeded(decs[300 + k], k - 2, 302, s, "descendant")
    incomplete(decs[317], 15, 302, s, "bound")  # đi 16 bước tới d_1, chưa tới init
    incomplete(decs[318], 16, 302, s, "bound")
    assert st["incomplete_bound"] == 4
    decs_final, st_final = s.run(harness, final=True)   # cận là kết quả xác định: không hoãn
    assert decs_final == decs and st["deferred"] == st_final["forced"] == 0


# ------------------------------------------------------------------ âm: không nhãn
def test_orphan_without_session(harness):
    """R không setsid: mồ côi G không có bằng chứng -> không nhãn (không bịa identity)."""
    s = Snap()
    s.proc(50, 1, sess=True, comm="sh")
    s.proc(100, 50, exe=SVC_EXE)
    s.proc(102, 1, sid=50)
    decs, st = s.run(harness)
    assert 102 not in decs and set(decs) == {100}
    assert st["incomplete"] == 0


def test_orphan_session_leader_started_later(harness):
    """Leader của SID khởi động SAU task: không phải bằng chứng (số SID đã bị tái dùng)."""
    s = Snap()
    s.proc(102, 1, sid=100, start=50)
    s.proc(100, 1, exe=SVC_EXE, sess=True, start=900000)
    decs, _ = s.run(harness)
    assert 102 not in decs


def test_orphan_live_session_leader_not_evidence(harness):
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True, label=(LIVE, SVC_IDX, 0, 100, 100000))
    s.proc(102, 1, sid=100)
    decs, _ = s.run(harness)
    assert decs == {}


def test_live_anchor_not_labeled(harness):
    """Mốc live: con thiếu nhãn là fork trước khi cha thành gốc -> không nhãn."""
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True, label=(LIVE, SVC_IDX, 0, 100, 100000))
    s.proc(101, 100)
    s.proc(102, 101)
    decs, st = s.run(harness)
    assert decs == {}
    assert (st["already"], st["live_anchor_skip"]) == (1, 2)


def test_unrelated_tasks(harness):
    """Daemon firmware (cfmd -> cfmd -> httpd-khác), image dịch vụ chạy NGOÀI chroot, kthread,
    chính agent: không nhãn."""
    s = Snap()
    s.proc(30, 1, sess=True, comm="cfmd")
    s.proc(31, 30, comm="cfmd")
    s.proc(32, 31, sess=True, comm="netctrl")
    s.proc(40, 1, exe=SVC_EXE, root=GUEST_ROOT, sess=True)
    s.proc(41, 40)
    s.proc(3, 2, flags=F_KTHREAD | F_EXE_ERR, comm="kworker")
    s.proc(60, 3, comm="mdev")                  # usermode helper, cha là kthread
    s.proc(SELF, 1, exe=SVC_EXE, sess=True, comm="kis_agent")
    decs, st = s.run(harness)
    assert decs == {}
    assert (st["kthreads"], st["self"], st["deferred"]) == (2, 1, 0)


def test_no_service_registered(harness):
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True)
    decs, _ = s.run(harness, svc=False)
    assert decs == {}


def test_exiting_and_labeled_skipped(harness):
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True, flags=F_EXITING | F_EXE_ERR)
    s.proc(101, 1, exe=SVC_EXE, sess=True, label=(SEEDED, SVC_IDX, 0, 101, 101000))
    decs, st = s.run(harness)
    assert decs == {}
    assert (st["exiting"], st["already"]) == (1, 1)


# ------------------------------------------------------------------ bản ghi lệch: hoãn / chốt
def lagging_child(session):
    """C có ppid = R nhưng parent_start_ns lệch (snapshot không nguyên tử: R trong snapshot là
    instance khác) -> không tìm thấy cha."""
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True)
    s.proc(101, 100, pstart=12345, sid=100 if session else 1)
    return s


@pytest.mark.parametrize("session", [True, False])
def test_lagging_record_deferred_when_not_final(harness, session):
    s = lagging_child(session)
    decs, st = s.run(harness, final=False)
    assert 101 not in decs
    assert (st["deferred"], st["forced"]) == (1, 0)
    seeded(decs[100], 0, 100, s, "root")      # bản ghi không lệch vẫn được quyết định


def test_lagging_record_final_with_session(harness):
    s = lagging_child(True)
    decs, st = s.run(harness, final=True)
    incomplete(decs[101], 1, 100, s, "chain")
    assert (st["deferred"], st["forced"], st["incomplete_chain"]) == (0, 1, 1)


def test_lagging_record_final_without_evidence_is_null(harness):
    s = lagging_child(False)
    decs, st = s.run(harness, final=True)
    incomplete(decs[101], 0, 0, s, "chain", svc=0)
    assert st["deferred"] == 0


def exiting_parent():
    """Daemon firmware có cha đang thoát (exe không đọc được): không biết cha có phải gốc."""
    s = Snap()
    s.proc(30, 1, sess=True, flags=F_EXE_ERR, comm="cfmd")
    s.proc(31, 30, comm="netctrl")
    return s


def test_read_err_above_deferred_when_not_final(harness):
    decs, st = exiting_parent().run(harness, final=False)
    assert decs == {}
    assert st["deferred"] == 2 and st["read_err"] == 2


def test_read_err_above_final_is_null(harness):
    s = exiting_parent()
    decs, st = s.run(harness, final=True)
    incomplete(decs[31], 0, 0, s, "chain", svc=0)
    incomplete(decs[30], 0, 0, s, "chain", svc=0)
    assert (st["deferred"], st["forced"]) == (0, 2)


def test_read_err_above_root_final_keeps_service(harness):
    """Gốc tìm được nhưng phía trên có nút đọc lỗi (có thể còn gốc cao hơn): hoãn; lượt cuối
    incomplete theo gốc đã thấy."""
    s = Snap()
    s.proc(30, 1, sess=True, flags=F_EXE_ERR)
    s.proc(100, 30, exe=SVC_EXE, sess=True)
    s.proc(101, 100)
    decs, st = s.run(harness, final=False)
    assert decs == {} and st["deferred"] == 3
    decs, _ = s.run(harness, final=True)
    incomplete(decs[100], 0, 100, s, "chain")
    incomplete(decs[101], 1, 100, s, "chain")


def test_orphan_deferred_while_leader_deferred(harness):
    s = Snap()
    s.proc(30, 1, sess=True, flags=F_EXE_ERR)
    s.proc(100, 30, exe=SVC_EXE, sess=True)
    s.proc(102, 1, sid=100)
    decs, st = s.run(harness, final=False)
    assert 102 not in decs and st["deferred"] == 3
    decs, _ = s.run(harness, final=True)
    incomplete(decs[102], 1, 100, s, "session")


def test_pid_reuse_parent_by_start(harness):
    """Hai tiến trình cùng tgid trong snapshot (PID quay vòng giữa các bản ghi): cha được xác định
    theo (ppid, parent_start_ns)."""
    s = Snap()
    s.proc(100, 1, exe=SVC_EXE, sess=True, start=5000)
    s.proc(101, 100, pstart=5000)
    s.rows.append(f"rec 100 100 1 7000 1000 1 1 1 {OTHER_EXE[0]} {OTHER_EXE[1]} "
                  f"{FW_ROOT[0]} {FW_ROOT[1]} 0 reused 0 0 0 0 0")
    decs, _ = s.run(harness)
    assert decs[101].root_start == 5000 and decs[101].source == SEEDED
    assert decs[100].start == 5000
