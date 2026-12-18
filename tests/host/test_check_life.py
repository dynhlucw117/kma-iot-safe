"""Phase 2 S3 (gộp S4): bộ kiểm vòng đời nhãn lineage (tests/target/life/check_life.py).

Dương: output thật của `kis_agent observe --service` trên 6.6.86-ac15-lsm (fixtures/life/, từ
tests/target/s12-p2-life.sh; ba file lớn nén gzip) qua mọi ca. Âm: mỗi sai lệch — thiếu process.exit, process.exit cho
thread, code/signal sai, census không về 0, tạo/giải phóng lệch, tiến trình KHÔNG liên quan nhận
lại PID mà có event, nhãn mới gộp với khóa cũ, event mang nr execve của entry corr cũ (mẫu lỗi
corr theo TID), corr_stale = 0, lẫn root_start_ns giữa hai instance, A2 seed lệch nhãn A1, bản
copy khác inode có event, httpd lệch /proc, router lỗi, event thiếu start_ns — phải FAIL, không
chỉnh test cho khớp."""
import copy
import gzip
import importlib.util
import json
import sys

import pytest

from conftest import FIXTURES, ROOT

sys.path.insert(0, str(ROOT / "tests" / "target" / "observer"))
_spec = importlib.util.spec_from_file_location(
    "check_life", ROOT / "tests" / "target" / "life" / "check_life.py")
cl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cl)

LIFE = FIXTURES / "life"
CASES = ["exit-free", "reuse64", "reuse32", "reuse-corr", "restart", "agent-restart"]


def events(case):
    """restart/agent-restart/ar1 nén gzip (0,25–0,95 MB)"""
    gz = LIFE / f"{case}.jsonl.gz"
    raw = gzip.decompress(gz.read_bytes()).decode() if gz.exists() else (LIFE / f"{case}.jsonl").read_text()
    return [json.loads(line) for line in raw.splitlines()]


def log(case):
    return (LIFE / f"{case}.log").read_text()


def text(evs):
    return "\n".join(json.dumps(e, ensure_ascii=False) for e in evs) + "\n"


def run(case, evs, lg=None, a1=None, stat=None):
    if case == "agent-restart":
        a1 = text(events("ar1")) if a1 is None else text(a1)
        stat = (LIFE / "agent-restart.procstat").read_text() if stat is None else stat
    return cl.check(case, text(evs), log(case) if lg is None else lg, a1 or "", stat or "")


def failed_with(c, part):
    return any(part in m for m in c.failed)


def lifecycle(evs):
    return [e for e in evs if e["event_type"] == "lifecycle"]


def proc(case, role):
    return cl.life_procs(log(case))[role][0]


# ------------------------------------------------------------------ dương
@pytest.mark.parametrize("case", CASES)
def test_real_fixture_passes(case):
    c = run(case, events(case))
    assert c.failed == [], c.failed


def test_router_fixture_passes():
    c = cl.check("router", (LIFE / "router.log").read_text())
    assert c.failed == [], c.failed


# ------------------------------------------------------------------ bất biến chung
def test_missing_start_ns_fails():
    evs = events("exit-free")
    e = next(e for e in evs if e["event_type"] == "syscall")
    del e["process"]["start_ns"]
    assert failed_with(run("exit-free", evs), "start_ns > 0")


def test_svc_census_nonzero_at_stop_fails():
    # rò svc-test: census svc-test lúc dừng khác (0,0) ở ca thoát hẳn
    evs = events("exit-free")
    evs[-1]["census"]["by_service"]["svc-test"] = {"tasks": 1, "procs": 1}
    assert failed_with(run("exit-free", evs), "census lúc dừng svc-test")


def test_census_inconsistent_fails():
    # census svc-test tasks < procs (không nhất quán)
    evs = events("exit-free")
    h = next(e for e in evs if e.get("status") == "running")
    h["census"]["by_service"]["svc-test"] = {"tasks": 0, "procs": 2}
    assert failed_with(run("exit-free", evs), "census svc-test nhất quán tasks")


def test_census_error_fails():
    evs = events("exit-free")
    h = next(e for e in evs if e.get("status") == "running")
    h["census"]["error"] = "dump"
    assert failed_with(run("exit-free", evs), "census không lỗi")


# ------------------------------------------------------------------ exit-free
def test_missing_process_exit_fails():
    evs = events("exit-free")
    root = proc("exit-free", "root")
    evs = [e for e in evs if not (e["event_type"] == "lifecycle" and e["process"]["tgid"] == root["pid"])]
    c = run("exit-free", evs)
    assert failed_with(c, f"gốc {root['pid']}: đúng một process.exit")


def test_thread_exit_event_fails():
    evs = events("exit-free")
    tid = int(cl.THREAD.search(log("exit-free")).group(2))
    x = copy.deepcopy(next(e for e in lifecycle(evs) if e["process"]["tgid"] != tid))
    x["process"]["pid"] = tid
    x["sequence"] = len(evs)
    evs.insert(-1, x)
    for i, e in enumerate(evs):
        e["sequence"] = i
    evs[-1]["metrics"]["events_process_exit"] += 1
    evs[-1]["metrics"]["events_emitted"] += 1
    c = run("exit-free", evs)
    assert failed_with(c, "chỉ leader") and failed_with(c, "không có process.exit cho thread")


def test_wrong_signal_fails():
    evs = events("exit-free")
    killed = next(e for e in lifecycle(evs) if e["exit"]["signal"] == 15)
    killed["exit"]["signal"] = 9
    killed["exit"]["raw"] = 9
    assert failed_with(run("exit-free", evs), "exit code/signal")


def test_census_not_zero_after_exit_fails():
    evs = events("exit-free")
    evs[-1]["census"]["by_service"]["svc-test"] = {"tasks": 1, "procs": 1}
    assert failed_with(run("exit-free", evs), "census lúc dừng")


def test_zombie_not_counted_fails():
    evs = events("exit-free")
    mk = cl.marks(log("exit-free"))
    for h in evs:
        if h.get("status") == "running" and mk["zombie-hold"] + cl.NS <= h["monotonic_ns"] <= mk["zombie-reaped"]:
            h["census"]["by_service"]["svc-test"] = {"tasks": 1, "procs": 1}
    assert failed_with(run("exit-free", evs), "giữ zombie")


# ------------------------------------------------------------------ reuse
@pytest.mark.parametrize("case", ["reuse64", "reuse32"])
def test_unrelated_pid_owner_with_events_fails(case):
    evs = events(case)
    old1, probe = proc(case, "old1"), proc(case, "probe")
    x = copy.deepcopy(next(e for e in evs if e["event_type"] == "syscall" and e["process"]["tgid"] == old1["pid"]))
    x["process"]["start_ns"] = probe["start"] * (cl.NS // probe["hz"])
    evs.insert(-1, x)
    for i, e in enumerate(evs):
        e["sequence"] = i
    evs[-1]["metrics"]["events_emitted"] += 1
    assert failed_with(run(case, evs), "không thừa hưởng nhãn")


def test_new_label_merged_into_old_key_fails():
    evs = events("reuse64")
    old2, new2 = proc("reuse64", "old2"), proc("reuse64", "new2")
    old_ns = next(e["process"]["start_ns"] for e in cl.of_proc(evs, old2))
    for e in cl.of_proc(evs, new2):
        e["process"]["start_ns"] = old_ns
    c = run("reuse64", evs)
    assert failed_with(c, "hai khóa start_ns khác nhau")


def test_new_label_wrong_depth_fails():
    evs = events("reuse64")
    for e in cl.of_proc(evs, proc("reuse64", "new2")):
        e["process"]["lineage"]["depth"] = 2
    assert failed_with(run("reuse64", evs), "nhãn MỚI kế thừa từ gốc")


# ------------------------------------------------------------------ reuse-corr
def test_stale_corr_event_fails():
    """Mẫu lỗi khi exit tin entry corr của task khác cùng TID: event sys_exit của con mới mang nr
    execve (221) của thread đã exec."""
    evs = events("reuse-corr")
    newt = proc("reuse-corr", "newT")
    x = copy.deepcopy(next(e for e in cl.of_proc(evs, newt) if e["event_type"] == "syscall"
                           and e["syscall"]["phase"] == "exit"))
    x["syscall"].update({"id": 221, "name": "execve", "return_value": newt["ppid"]})
    x["operation"] = None
    x["target"] = None
    evs.insert(-1, x)
    for i, e in enumerate(evs):
        e["sequence"] = i
    evs[-1]["metrics"]["events_emitted"] += 1
    assert failed_with(run("reuse-corr", evs), "không event nào mang nr execve")


def test_corr_stale_zero_fails():
    evs = events("reuse-corr")
    evs[-1]["metrics"]["corr_stale"] = 0
    assert failed_with(run("reuse-corr", evs), "corr_stale=0")


def test_dethread_exit_emitted_fails():
    evs = events("reuse-corr")
    root = proc("reuse-corr", "root")
    x = copy.deepcopy(next(e for e in lifecycle(evs) if e["process"]["tgid"] == root["pid"]))
    x["exit"] = {"code": None, "signal": 9, "core_dumped": False, "group_dead": False, "raw": 9}
    evs.insert(-1, x)
    for i, e in enumerate(evs):
        e["sequence"] = i
    evs[-1]["metrics"]["events_process_exit"] += 1
    evs[-1]["metrics"]["events_emitted"] += 1
    assert failed_with(run("reuse-corr", evs), "leader cũ bị zap")


# ------------------------------------------------------------------ restart
def test_instances_mixed_fails():
    evs = events("restart")
    sv = [e for e in evs if e.get("service_id") == "svc-test" and e["event_type"] in ("syscall", "lifecycle")]
    starts = sorted({e["process"]["lineage"]["root_start_ns"] for e in sv})
    last = [e for e in sv if e["process"]["lineage"]["root_start_ns"] == starts[-1]][-1]
    last["process"]["lineage"]["root_start_ns"] = starts[0]   # sự kiện instance mới mang gốc cũ
    c = run("restart", evs)
    assert failed_with(c, "không lẫn") or failed_with(c, "instance")


def test_restart_census_gap_not_zero_fails():
    evs = events("restart")
    mk = cl.marks(log("restart"))
    for h in evs:
        if h.get("status") == "running" and mk["killed-r1"] + cl.NS <= h["monotonic_ns"] <= mk["start-r2"]:
            h["census"]["by_service"]["svc-test"] = {"tasks": 2, "procs": 1}
    assert failed_with(run("restart", evs), "giữa r1 và r2")


def test_restart_httpd_unlabeled_fails():
    evs = events("restart")
    h = next(e for e in evs if e.get("status") == "running")
    h["census"]["by_service"]["httpd"] = {"tasks": 0, "procs": 0}
    assert failed_with(run("restart", evs), "httpd có nhãn trong mọi health running")


# ------------------------------------------------------------------ agent-restart
def test_reseed_label_mismatch_fails():
    evs = events("agent-restart")
    child = cl.seed_roles(log("agent-restart"))["ar"]["child"]
    for e in evs:
        if e["event_type"] in ("syscall", "lifecycle") and e["process"]["tgid"] == child:
            e["process"]["lineage"]["depth"] = 2
    assert failed_with(run("agent-restart", evs), f"child {child}: A2 gắn lại đúng nhãn")


def test_copy_inode_event_fails():
    evs = events("agent-restart")
    arx = cl.seed_roles(log("agent-restart"))["arx"]["root"]
    x = copy.deepcopy(next(e for e in evs if e["event_type"] == "syscall" and e.get("service_id") == "svc-test"))
    x["process"]["tgid"] = x["process"]["pid"] = arx
    evs.insert(-1, x)
    for i, e in enumerate(evs):
        e["sequence"] = i
    evs[-1]["metrics"]["events_emitted"] += 1
    assert failed_with(run("agent-restart", evs), "bản copy khác inode")


def test_httpd_start_mismatch_fails():
    stat = (LIFE / "agent-restart.procstat").read_text()
    lines = []
    for ln in stat.splitlines():
        head, rest = ln.rsplit(")", 1)
        f = rest.split()
        f[19] = str(int(f[19]) + 1)
        lines.append(head + ") " + " ".join(f))
    assert failed_with(run("agent-restart", events("agent-restart"), stat="\n".join(lines)), "khớp starttime /proc")


def test_a1_with_stopped_fails():
    a1 = events("ar1")
    a1.append(dict(a1[0], status="stopped"))
    assert failed_with(run("agent-restart", events("agent-restart"), a1=a1), "bị kill -9")


# ------------------------------------------------------------------ router
def test_router_error_fails():
    t = (LIFE / "router.log").read_text().splitlines()
    t[len(t) // 2] = t[len(t) // 2].split()[0] + " 000"
    assert failed_with(cl.check("router", "\n".join(t)), "router trả 2xx/3xx")
