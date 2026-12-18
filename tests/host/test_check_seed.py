"""Phase 2 S2: bộ kiểm seed (tests/target/seed/check_seed.py).

Dương: output thật của `kis_agent observe --service` trên 6.6.86-ac15-lsm (fixtures/seed/, từ
tests/target/s11-p2-seed.sh; seed.jsonl và procstat nén gzip vì ~2,6 MB) qua mọi điều kiện.
Âm: mỗi sai lệch — source sai, mồ côi bị gắn complete, tiến trình không liên quan hoặc daemon
firmware có event, depth/gốc sai, root_start_ns của thread lệch leader, cây --spawn bị đổi
thành seeded, không hội tụ, seed_decisions không được xóa, httpd thiếu nhãn/incomplete/không
accept — phải FAIL, không chỉnh test cho khớp."""
import copy
import gzip
import importlib.util
import json
import sys

import pytest

from conftest import FIXTURES, ROOT

sys.path.insert(0, str(ROOT / "tests" / "target" / "observer"))
_spec = importlib.util.spec_from_file_location(
    "check_seed", ROOT / "tests" / "target" / "seed" / "check_seed.py")
cs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cs)

SEED = FIXTURES / "seed"


def _read(name):
    p = SEED / name
    return gzip.decompress(p.read_bytes()).decode() if name.endswith(".gz") else p.read_text()


@pytest.fixture(scope="module")
def seed_src():
    return ([json.loads(l) for l in _read("seed.jsonl.gz").splitlines()], _read("seed.log"),
            _read("seed.procstat.gz"))


@pytest.fixture
def seed(seed_src):
    return copy.deepcopy(seed_src[0])


def text(evs):
    return "\n".join(json.dumps(e, ensure_ascii=False) for e in evs) + "\n"


def run_seed(evs, src):
    return cs.check("seed", text(evs), src[1], src[2])


def real_events():
    return [json.loads(l) for l in _read("real.jsonl").splitlines()]


def run_real(evs, snap=None):
    return cs.check("real", text(evs), snap=_read("real.snap") if snap is None else snap,
                    load=_read("real.load"))


def failed_with(c, needle):
    return any(needle in m for m in c.failed)


def roles(src):
    return cs.seed_log(src[1])


def seeded_of(evs):
    return next(e for e in evs if e.get("status") == "seeded")["seed"]


def first(evs, pred):
    return next(e for e in evs if e["event_type"] == "syscall" and pred(e))


def inject(evs, ev):
    """chèn một event syscall trước event stopped, giữ sequence liên tục và events_emitted"""
    ev = copy.deepcopy(ev)
    evs.insert(-1, ev)
    for i, e in enumerate(evs):
        e["sequence"] = i
    evs[-1]["metrics"]["events_emitted"] += 1
    return evs


# ------------------------------------------------------------------ dương
def test_real_seed_fixture_passes(seed, seed_src):
    c = run_seed(seed, seed_src)
    assert c.failed == [], c.failed
    assert len(c.results) >= 60


def test_real_httpd_fixture_passes():
    c = run_real(real_events())
    assert c.failed == [], c.failed
    assert len(c.infos) == 2 and all(m.startswith("SỐ LIỆU") for m in c.infos)
    assert not any("SỐ LIỆU" in m for ok, m in c.results)      # số liệu không tính là PASS


def test_seed_log_and_procstat_parsed(seed_src):
    r, th = roles(seed_src)
    assert {"tree64", "tree32", "daemon", "orphan", "nosess", "unrel", "bound", "live"} <= set(r)
    assert len(r["bound"]) == 20 and th["tree64"] and th["live"]
    st = cs.proc_stat(seed_src[2])
    assert cs.distance(st, r["bound"]["chain17"]) == 17


# ------------------------------------------------------------------ âm: seed
def test_root_source_live_fails(seed, seed_src):
    R = roles(seed_src)[0]["tree64"]["root"]
    first(seed, lambda e: e["process"]["tgid"] == R)["process"]["lineage"]["source"] = "live"
    c = run_seed(seed, seed_src)
    assert failed_with(c, "tree64 gốc") and failed_with(c, "chỉ cây --spawn mang source=live")


def test_orphan_marked_complete_fails(seed, seed_src):
    G = roles(seed_src)[0]["orphan"]["grandchild"]
    for e in seed:
        if e["event_type"] == "syscall" and e["process"]["tgid"] == G:
            e["process"]["lineage"]["source"] = "seeded"
            e["tracking_state"] = "complete"
    assert failed_with(run_seed(seed, seed_src), "orphan cháu mồ côi")


def test_wrong_depth_fails(seed, seed_src):
    C = roles(seed_src)[0]["tree32"]["child"]
    first(seed, lambda e: e["process"]["tgid"] == C)["process"]["lineage"]["depth"] = 2
    assert failed_with(run_seed(seed, seed_src), "tree32 con")


def test_wrong_root_fails(seed, seed_src):
    D = roles(seed_src)[0]["daemon"]["daemon"]
    first(seed, lambda e: e["process"]["tgid"] == D)["process"]["root_tgid"] = 1
    assert failed_with(run_seed(seed, seed_src), "daemon tgid")


def test_thread_root_start_differs_fails(seed, seed_src):
    tid = roles(seed_src)[1]["tree64"][0]
    first(seed, lambda e: e["process"]["pid"] == tid)["process"]["lineage"]["root_start_ns"] += 1
    assert failed_with(run_seed(seed, seed_src), "cùng root_start_ns")


def test_root_start_not_matching_proc_fails(seed, seed_src):
    R = roles(seed_src)[0]["tree64"]["root"]
    for e in seed:
        if e["event_type"] == "syscall" and e["process"].get("root_tgid") == R:
            e["process"]["lineage"]["root_start_ns"] += cs.NS_PER_TICK
    assert failed_with(run_seed(seed, seed_src), "khớp /proc")


def test_child_after_seed_wrong_origin_fails(seed, seed_src):
    G = roles(seed_src)[0]["tree64"]["grandchild"]
    seq = next(e["sequence"] for e in seed if e.get("status") == "seeded")
    kid = min(cs.born_after(cs.co.syscalls(seed), G, seq))
    first(seed, lambda e: e["process"]["tgid"] == kid)["process"]["lineage"]["origin"] = "seed"
    assert failed_with(run_seed(seed, seed_src), "con sinh sau seed")


@pytest.mark.parametrize("tag", ["unrel", "nosess"])
def test_unrelated_with_event_fails(seed, seed_src, tag):
    r = roles(seed_src)[0][tag]
    tgid = r.get("grandchild", r.get("root"))
    ev = copy.deepcopy(first(seed, lambda e: e["process"]["tgid"] == roles(seed_src)[0]["tree64"]["root"]))
    ev["process"].update(tgid=tgid, pid=tgid, ppid=1)
    assert failed_with(run_seed(inject(seed, ev), seed_src), f"{tag} (")


def test_bound_near_node_with_event_fails(seed, seed_src):
    near = roles(seed_src)[0]["bound"]["chain16"]
    ev = copy.deepcopy(first(seed, lambda e: e["process"]["tgid"] == roles(seed_src)[0]["bound"]["chain17"]))
    ev["process"].update(tgid=near, pid=near)
    assert failed_with(run_seed(inject(seed, ev), seed_src), "bound ≤ 16")


def test_bound_far_node_with_service_fails(seed, seed_src):
    far = roles(seed_src)[0]["bound"]["chain18"]
    first(seed, lambda e: e["process"]["tgid"] == far)["service_id"] = "svc-test"
    assert failed_with(run_seed(seed, seed_src), "bound cách 18")


def test_bound_not_listed_fails(seed, seed_src):
    s = seeded_of(seed)
    s["incomplete_tasks"] = [t for t in s["incomplete_tasks"] if t["reason"] != "bound"]
    assert failed_with(run_seed(seed, seed_src), "incomplete_tasks (bound")


def test_spawn_tree_seeded_fails(seed, seed_src):
    R = roles(seed_src)[0]["live"]["root"]
    for e in seed:
        if e["event_type"] == "syscall" and e["process"].get("root_tgid") == R:
            e["process"]["lineage"].update(source="seeded", origin="seed")
    assert failed_with(run_seed(seed, seed_src), "live gốc")


def test_not_converged_fails(seed, seed_src):
    seeded_of(seed)["converged"] = False
    assert failed_with(run_seed(seed, seed_src), "hội tụ")


def test_forced_final_fails(seed, seed_src):
    seeded_of(seed)["forced_final"] = True
    assert failed_with(run_seed(seed, seed_src), "forced_final=True")


def test_decisions_not_cleared_fails(seed, seed_src):
    seeded_of(seed)["decisions_cleared"]["after"] = 3
    assert failed_with(run_seed(seed, seed_src), "seed_decisions xóa")


def test_seed_error_fails(seed, seed_src):
    seeded_of(seed)["error"] = "dump"
    assert failed_with(run_seed(seed, seed_src), "seed không lỗi")


def test_missing_seeded_event_fails(seed, seed_src):
    evs = [e for e in seed if e.get("status") != "seeded"]
    for i, e in enumerate(evs):
        e["sequence"] = i
    assert failed_with(run_seed(evs, seed_src), "đúng một agent_health status=seeded")


# ------------------------------------------------------------------ âm: real
def httpd_tgid():
    return next(int(l.split()[1]) for l in _read("real.snap").splitlines() if l.endswith("/bin/httpd"))


def test_httpd_incomplete_fails():
    evs = real_events()
    for e in evs:
        if e["event_type"] == "syscall":
            e["process"]["lineage"]["source"] = "incomplete"
            e["tracking_state"] = "incomplete"
    assert failed_with(run_real(evs), "httpd tgid")


def test_httpd_no_accept_fails():
    evs = [e for e in real_events() if e.get("syscall", {}).get("name") not in ("accept", "accept4")]
    for i, e in enumerate(evs):
        e["sequence"] = i
    evs[-1]["metrics"]["events_emitted"] = len(cs.co.syscalls(evs))
    assert failed_with(run_real(evs), "accept 0")


def test_httpd_not_running_fails():
    snap = "\n".join(l for l in _read("real.snap").splitlines() if not l.endswith("/bin/httpd"))
    assert failed_with(run_real(real_events(), snap), "httpd chạy trước agent")


def test_firmware_daemon_with_event_fails():
    h = httpd_tgid()
    d = next(int(l.split()[1]) for l in _read("real.snap").splitlines()
             if not l.endswith("/bin/httpd") and int(l.split()[2]) != h)
    evs = real_events()
    ev = copy.deepcopy(first(evs, lambda e: True))
    ev["process"].update(tgid=d, pid=d)
    assert failed_with(run_real(inject(evs, ev)), "0 event từ các daemon firmware")


def test_httpd_session_member_excluded():
    """Thành viên session của httpd (wan_surf) bị loại khỏi danh sách chụp: event của nó không
    làm FAIL tiêu chí 0 event (quyết định của người dùng)."""
    h = httpd_tgid()
    members = [int(l.split()[1]) for l in _read("real.snap").splitlines()
               if int(l.split()[2]) == h and not l.endswith("/bin/httpd")]
    assert members
    evs = real_events()
    ev = copy.deepcopy(first(evs, lambda e: True))
    ev["process"].update(tgid=members[0], pid=members[0], ppid=1, root_tgid=h)
    ev["process"]["lineage"].update(source="incomplete", origin="seed", depth=1)
    ev["tracking_state"] = "incomplete"
    c = run_real(inject(evs, ev))
    assert not failed_with(c, "daemon firmware"), c.failed


def test_ringbuf_loss_reported_not_failed():
    evs = real_events()
    evs[-1]["metrics"]["ringbuf_lost"] = 5
    c = run_real(evs)
    assert c.failed == [] and any("CẢNH BÁO" in m for m in c.infos)


# ------------------------------------------------------------------ P5-S2: danh sách cần event
def test_want_ids_from_real_fixture(seed_src):
    """mọi mục `want` đều có event syscall trong fixture thật (lượt PASS) — đúng thứ s11 chờ"""
    want = cs.want_ids(seed_src[1], seed_src[2])
    r, th = roles(seed_src)
    tg = {n for k, n in want if k == "tgid"}
    assert {r["tree64"]["root"], r["tree32"]["grandchild"], r["daemon"]["daemon"],
            r["orphan"]["grandchild"], r["live"]["root"]} <= tg
    assert ("pid", th["tree64"][0]) in want
    st = cs.proc_stat(seed_src[2])
    bound = {p for p in r["bound"].values() if cs.distance(st, p) > cs.SEED_DEPTH}
    assert bound and bound <= tg
    assert not ({r["nosess"]["grandchild"]} | set(r["unrel"].values())) & tg   # ca âm không chờ
    sc = [e for e in seed_src[0] if e.get("event_type") == "syscall"]
    for kind, n in want:
        assert any(e["process"][kind] == n for e in sc), (kind, n)


def test_want_cli(tmp_path, seed_src, capsys):
    (tmp_path / "log").write_text(seed_src[1])
    (tmp_path / "stat").write_text(seed_src[2])
    assert cs.main(["want", "--log", str(tmp_path / "log"), "--procstat", str(tmp_path / "stat")]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines and all(ln.split()[0] in ("tgid", "pid") and ln.split()[1].isdigit() for ln in lines)
