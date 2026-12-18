"""Phase 2 S1: bộ kiểm lineage (tests/target/lineage/check_lineage.py).

Dương: output thật của `kis_agent observe --service` trên 6.6.86-ac15-lsm (fixtures/lineage/,
từ tests/target/s10-p2-lineage.sh) qua mọi ca. Âm: mỗi sai lệch — depth/gốc/service sai, event
rò ngoài lineage, mất ancestors, bị đổi gốc khi exec lại binary dịch vụ, ca âm có event, bộ
đếm lineage sai, dịch vụ không resolve mà báo resolved — phải FAIL, không chỉnh test cho khớp."""
import copy
import importlib.util
import json
import sys

import pytest

from conftest import FIXTURES, ROOT

sys.path.insert(0, str(ROOT / "tests" / "target" / "observer"))
_spec = importlib.util.spec_from_file_location(
    "check_lineage", ROOT / "tests" / "target" / "lineage" / "check_lineage.py")
cl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cl)

LIN = FIXTURES / "lineage"
SVC64 = "/root/kma-iot-safe-test/kis_svc_test64"   # svc64 trên rootfs ext2 (254:0)


def events(case):
    return [json.loads(line) for line in (LIN / f"{case}.jsonl").read_text().splitlines()]


def log(case):
    return (LIN / f"{case}.err").read_text()


def text(evs):
    return "\n".join(json.dumps(e, ensure_ascii=False) for e in evs) + "\n"


def run(case, evs, tree_log=None):
    return cl.check(case, text(evs), log(case) if tree_log is None else tree_log,
                    SVC64 if case == "keep" else "")


def pids(case):
    return {k: v[0] for k, v in cl.tree_pids(log(case)).items()}


def syscalls(evs):
    return [e for e in evs if e["event_type"] == "syscall"]


# ------------------------------------------------------------------ dương
@pytest.mark.parametrize("case", ["tree64", "tree32", "keep", "neg-copy", "neg-root", "unresolved"])
def test_real_fixture_passes(case):
    c = run(case, events(case))
    assert c.failed == [], c.failed


def test_tree_log_parsed():
    p = cl.tree_pids(log("tree64"))
    assert set(p) == {"root", "child", "grandchild"}
    assert p["child"][1] == p["root"][0] and p["grandchild"][1] == p["child"][0]


# ------------------------------------------------------------------ âm
def mutate_first(evs, pred, fn):
    e = next(e for e in evs if pred(e))
    fn(e)
    return evs


def failed_with(c, needle):
    return any(needle in m for m in c.failed)


def test_wrong_depth_fails():
    evs = events("tree64")
    g = pids("tree64")["grandchild"]
    mutate_first(evs, lambda e: e["event_type"] == "syscall" and e["process"]["tgid"] == g,
                 lambda e: e["process"]["lineage"].update(depth=1))
    assert failed_with(run("tree64", evs), "depth=2")


def test_source_not_live_fails():
    """P2-S2: task sinh sau agent phải mang source=live (không phải seeded)."""
    evs = events("tree64")
    mutate_first(evs, lambda e: e["event_type"] == "syscall",
                 lambda e: e["process"]["lineage"].update(source="seeded"))
    assert failed_with(run("tree64", evs), "source=live")


def test_tracking_state_source_mismatch_fails():
    evs = events("tree32")
    mutate_first(evs, lambda e: e["event_type"] == "syscall",
                 lambda e: e.update(tracking_state="incomplete"))
    assert failed_with(run("tree32", evs), "khi và chỉ khi lineage.source=incomplete")


def test_wrong_root_tgid_fails():
    evs = events("tree64")
    mutate_first(evs, lambda e: e["event_type"] == "syscall" and e["process"]["lineage"]["depth"] == 1,
                 lambda e: e["process"].update(root_tgid=1))
    assert failed_with(run("tree64", evs), "root_tgid")


def test_event_outside_lineage_is_leak():
    evs = events("tree64")
    mutate_first(evs, lambda e: e["event_type"] == "syscall",
                 lambda e: e.update(service_id=None, tracking_state="unprotected"))
    assert failed_with(run("tree64", evs), "rò tgid")


def test_unregistered_service_id_is_leak():
    evs = events("tree32")
    mutate_first(evs, lambda e: e["event_type"] == "syscall", lambda e: e.update(service_id="httpd"))
    assert failed_with(run("tree32", evs), "rò tgid")


def test_missing_ancestors_fails():
    evs = events("tree64")
    mutate_first(evs, lambda e: e.get("operation") == "process.exec",
                 lambda e: e["process"].update(ancestors=[]))
    assert failed_with(run("tree64", evs), "ancestors")


def test_identity_lost_after_exec_fails():
    """AC-SVC-002: sau exec, cháu mang root_start_ns khác (instance khác) -> FAIL."""
    evs = events("tree64")
    g = pids("tree64")["grandchild"]
    after = [e for e in syscalls(evs) if e["process"]["tgid"] == g and e["process"]["comm"] == "true"]
    after[-1]["process"]["lineage"]["root_start_ns"] += 1
    assert failed_with(run("tree64", evs), "root_start_ns")


def test_tree_log_missing_generation_fails():
    lines = [l for l in log("tree64").splitlines() if "grandchild" not in l]
    assert failed_with(run("tree64", events("tree64"), "\n".join(lines)), "3 đời")


def test_tree32_depth3_exec_wrong_nr_fails():
    evs = events("tree32")
    mutate_first(evs, lambda e: e.get("operation") == "process.exec"
                 and (e.get("target") or {}).get("path") == "/bin/true",
                 lambda e: e["process"]["lineage"].update(depth=2))
    assert failed_with(run("tree32", evs), "depth 3")


def test_keep_rerooted_fails():
    """Quyết định P2: exec lại binary dịch vụ trong lineage KHÔNG được đổi gốc."""
    evs = events("keep")
    g = pids("keep")["grandchild"]
    ex = next(e for e in syscalls(evs) if e["process"]["tgid"] == g and e.get("operation") == "process.exec"
              and e["target"]["path"] == SVC64)
    for e in syscalls(evs):
        if e["process"]["tgid"] == g and e["sequence"] > ex["sequence"]:
            e["process"]["root_tgid"] = g
            e["process"]["lineage"].update(depth=0, origin="exec")
    assert failed_with(run("keep", evs), "không đổi gốc")


def test_keep_metric_zero_fails():
    evs = events("keep")
    evs[-1]["metrics"]["lineage_exec_keep"] = 0
    assert failed_with(run("keep", evs), "lineage_exec_keep")


@pytest.mark.parametrize("case", ["neg-copy", "neg-root"])
def test_negative_with_event_fails(case):
    evs = events(case)
    leak = copy.deepcopy(next(e for e in events("tree64") if e["event_type"] == "syscall"))
    leak["sequence"] = evs[-1]["sequence"]
    evs[-1]["sequence"] += 1
    evs[-1]["metrics"]["events_emitted"] = 1
    evs.insert(-1, leak)
    assert failed_with(run(case, evs), "0 event syscall")


def test_neg_root_without_mismatch_metric_fails():
    evs = events("neg-root")
    evs[-1]["metrics"]["lineage_root_mismatch"] = 0
    assert failed_with(run("neg-root", evs), "root_mismatch")


def test_create_fail_nonzero_fails():
    evs = events("tree32")
    evs[-1]["metrics"]["lineage_create_fail"] = 1
    assert failed_with(run("tree32", evs), "lineage_create_fail")


def test_two_roots_fails():
    evs = events("tree64")
    evs[-1]["metrics"]["lineage_exec_root"] = 2
    assert failed_with(run("tree64", evs), "lineage_exec_root")


def test_unresolved_reported_resolved_fails():
    evs = events("unresolved")
    evs[0]["services"][0].update(resolved=True)
    assert failed_with(run("unresolved", evs), "resolved=false")


def test_unresolved_must_not_start():
    evs = events("unresolved") + [dict(events("tree64")[0], sequence=1)]
    assert failed_with(run("unresolved", evs), "đúng một event")


# ------------------------------------------------------------------ P2-S3: khóa {tgid, start_ns}
def test_root_start_ns_differs_from_root_label_fails():
    evs = events("tree64")
    root = pids("tree64")["root"]
    for e in syscalls(evs):
        if e["process"]["tgid"] == root:
            e["process"]["start_ns"] += 10_000_000
    assert any("start_ns = root_start_ns" in m for m in run("tree64", evs).failed)


def test_two_start_ns_for_one_tgid_fails():
    evs = events("tree64")
    child = pids("tree64")["child"]
    e = next(e for e in syscalls(evs) if e["process"]["tgid"] == child)
    e["process"]["start_ns"] += 10_000_000
    assert any("đúng một start_ns" in m for m in run("tree64", evs).failed)
