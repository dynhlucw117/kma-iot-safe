"""Định dạng log bước của script test/demo (dùng chung: tests/target/policy/check_policy.py,
scripts/py/report.py). Mỗi bước: "step NAME", output của helper, "rc NAME <exit code>"."""
from __future__ import annotations

import re

CONN_RE = re.compile(r"^connect (\S+) (\S+) (\d+) pid=(\d+) ret=(-?\d+) errno=(\d+)", re.M)
MMAP_RE = re.compile(r"^mmap ([xr]) (\S+) pid=(\d+) ret=(-?\d+) errno=(\d+)", re.M)
LISTEN_RE = re.compile(r"^listen (\S+) (\d+) pid=(\d+) ret=(-?\d+) errno=(\d+)", re.M)


def parse_steps(text: str) -> dict[str, dict]:
    """"step NAME" ... "rc NAME N" -> {NAME: {pid, rc, exec_errno, conn, text}}.

    PID của tiến trình thao tác: dòng "connect … pid=N" (bước connect); nếu không có thì dòng
    "helper abi=… pid=N" cuối (exec giữ PID); nếu không có nữa thì "tree|seed … grandchild pid=N"
    hoặc "seq child pid=N" (exec bị chặn nên image đích không chạy). exec_errno lấy từ "execv …:
    errno=E"; nếu không có mà output có "Operation not permitted" (strerror(EPERM) do shell
    firmware in) thì 1; còn lại 0. pids[op]: PID theo loại thao tác của bước (exec/connect/mmap/
    listen), vì một bước seq có thể gồm nhiều tiến trình."""
    out: dict[str, dict] = {}
    for m in re.finditer(r"^step (\S+)\n(.*?)^rc \1 (\d+)$", text, re.M | re.S):
        body = m.group(2)
        conn = CONN_RE.findall(body)
        helper = re.findall(r"^helper abi=\S+ pid=(\d+)", body, re.M)
        gc = re.findall(r"^(?:(?:tree|seed \S+) grandchild|seq child) pid=(\d+)", body, re.M)
        ee = re.findall(r"execv \S+: errno=(\d+)", body)
        mm = MMAP_RE.findall(body)
        ls = LISTEN_RE.findall(body)
        epid = int(helper[-1]) if helper else int(gc[-1]) if gc else None
        pid = int(conn[-1][3]) if conn else epid
        out[m.group(1)] = {
            "pid": pid, "rc": int(m.group(3)), "text": body,
            "pids": {"exec": epid, "connect": int(conn[-1][3]) if conn else None,
                     "mmap": int(mm[-1][2]) if mm else None,
                     "listen": int(ls[-1][2]) if ls else None},
            "mmap": None if not mm else {"prot": mm[-1][0], "ret": int(mm[-1][3]),
                                         "errno": int(mm[-1][4])},
            "listen": None if not ls else {"ret": int(ls[-1][3]), "errno": int(ls[-1][4])},
            "exec_errno": int(ee[-1]) if ee else 1 if "Operation not permitted" in body else 0,
            "conn": None if not conn else {"proto": conn[-1][0], "addr": conn[-1][1],
                                           "port": int(conn[-1][2]), "ret": int(conn[-1][4]),
                                           "errno": int(conn[-1][5])}}
    return out
