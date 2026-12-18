#!/usr/bin/env python3
"""Máy nghe cho một ca tấn công (mục 4.3.2): ghi nhận mục tiêu tấn công có đạt hay không.

  listener.py --bind IP --port P --secs S --out RESULT.json [--probe]

Nghe trong S giây. Ghi JSON: connected (có kết nối tới), bytes (số byte nhận), shell_ok (với
--probe: gửi một lệnh echo có mã ngẫu nhiên, đúng mã quay lại nghĩa là có shell điều khiển được).
Chỉ dùng trong mạng thử nghiệm của đồ án.
"""
import argparse
import json
import secrets
import socket
import time


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--secs", type=float, default=20)
    ap.add_argument("--out", required=True)
    ap.add_argument("--probe", action="store_true")
    a = ap.parse_args()
    res = {"connected": False, "peer": None, "bytes": 0, "shell_ok": False}
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((a.bind, a.port))
    srv.listen(4)
    end = time.monotonic() + a.secs
    try:
        while time.monotonic() < end:
            srv.settimeout(max(0.1, end - time.monotonic()))
            try:
                conn, peer = srv.accept()
            except socket.timeout:
                break
            res["connected"], res["peer"] = True, f"{peer[0]}:{peer[1]}"
            conn.settimeout(1.0)
            token = secrets.token_hex(4)
            if a.probe:
                try:
                    conn.sendall(f"echo KIS{token}\n".encode())
                except OSError:
                    pass
            buf = b""
            while time.monotonic() < end:
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    if a.probe and f"KIS{token}".encode() in buf:
                        break
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
            res["bytes"] += len(buf)
            if a.probe and f"KIS{token}".encode() in buf:
                res["shell_ok"] = True
                try:
                    conn.sendall(b"exit\n")
                except OSError:
                    pass
            conn.close()
            if res["shell_ok"] or (not a.probe and res["bytes"] > 0):
                break
    finally:
        srv.close()
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(res, f)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
