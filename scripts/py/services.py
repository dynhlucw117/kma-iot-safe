#!/usr/bin/env python3
"""Cấu hình dịch vụ được bảo vệ (Phase 2, FR-SVC-001, schemas/services.schema.json).

  services.py validate FILE        # exit 1 nếu không hợp lệ (lỗi ra stderr)
  services.py args FILE            # in tham số kis_agent: --service ID=EXE@ROOT ...

Agent (C) không parse JSON: file cấu hình được validate ở host rồi đổi thành tham số
`--service ID=EXE@ROOT` (một tham số mỗi dịch vụ). Ngoài schema còn kiểm ngữ nghĩa:
service_id không trùng; cặp (exe, root) không trùng — cùng một executable identity không
được gán cho hai service ID (agent không biết chọn service nào khi task exec nó).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "schemas" / "services.schema.json"


def validate(doc: object) -> list[str]:
    import jsonschema

    v = jsonschema.Draft202012Validator(json.loads(SCHEMA.read_text()))
    errs = [f"{'/'.join(str(p) for p in e.absolute_path) or '.'}: {e.message}"
            for e in v.iter_errors(doc)]
    if errs:
        return errs
    seen_id: set[str] = set()
    seen_exe: dict[tuple[str, str], str] = {}
    for s in doc["services"]:  # type: ignore[index]
        sid, key = s["service_id"], (s["exe"], s["root"].rstrip("/") or "/")
        if sid in seen_id:
            errs.append(f"service_id trùng: {sid}")
        seen_id.add(sid)
        if key in seen_exe:
            errs.append(f"{sid}: exe {key[0]} trong root {key[1]} đã gán cho {seen_exe[key]}")
        seen_exe.setdefault(key, sid)
    return errs


def agent_args(doc: dict) -> list[str]:
    out = []
    for s in doc["services"]:
        out += ["--service", f"{s['service_id']}={s['exe']}@{s['root']}"]
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["validate", "args"])
    ap.add_argument("file")
    a = ap.parse_args(argv)
    try:
        doc = json.loads(Path(a.file).read_text())
    except (OSError, json.JSONDecodeError) as e:
        print(f"services: {a.file}: {e}", file=sys.stderr)
        return 1
    errs = validate(doc)
    for e in errs:
        print(f"services: {e}", file=sys.stderr)
    if errs:
        return 1
    if a.cmd == "args":
        print(" ".join(agent_args(doc)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
