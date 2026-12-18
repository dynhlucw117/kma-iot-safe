#!/usr/bin/env python3
"""Compiler policy (Phase 3–4, docs/04 §6–§8): gói JSON -> file .kpol cho kis_agent.

  policy.py validate POLICY.json --services S.json [--services ...] [--capabilities C.json]
  policy.py compile  POLICY.json --services S.json ... [--capabilities C.json] --out FILE.kpol
  policy.py explain  POLICY.json --services S.json ... [--capabilities C.json]

Agent (C) không parse JSON và không giải quyết xung đột: mọi quyết định ngữ nghĩa nằm ở đây,
dạng hàm thuần (test ở tests/host/test_policy*.py):
  - validate_package: schema (policy.schema.json -> rule.schema.json) + ngữ nghĩa, lỗi mang
    `code` máy đọc được (FR-POL-006, AC-RUL-001/002/003);
  - compile_package: phân tầng (rule `alert` là tầng phát hiện, không nạp vào nhân), gộp
    global_mode vào mode từng entry (enforce ⇔ global=enforce ∧ rule=enforce ∧ capable),
    TIỀN-GIẢI-QUYẾT xung đột cho từng khóa map và từng phạm vi (gốc depth 0 / con cháu
    depth > 0): priority cao nhất, rồi deny ≻ allow, rồi id nhỏ nhất (AC-RUL-006);
  - reference_decide: hàm D brute-force trên danh sách rule (docs/03a §2), làm oracle cho
    test: tra bảng đã compile phải cho đúng kết quả của D.

Trạng thái (Phase 4, docs/03b §2–§4): nhân tính vector st = cờ hành vi của task (bit 0–4) | taint
của đích (bit 16–17). Mỗi (khóa, phạm vi) mang tối đa CANDS ỨNG VIÊN (req, excl, quyết định) xếp
theo hạng docs/04 §6, cắt sau ứng viên đầu tiên không điều kiện trạng thái (ứng viên sau nó không
bao giờ thắng). Nhân lấy ứng viên đầu tiên thỏa (st & req) == req ∧ st & excl == 0 — chính là
winner của D trên các rule khớp.

Miền đối tượng (exec, mmap = memory.executable, listen) dùng một HASH khóa (svc, op, dev, ino).
Rule có path -> khóa theo inode (agent resolve path BÊN TRONG root dịch vụ thành (s_dev, ino));
rule không đích (chỉ điều kiện trạng thái) -> khóa wildcard "*" (dev = ino = 0). Compiler đẩy
ứng viên wildcard vào MỌI entry path của cùng (svc, op), nên nhân tra path, miss thì tra wildcard,
và lần trúng đầu là đủ. Winner của một path chỉ phụ thuộc các rule nêu path đó cùng rule
wildcard, nên một path không resolve được chỉ làm mất entry của chính nó (báo `unresolved`, quy
tắc 23) và nhân rơi về wildcard — vẫn đúng D.

Miền connect (P3-S2): nhân tra LPM_TRIE theo khóa {svc, proto, port, addr/prefix}, TỐI ĐA HAI
lần — (proto, port) rồi (proto, port=0 "any") — và lấy kết quả của lần khớp đầu. Proto chuẩn
hóa về tcp/udp/other. Để hai lần tra đó đúng bằng D, compiler "đẩy xuống" (push-down):
  - trie (svc, P, port p) chỉ được sinh khi có rule cổng p áp cho P (proto P hoặc any), và chứa
    prefix của MỌI rule có chiều ⊇ (P, p) — kể cả rule port any và rule proto any;
  - trie (svc, P, any) chứa prefix của các rule port any áp cho P;
  - ứng viên tại mỗi prefix = các rule cùng trie có CIDR ⊇ prefix.
Khi đó prefix dài nhất chứa địa chỉ trong trie đầu tiên có entry khớp là đủ: mọi rule khớp đều
có prefix trong trie đó, và đều chứa prefix dài nhất (test_policy_net.py so với D brute-force).

Định dạng .kpol 2 (text, một bản ghi mỗi dòng, agent parse chặt):
  kpol 2
  policy <version> <audit|enforce>
  info <total> <kernel> <detection_skipped> <disabled>
  exec|mmap <service_id> <path %-encoded | *> <CANDS gốc> <CANDS con cháu>
  net <service_id> <tcp|udp|other> <port, 0 = any> <a.b.c.d/len> <CANDS gốc> <CANDS con cháu>
  end <số dòng entry> <fnv1a64 hex của mọi byte trước dòng end>
  CANDS = "-" (không rule) hoặc C[,C...] (≤ CANDS ứng viên, đã xếp hạng);
  C = <rule_id>:<deny|allow>:<audit|enforce>:<severity>:<log 0|1>:<req hex>:<excl hex>.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"

KPOL_FORMAT = 2
KERNEL_OPS = {"process.exec": "exec", "memory.executable": "mmap", "network.connect": "net",
              "network.listen": "listen"}
OBJ_DOMAINS = ("exec", "mmap", "listen")
EXEC_MAX = 1024
NET_MAX = 4096
CANDS = 4
PROTOS = ("tcp", "udp", "other")
PATH_MAX = 255
WILDCARD = "*"
SEVERITIES = ("info", "low", "medium", "high", "critical")
FLAG_BITS = {"connected_external": 1 << 0, "wrote_tmp": 1 << 1, "spawned_shell": 1 << 2,
             "bound_listen": 1 << 3, "loaded_tainted": 1 << 4}
TAINT_BITS = {"written_by_service": 1 << 16, "downloaded": 1 << 17}
SUPPORTED_TAINT = frozenset({"written_by_service"})
SUPPORTED_FLAGS = frozenset({"connected_external", "spawned_shell", "bound_listen", "loaded_tainted"})
STATE_CONDITIONS = {"target_taint", "require_flags", "exclude_flags"}
UNSUPPORTED_CONDITIONS = ("path_prefix", "destination_port_range")
UNSUPPORTED_SUBJECT = ("uid", "executable")
OBJ_CONDITIONS = {"path", "path_in", "command_contains"} | STATE_CONDITIONS
NET_CONDITIONS = {"destination_cidr", "destination_port", "protocol", "address_family",
                  "require_flags", "exclude_flags"}
LISTEN_CONDITIONS = {"require_flags", "exclude_flags"}
DOMAIN_CONDITIONS = {"exec": OBJ_CONDITIONS, "mmap": OBJ_CONDITIONS, "net": NET_CONDITIONS,
                     "listen": LISTEN_CONDITIONS}
_PATH_SAFE = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/._+-")


@dataclass(frozen=True)
class PolicyError:
    code: str
    detail: str
    rule_id: int | None = None

    def as_dict(self) -> dict:
        return {"rule_id": self.rule_id, "code": self.code, "detail": self.detail}


@dataclass(frozen=True)
class Dec:
    """Quyết định của một rule (= struct kis_pol_dec)."""
    rule_id: int
    action: str
    mode: str
    severity: str
    log: bool

    def encode(self) -> str:
        return f"{self.rule_id}:{self.action}:{self.mode}:{self.severity}:{int(self.log)}"


@dataclass(frozen=True)
class Cand:
    """Ứng viên (= struct kis_pol_cand): thắng khi (st & req) == req và st & excl == 0."""
    req: int
    excl: int
    dec: Dec

    def encode(self) -> str:
        return f"{self.dec.encode()}:{self.req:x}:{self.excl:x}"


Cands = tuple


def encode_cands(cs: Cands) -> str:
    return ",".join(c.encode() for c in cs) if cs else "-"


def pick(cs: Cands, state: int) -> Dec | None:
    """Đường chọn của nhân: ứng viên đầu tiên thỏa trạng thái."""
    for c in cs:
        if state & c.req == c.req and not state & c.excl:
            return c.dec
    return None


@dataclass
class Compiled:
    version: int
    global_mode: str
    exec: dict[tuple[str, str], tuple[Cands, Cands]] = field(default_factory=dict)
    mmap: dict[tuple[str, str], tuple[Cands, Cands]] = field(default_factory=dict)
    listen: dict[tuple[str, str], tuple[Cands, Cands]] = field(default_factory=dict)
    net: dict[tuple[str, str, int, str], tuple[Cands, Cands]] = field(default_factory=dict)
    total: int = 0
    kernel: int = 0
    detection_skipped: int = 0
    disabled: int = 0

    def obj_entries(self) -> int:
        return sum(len(getattr(self, d)) for d in OBJ_DOMAINS)


class CompileError(Exception):
    def __init__(self, errors: list[PolicyError]):
        super().__init__("; ".join(f"{e.code}: {e.detail}" for e in errors))
        self.errors = errors


def _validator():
    import jsonschema
    from referencing import Registry, Resource

    docs = [json.loads((SCHEMAS / n).read_text()) for n in ("policy.schema.json", "rule.schema.json")]
    reg = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)
    return jsonschema.Draft202012Validator(docs[0], registry=reg)


def capable(op: str, caps: dict) -> bool:
    """capable(O, device) của docs/03a §2: hook LSM có, attach được và đã kích hoạt thật."""
    o = caps.get("operations", {}).get(op, {})
    return o.get("capability") == "lsm" and o.get("trigger_verified") is True


def _scopes(rule: dict) -> tuple[bool, bool]:
    s = rule["subject"]
    return s.get("include_root", True), s["include_descendants"]


def _net(rule: dict):
    """(network IPv4, port 0 = any, tập proto áp dụng) của một rule connect đã hợp lệ."""
    import ipaddress

    c = rule["conditions"]
    net = ipaddress.IPv4Network(c.get("destination_cidr", "0.0.0.0/0"))
    proto = c.get("protocol", "any")
    return net, c.get("destination_port", 0), set(PROTOS) if proto == "any" else {proto}


def _paths(rule: dict) -> list[str]:
    c = rule["conditions"]
    return ([c["path"]] if "path" in c else []) + list(c.get("path_in", []))


def state_masks(rule: dict) -> tuple[int, int]:
    """(req, excl) của rule trên vector trạng thái: taint đích + cờ bắt buộc / cờ cấm."""
    c = rule["conditions"]
    req = sum(TAINT_BITS[t] for t in c.get("target_taint", []))
    req |= sum(FLAG_BITS[f] for f in c.get("require_flags", []))
    return req, sum(FLAG_BITS[f] for f in c.get("exclude_flags", []))


def _state_errors(cond: dict) -> list[str]:
    bad = [f"target_taint={t}" for t in cond.get("target_taint", []) if t not in SUPPORTED_TAINT]
    for k in ("require_flags", "exclude_flags"):
        bad += [f"{k}={f}" for f in cond.get(k, []) if f not in SUPPORTED_FLAGS]
    return bad


def validate_package(pkg: object, services: set[str], caps: dict) -> list[PolicyError]:
    errs = []
    for e in _validator().iter_errors(pkg):
        loc = list(e.absolute_path)
        rid = None
        if len(loc) >= 2 and loc[0] == "rules" and isinstance(pkg, dict):
            try:
                rid = pkg["rules"][loc[1]].get("id")
            except (IndexError, AttributeError, TypeError):
                rid = None
        errs.append(PolicyError("schema", f"{'/'.join(map(str, loc)) or '.'}: {e.message}"[:255], rid))
    if errs:
        return errs
    assert isinstance(pkg, dict)
    seen: set[int] = set()
    for r in pkg["rules"]:
        rid = r["id"]

        def err(code: str, detail: str) -> None:
            errs.append(PolicyError(code, detail, rid))

        if rid in seen:
            err("duplicate_rule_id", f"id {rid} trùng")
        seen.add(rid)
        if not r["enabled"]:
            continue
        op, cond, subj = r["operation"], r["conditions"], r["subject"]
        if subj["service_id"] not in services:
            err("unknown_service", f"service_id {subj['service_id']} không có trong cấu hình dịch vụ")
        if r.get("policy_mode", "blacklist") == "whitelist":
            err("whitelist_unsupported", "whitelist chưa hỗ trợ (docs/10 backlog)")
        if r["action"] == "alert":
            if r["mode"] == "enforce":
                err("not_enforceable", "rule tầng phát hiện (action=alert) không chạy ở enforce")
            continue
        if op not in KERNEL_OPS:
            err("unsupported_operation", f"{op} chưa có hook kiểm soát")
            continue
        dom = KERNEL_OPS[op]
        bad = [k for k in UNSUPPORTED_CONDITIONS if k in cond]
        bad += [f"subject.{k}" for k in UNSUPPORTED_SUBJECT if k in subj]
        bad += sorted(k for k in cond if k not in DOMAIN_CONDITIONS[dom]
                      and k not in UNSUPPORTED_CONDITIONS)
        bad += _state_errors(cond)
        if cond.get("address_family") == "inet6":
            bad.append("address_family=inet6 (IPv6 là backlog)")
        if bad:
            err("unsupported_condition", f"điều kiện chưa hỗ trợ: {', '.join(bad)}")
            continue
        if "command_contains" in cond:
            err("not_enforceable", "command_contains là tầng phát hiện, chỉ dùng với action=alert")
            continue
        both = set(cond.get("require_flags", [])) & set(cond.get("exclude_flags", []))
        if both:
            err("contradictory_state", f"cờ vừa bắt buộc vừa cấm: {', '.join(sorted(both))}")
        if dom == "listen":
            if not cond.get("require_flags"):
                err("missing_target", "network.listen cần require_flags (chỉ khớp theo cờ hành vi)")
        if dom in ("exec", "mmap"):
            paths = _paths(r)
            if not paths and not (cond.get("target_taint") or cond.get("require_flags")):
                err("missing_target", f"{op} cần path/path_in, hoặc target_taint/require_flags "
                    "(rule không đích phải có điều kiện trạng thái dương)")
            for p in paths:
                if not p.startswith("/"):
                    err("relative_path", f"path phải tuyệt đối (nhìn từ root dịch vụ): {p}")
                elif "\0" in p or len(p.encode()) > PATH_MAX:
                    err("relative_path", f"path không hợp lệ: {p!r}")
        if dom == "net":
            import ipaddress

            cidr = cond.get("destination_cidr")
            if cidr is not None:
                try:
                    ipaddress.IPv4Network(cidr)
                except ValueError as e:
                    code = "unsupported_condition" if ":" in cidr else "bad_cidr"
                    err(code, f"destination_cidr {cidr!r}: {e}"[:255])
            if cond.get("destination_port") == 0:
                err("bad_port", "destination_port 0 không hợp lệ (bỏ trường này để khớp mọi cổng)")
        if not any(_scopes(r)):
            err("empty_scope", "include_root và include_descendants cùng false: rule không khớp task nào")
        if r["mode"] == "enforce" and not capable(op, caps):
            err("capability", f"{op} không enforce được trên thiết bị (INV-6)")
    return errs


def _rank(r: dict) -> tuple:
    """Thứ tự ưu tiên docs/04 §6: priority ↓, deny ≻ allow, id ↑."""
    return (-r["priority"], 0 if r["action"] == "deny" else 1, r["id"])


def _dec(r: dict, global_mode: str, caps: dict) -> Dec:
    mode = "enforce" if (global_mode == "enforce" and r["mode"] == "enforce"
                         and capable(r["operation"], caps)) else "audit"
    return Dec(r["id"], r["action"], mode, r["severity"], bool(r["log"]))


def _winner(rules: list[dict], global_mode: str, caps: dict) -> Dec | None:
    return _dec(min(rules, key=_rank), global_mode, caps) if rules else None


def _cands(rules: list[dict], global_mode: str, caps: dict) -> Cands:
    """Ứng viên theo hạng, cắt sau ứng viên không điều kiện trạng thái (luôn thỏa)."""
    out = []
    for r in sorted(rules, key=_rank):
        req, excl = state_masks(r)
        out.append(Cand(req, excl, _dec(r, global_mode, caps)))
        if not req and not excl:
            break
    return tuple(out)


def _scoped(rules: list[dict], gm: str, caps: dict) -> tuple[Cands, Cands]:
    return (_cands([r for r in rules if _scopes(r)[0]], gm, caps),
            _cands([r for r in rules if _scopes(r)[1]], gm, caps))


def kernel_rules(pkg: dict) -> list[dict]:
    return [r for r in pkg["rules"] if r["enabled"] and r["action"] != "alert"]


def compile_package(pkg: dict, services: set[str], caps: dict) -> Compiled:
    errs = validate_package(pkg, services, caps)
    if errs:
        raise CompileError(errs)
    gm = pkg.get("global_mode", "audit")
    c = Compiled(pkg["policy_version"], gm, total=len(pkg["rules"]))
    c.disabled = sum(1 for r in pkg["rules"] if not r["enabled"])
    c.detection_skipped = sum(1 for r in pkg["rules"] if r["enabled"] and r["action"] == "alert")
    krules = kernel_rules(pkg)
    c.kernel = len(krules)
    for dom in OBJ_DOMAINS:
        _compile_obj(getattr(c, dom), [r for r in krules if KERNEL_OPS[r["operation"]] == dom],
                     gm, caps)
    _compile_net(c, [r for r in krules if KERNEL_OPS[r["operation"]] == "net"], gm, caps)
    errs = [PolicyError("too_many_state_candidates",
                        f"{dom} {' '.join(map(str, key))}: {max(map(len, v))} ứng viên (≤ {CANDS})")
            for dom in OBJ_DOMAINS + ("net",) for key, v in getattr(c, dom).items()
            if max(map(len, v)) > CANDS]
    if errs:
        raise CompileError(errs)
    if c.obj_entries() > EXEC_MAX or len(c.net) > NET_MAX:
        raise CompileError([PolicyError("too_many_entries",
                                        f"{c.obj_entries()} entry exec/mmap (≤ {EXEC_MAX}), "
                                        f"{len(c.net)} entry net (≤ {NET_MAX})")])
    return c


def _compile_obj(table: dict, rules: list[dict], gm: str, caps: dict) -> None:
    """Khóa (svc, path) và (svc, "*"); entry path chứa cả rule wildcard (đẩy xuống)."""
    by_key: dict[tuple[str, str], list[dict]] = {}
    for r in rules:
        for p in _paths(r) or [WILDCARD]:
            by_key.setdefault((r["subject"]["service_id"], p), []).append(r)
    for (svc, p) in sorted(by_key):
        rs = by_key[(svc, p)]
        if p != WILDCARD:
            rs = rs + by_key.get((svc, WILDCARD), [])
        table[(svc, p)] = _scoped(rs, gm, caps)


def _compile_net(c: Compiled, rules: list[dict], gm: str, caps: dict) -> None:
    """Push-down (docstring đầu file): trie (svc, P, p) cho mỗi cổng p có rule áp cho P, trie
    (svc, P, any); mỗi prefix mang ứng viên của các rule cùng trie có CIDR ⊇ prefix."""
    by_svc: dict[str, list] = {}
    for r in rules:
        by_svc.setdefault(r["subject"]["service_id"], []).append((r, *_net(r)))
    for svc, rs in by_svc.items():
        for proto in PROTOS:
            mine = [x for x in rs if proto in x[3]]
            for port in sorted({x[2] for x in mine}):
                trie = [x for x in mine if x[2] in (0, port)]
                for net in {x[1] for x in trie}:
                    cover = [x[0] for x in trie if net.subnet_of(x[1])]
                    c.net[(svc, proto, port, str(net))] = _scoped(cover, gm, caps)


def reference_decide(pkg: dict, caps: dict, service_id: str, depth: int, op: str,
                     target, state: int = 0) -> Dec | None:
    """D(S, O, T, P) brute-force (docs/03a §2): duyệt mọi rule, không tiền-giải-quyết. state =
    cờ hành vi của S | taint của T (bit như FLAG_BITS/TAINT_BITS)."""
    gm = pkg.get("global_mode", "audit")
    match = []
    for r in kernel_rules(pkg):
        root, desc = _scopes(r)
        if r["subject"]["service_id"] != service_id or r["operation"] != op:
            continue
        if not (root if depth == 0 else desc):
            continue
        req, excl = state_masks(r)
        if state & req != req or state & excl:
            continue
        if KERNEL_OPS[op] in OBJ_DOMAINS and (not _paths(r) or target in _paths(r)):
            match.append(r)
        if op == "network.connect":
            import ipaddress

            proto, port, addr = target
            net, rport, protos = _net(r)
            if proto in protos and rport in (0, port) and ipaddress.IPv4Address(addr) in net:
                match.append(r)
    return _winner(match, gm, caps)


def lookup(c: Compiled, service_id: str, depth: int, op: str, target, state: int = 0) -> Dec | None:
    """Mô phỏng đường tra của nhân trên bảng đã compile: khóa (path, rồi wildcard / LPM hai lần),
    chọn phạm vi theo depth, rồi ứng viên đầu tiên thỏa trạng thái."""
    dom = KERNEL_OPS.get(op)
    scope = 0 if depth == 0 else 1
    if dom in OBJ_DOMAINS:
        t = getattr(c, dom)
        e = t.get((service_id, target)) or t.get((service_id, WILDCARD))
        return None if e is None else pick(e[scope], state)
    if dom == "net":
        import ipaddress

        proto, port, addr = target
        a = ipaddress.IPv4Address(addr)
        for p in (port, 0):
            best = None
            for (svc, pr, po, net), v in c.net.items():
                n = ipaddress.IPv4Network(net)
                if svc == service_id and pr == proto and po == p and a in n \
                        and (best is None or n.prefixlen > best[0].prefixlen):
                    best = (n, v)
            if best:
                return pick(best[1][scope], state)
        return None
    return None


def fnv1a64(data: bytes) -> int:
    h = 0xcbf29ce484222325
    for b in data:
        h = ((h ^ b) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return h


def encode_path(p: str) -> str:
    """'*' không thuộc tập an toàn nên path thật không bao giờ mã hoá thành "*" (wildcard)."""
    if p == WILDCARD:
        return WILDCARD
    return "".join(chr(b) if b in _PATH_SAFE else f"%{b:02X}" for b in p.encode())


def serialize(c: Compiled) -> str:
    lines = [f"kpol {KPOL_FORMAT}", f"policy {c.version} {c.global_mode}",
             f"info {c.total} {c.kernel} {c.detection_skipped} {c.disabled}"]
    for dom in OBJ_DOMAINS:
        for (svc, path), (root, desc) in sorted(getattr(c, dom).items()):
            lines.append(f"{dom} {svc} {encode_path(path)} {encode_cands(root)} {encode_cands(desc)}")
    for (svc, proto, port, net), (root, desc) in sorted(c.net.items()):
        lines.append(f"net {svc} {proto} {port} {net} {encode_cands(root)} {encode_cands(desc)}")
    body = "".join(ln + "\n" for ln in lines)
    return body + f"end {c.obj_entries() + len(c.net)} {fnv1a64(body.encode()):016x}\n"


def load_services(files: list[str]) -> set[str]:
    ids: set[str] = set()
    for f in files:
        doc = json.loads(Path(f).read_text())
        ids |= {s["service_id"] for s in doc["services"]}
    return ids


def default_caps() -> Path:
    found = sorted(ROOT.glob("target/*/capabilities.json"))
    if len(found) != 1:
        raise SystemExit(f"policy: cần --capabilities (tìm thấy {len(found)} target/*/capabilities.json)")
    return found[0]


def report(c: Compiled | None, errs: list[PolicyError]) -> dict:
    out: dict = {"valid": not errs, "errors": [e.as_dict() for e in errs]}
    if c:
        out.update(policy_version=c.version, global_mode=c.global_mode,
                   rules={"total": c.total, "kernel": c.kernel,
                          "detection_skipped": c.detection_skipped, "disabled": c.disabled},
                   entries={**{d: len(getattr(c, d)) for d in OBJ_DOMAINS}, "net": len(c.net)})
    return out


def _state_names(mask: int) -> list[str]:
    return [n for n, b in {**FLAG_BITS, **TAINT_BITS}.items() if mask & b]


def _explain_cands(cs: Cands) -> str:
    if not cs:
        return "-"
    out = []
    for x in cs:
        cond = []
        if x.req:
            cond.append("+" + "+".join(_state_names(x.req)))
        if x.excl:
            cond.append("!" + "!".join(_state_names(x.excl)))
        out.append(f"rule {x.dec.rule_id} {x.dec.action} {x.dec.mode} {x.dec.severity}"
                   + (f" [{' '.join(cond)}]" if cond else ""))
    return " | ".join(out)


def explain(c: Compiled) -> str:
    out = [f"policy {c.version} global_mode={c.global_mode}"]
    for dom in OBJ_DOMAINS:
        for (svc, path), decs in sorted(getattr(c, dom).items()):
            for scope, cs in zip(("root", "desc"), decs):
                out.append(f"  {dom} {svc} {path} [{scope}] -> {_explain_cands(cs)}")
    for (svc, proto, port, net), decs in sorted(c.net.items()):
        for scope, cs in zip(("root", "desc"), decs):
            out.append(f"  net {svc} {proto}:{port or 'any'} {net} [{scope}] -> {_explain_cands(cs)}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["validate", "compile", "explain"])
    ap.add_argument("policy")
    ap.add_argument("--services", action="append", required=True)
    ap.add_argument("--capabilities")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    if a.cmd == "compile" and not a.out:
        ap.error("compile cần --out")
    caps = json.loads(Path(a.capabilities or default_caps()).read_text())
    services = load_services(a.services)
    try:
        pkg = json.loads(Path(a.policy).read_text())
    except (OSError, json.JSONDecodeError) as e:
        print(json.dumps(report(None, [PolicyError("json", str(e)[:255])]), ensure_ascii=False))
        return 1
    try:
        c = compile_package(pkg, services, caps)
    except CompileError as e:
        print(json.dumps(report(None, e.errors), ensure_ascii=False))
        return 1
    if a.cmd == "compile":
        tmp = a.out + ".tmp"
        Path(tmp).write_text(serialize(c))
        os.replace(tmp, a.out)
    if a.cmd == "explain":
        print(explain(c))
    else:
        print(json.dumps(report(c, []), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
