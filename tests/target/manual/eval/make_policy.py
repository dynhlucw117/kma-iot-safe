#!/usr/bin/env python3
"""Sinh chính sách dùng cho bộ đo đánh giá (mục 4.3.2, 4.3.3).

  make_policy.py --set combined|flags|taint --mode audit|enforce --version N --out FILE.json

Bộ luật giữ đúng các luật đã dùng ở 4.2.2 (4201, 4202: theo cờ spawned_shell) và 4.2.3 (4003,
4004: theo dấu written_by_service), chỉ đổi chế độ:
  flags     4201, 4202
  taint     4003, 4004
  combined  cả bốn luật (cấu hình triển khai thực tế)
  tuned     combined + ALLOW 4901 cho httpd thực thi /bin/cfm (trình lưu cấu hình, ELF riêng),
            priority 600 > 500 nên thắng 4201. Bỏ phát-hiện-sai khi thao tác quản trị gọi cfm
            (7/8 ca quản trị chỉ dính cfm) mà KHÔNG nới cho busybox, nên 4201 vẫn bắt được
            wget/telnet của kẻ tấn công. Khuyến nghị dùng bộ này.
  tuned-bb  tuned + ALLOW 4902 cho /bin/busybox (exclude_flags=[loaded_tainted]). Chỉ cần nếu
            muốn hết phát-hiện-sai ở ca sao lưu cấu hình (M07 gọi mv/cat/rm/grep). ĐÁNH ĐỔI:
            busybox là một ELF đa-applet, allow nó = allow MỌI applet (kể cả wget/telnet/chmod/
            cp/ln) ở tầng exec, nên 4201 không còn bắt các applet này; phát hiện tấn công khi đó
            dựa vào 4202 (connect) và 4003/4004 (taint).
Ở chế độ audit mọi luật ghi would_deny mà không chặn; enforce thì chặn thật.

LƯU Ý busybox (AGENTS.md §24): /bin/mv,/bin/cat,/bin/rm,/bin/grep là symlink tới /bin/busybox.
Agent TỪ CHỐI rule path trỏ vào symlink (lỗi target_is_symlink: "rule phải nêu file thật"), nên
không thể allow riêng từng applet theo đường dẫn — chỉ có thể allow cả /bin/busybox (file thật).
Engine khớp exec theo (dev,inode); /usr/bin/wget, /usr/bin/telnet cũng là symlink cùng inode
busybox, nên allow /bin/busybox đồng nghĩa allow chúng. /bin/cfm là ELF riêng (inode khác) nên
4901 tách bạch, an toàn. exclude_flags=[loaded_tainted] ở 4902: khi tiến trình đã nạp tệp taint
thì bỏ miễn trừ, trả về deny 4201. Đây là giới hạn busybox §24 nêu; báo cáo ghi rõ như một phát hiện.
"""
import argparse
import json

SUBJECT = {"service_id": "httpd", "include_descendants": True}

RULES = {
    4201: {"action": "deny", "name": "Deny exec by shell spawned in httpd lineage", "operation": "process.exec",
           "conditions": {"require_flags": ["spawned_shell"]}, "severity": "high", "priority": 500},
    4202: {"action": "deny", "name": "Deny connect by shell spawned in httpd lineage", "operation": "network.connect",
           "conditions": {"require_flags": ["spawned_shell"]}, "severity": "high", "priority": 500},
    4003: {"action": "deny", "name": "Deny exec of service-written file", "operation": "process.exec",
           "conditions": {"target_taint": ["written_by_service"]}, "severity": "critical", "priority": 300},
    4004: {"action": "deny", "name": "Deny executable mapping of service-written file", "operation": "memory.executable",
           "conditions": {"target_taint": ["written_by_service"]}, "severity": "critical", "priority": 300},
    # --- luật ALLOW: miễn trừ thao tác quản trị hợp lệ, priority > 4201/4202 ---
    # 4901 trỏ file thật /bin/cfm (được agent chấp nhận). 4902 phải trỏ /bin/busybox (file thật),
    # KHÔNG trỏ symlink applet (agent từ chối target_is_symlink).
    4901: {"action": "allow", "name": "Allow httpd admin exec of config manager cfm", "operation": "process.exec",
           "conditions": {"path_in": ["/bin/cfm"]}, "severity": "info", "priority": 600},
    4902: {"action": "allow", "name": "Allow httpd admin exec of busybox multiplexer", "operation": "process.exec",
           "conditions": {"path_in": ["/bin/busybox"], "exclude_flags": ["loaded_tainted"]},
           "severity": "info", "priority": 600},
}
SETS = {
    "flags": [4201, 4202],
    "taint": [4003, 4004],
    "combined": [4201, 4202, 4003, 4004],
    "tuned": [4901, 4201, 4202, 4003, 4004],
    "tuned-bb": [4901, 4902, 4201, 4202, 4003, 4004],
}


def build(set_name: str, mode: str, version: int) -> dict:
    rules = []
    for rid in SETS[set_name]:
        r = RULES[rid]
        rules.append({"id": rid, "version": 1, "name": r["name"], "enabled": True, "mode": mode,
                      "subject": dict(SUBJECT), "operation": r["operation"],
                      "conditions": r["conditions"], "action": r["action"], "log": True,
                      "severity": r["severity"], "priority": r["priority"]})
    return {"policy_version": version, "global_mode": mode,
            "description": f"Chính sách đánh giá (4.3.2/4.3.3): bộ {set_name}, chế độ {mode}.",
            "rules": rules}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", choices=sorted(SETS), default="combined")
    ap.add_argument("--mode", choices=["audit", "enforce"], required=True)
    ap.add_argument("--version", type=int, default=100)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(build(a.set, a.mode, a.version), f, ensure_ascii=False, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
