# Bộ đo đánh giá cho mục 4.3.2 và 4.3.3

Thư mục này đặt tại `tests/target/manual/eval/` trong repo. Giống `bench-getppid.sh`, các script ở
đây chạy tay, nằm ngoài cổng kiểm `scripts/test.sh`, chỉ đi qua `scripts/guest.sh` và ghi kết quả
vào `build/evidence/eval/`.

| Script | Mục báo cáo | Đo gì |
|---|---|---|
| `run-detection.sh` | 4.3.2 | Phát hiện đúng/sai trên tập ca tấn công và ca sử dụng bình thường |
| `bench-httpd.sh` | 4.3.3 | Độ trễ yêu cầu httpd ở 4 cấu hình C0–C3, số yêu cầu mỗi giây |
| `bench-events.sh` | 4.3.3 | Tốc độ agent ghi sự kiện và tỷ lệ mất bản ghi theo mức tải |
| `score_detection.py`, `perf_report.py` | | Tổng hợp số liệu thành `report.md` và `*.csv` (tự chạy ở cuối mỗi script) |

## 1. Chuẩn bị

1. Build và deploy như bình thường: `scripts/build-bpf.sh && scripts/build-agent.sh && scripts/deploy-agent.sh`.
2. Dừng agent đang chạy nếu có: `scripts/stop-agent.sh`. Các script tự khởi động agent với chính
   sách riêng và tự dừng khi xong.
3. Sao chép `eval.env.example` thành `eval.env` rồi sửa:
   - `ATK_IP`, `LPORT`, `HPORT`: máy tấn công như ở 4.2.2 và 4.2.3 (192.168.100.1, cổng 4444, 8080).
   - `EVIL_DIR`: thư mục chứa tệp `evil` đã dùng ở 4.2.3.
   - `POC_CMD`: lệnh chạy PoC CVE-2023-38823, trong đó `{CMD}` là chỗ thay chuỗi lệnh của từng ca.
     Nếu PoC đang ghi cứng lệnh `system()`, sửa để nhận lệnh qua tham số (ví dụ `--cmd`). Chỉ thay
     chuỗi lệnh, không đổi phần khai thác.
   - `CALLBACK_CONTAINER` (tùy chọn): tên container EMUX (ví dụ `emux-docker`). Khi đặt, `listener.py`
     và `http.server` chạy **bên trong container** qua `docker exec`, bind `192.168.100.1` (địa chỉ
     `tap0` của container — nơi thiết bị gọi ngược về); kết quả máy nghe được `docker cp` về
     `build/evidence/eval/.../listen/`. Dùng khi chạy bộ đo từ WSL host (không sở hữu `192.168.100.1`).
     Bỏ trống để giữ cách cũ (dịch vụ chạy trên host). docker chỉ dùng cho `listener.py`/`http.server`/
     `cp` và dọn `/tmp/kis-*` trong container, không đụng QEMU/firmware.
4. Ca sử dụng bình thường: `benign-cases.tsv` đã có sẵn các trang GET và các thao tác `manual`
   (script dừng chờ bạn thao tác trên trình duyệt). Có thể thêm dòng `curl` lấy từ DevTools
   (chuột phải yêu cầu → Copy as cURL, bỏ chữ `curl` đầu dòng).

## 2. Thứ tự chạy

```bash
E=tests/target/manual/eval

# 4.3.2 — lượt audit: đo phát hiện, không chặn. Lượt này cũng kiểm tra từng ca tấn công có thật sự
# đạt mục tiêu (dữ liệu tới máy nghe, có shell). Ca nào không đạt ở audit là ca hỏng (payload bị
# cắt, firmware thiếu công cụ): sửa hoặc thêm # trước dòng đó trong attack-cases.tsv rồi chạy lại.
$E/run-detection.sh --mode audit --reps 5 --manual-reps 1 --idle-min 30

# 4.3.2 — lượt enforce: đo chặn thật và chức năng web còn hoạt động
$E/run-detection.sh --mode enforce --reps 5 --manual-reps 1

# (tùy chọn) đánh giá riêng nhóm luật dấu nguồn gốc như 4.2.3
$E/run-detection.sh --mode audit --set taint --only attack --reps 3

# 4.3.3 — độ trễ httpd (kèm ns/lời gọi hệ thống của bench-getppid)
$E/bench-httpd.sh --rounds 5 --getppid

# 4.3.3 — tốc độ xử lý sự kiện
$E/bench-events.sh --procs "1 2 4" --ringbuf-kb "256 1024 4096" --reps 3
```

Thời gian ước tính trên QEMU TCG: mỗi lượt `run-detection.sh` khoảng 1 giờ (gồm 30 phút idle và các
thao tác tay), `bench-httpd.sh` khoảng 30 phút, `bench-events.sh` khoảng 15 phút. Trong lúc đo
`bench-*` không dùng máy cho việc khác.

Chấm điểm lại hoặc so sánh nhiều lượt:

```bash
.venv/bin/python $E/score_detection.py build/evidence/eval/detect-combined-audit-* build/evidence/eval/detect-combined-enforce-*
.venv/bin/python $E/perf_report.py latency build/evidence/eval/latency-*
```

## 3. Cách tính

**4.3.2.** Mỗi lần chạy một ca có cửa sổ thời gian `[t0, t1]` theo `/proc/uptime` của guest. Lần
chạy được coi là bị phát hiện khi log agent có event `policy_decision` `deny`/`would_deny` của httpd
trong cửa sổ đó (nới ±1 s). Ca tấn công: phát hiện → TP, không → FN. Ca bình thường: phát hiện → FP,
không → TN. Ca idle tính riêng thành số cảnh báo mỗi giờ. Tỷ lệ kèm khoảng tin cậy 95% Wilson vì
số mẫu nhỏ. Ca A10, A11 chỉ dùng lệnh có sẵn của shell (không exec) nên nằm ngoài phạm vi luật hiện
tại; chúng được giữ để chỉ ra giới hạn, và tỷ lệ phát hiện được báo cả hai dạng: mọi ca và trong
phạm vi luật.

**4.3.3.** Độ trễ là `time_total` của curl từ máy host. Mức tăng so với C0 tính theo từng vòng
(trung vị cấu hình chia trung vị C0 cùng vòng) rồi lấy trung bình ± độ lệch chuẩn qua các vòng,
để loại trôi hiệu năng của QEMU giữa các vòng. Tốc độ sự kiện: số lời gọi sinh ra P × N đã biết trước,
so với số event `getppid` agent ghi được và bộ đếm `ringbuf_lost`; tốc độ agent ghi lấy từ
`agent_health` mỗi giây.

## 4. Gửi kết quả

Nén cả thư mục `build/evidence/eval/` gửi lại để tổng hợp bảng, vẽ biểu đồ và viết mục 4.3.2,
4.3.3. Số đo trên QEMU TCG chỉ dùng so sánh tương đối giữa các cấu hình.
