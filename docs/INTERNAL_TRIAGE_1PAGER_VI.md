# Đề Xuất Chuẩn Hóa Công Cụ Chẩn Đoán Chỉ Đọc (`vps-incident-diag`) Cho Đội Hỗ Trợ Tier 2/3 & SysAdmin

**Người đề xuất:** Thái Công Lập · **Phạm vi:** Hỗ trợ sự cố Linux VPS / Shared Hosting / Docker · **Rủi ro production:** `0` (100% Read-Only)

---

## 1. Vấn đề vận hành lặp lại (Pain Points)

Qua phân tích **7 sự cố thực tế** (OOM-Kill PHP-FPM 503, Apache Default VirtualHost `:443` bị scan IP trần gây 503/504 dây chuyền, `wp-config.php`/`index.php` về 0 byte, `PDOException 1045`, mã độc `NODE_OPTIONS` tái nhiễm), thời gian điều tra ban đầu (**MTTD — Mean Time to Diagnose**) thường kéo dài **15–20 phút/ticket** vì kỹ thuật viên phải gõ tay 12–15 lệnh rời rạc (`free`, `swapon`, `dmesg`/`kern.log`, `df -h`, `df -i`, `apachectl -S`, `systemctl show`, `tail` access logs), dễ bỏ sót nguyên nhân thứ cấp hoặc lỡ thao tác làm xáo trộn bằng chứng `mtime`/`ctime`.

---

## 2. Giải pháp đề xuất: `vps-incident-diag` (`health_check.sh` + `diag.py` v1.1.0)

Một bộ công cụ mã nguồn mở gọn nhẹ, **không cài đặt phụ thuộc ngoài** (Bash thuần + 100% Python 3 stdlib), chạy ngay trên mọi máy chủ Ubuntu/Debian/RHEL/CloudLinux với 3 bảo đảm cốt lõi:

1. **Tuyệt đối chỉ đọc (100% Read-Only):** Không khởi động lại dịch vụ, không sửa cấu hình, không xóa tệp.
2. **Định dạng sẵn cho Ticket & RCA:** Hỗ trợ `--format markdown --redact` tự ẩn IP/hostname khách hàng để dán thẳng vào báo cáo nội bộ và `--format json` để nối vào hệ thống ticket/giám sát.
3. **Bắt trúng 5 nhóm lỗi L2/L3 phổ biến nhất:**
   - RAM/Swap `0 B` + Kernel OOM-Killer + Disk/Inode `>= 85%`.
   - **Apache / Nginx `:443` Default VirtualHost Audit:** Cảnh báo ngay khi thiếu catch-all `:443` khiến bot scan IP trần dồn 404 vào site khách hàng đầu tiên theo thứ tự chữ cái.
   - **PHP-FPM Systemd `OOMPolicy` & `Restart` Audit:** Phát hiện ngay `OOMPolicy=stop` / `Restart=no` và lỗi bão hòa `pm.max_children`.
   - **Top 5 IP gây 404 / 5xx** từ 2.000 dòng cuối access log đang hoạt động.
   - **Security Hygiene nhanh:** Phát hiện móc `NODE_OPTIONS` trong shell profile và tệp `index.php`/`wp-config.php` `0 byte` hoặc file backup `.zip`/`debug.log` lộ ngoài webroot.

---

## 3. Kết quả đo đạc thực tế (Measured MTTD Benchmark)

Chạy kiểm chứng thực tế ngày `20/12/2026` trên máy chủ Ubuntu 24.04 LTS đang vận hành **23 Docker container** (`11.7 GiB` RAM, `8` vCPU):

| Kịch bản Ticket Lặp Lại | Thời gian truy vết thủ công (Baseline) | Thời gian chạy `diag.py` / `health_check.sh` (Thực đo) | Mức giảm MTTD |
| :--- | :---: | :---: | :---: |
| **1. VPS 503/504 do OOM-Kill & Swap = 0 B** | ~15 phút | **`0.26 giây`** (`261 ms`, `diag.py`) / `0.62s` (`health_check.sh`) | **> 95% thời gian thu thập bằng chứng** |
| **2. Quá tải dây chuyền do Scan IP trần lọt Default VHost `:443`** | ~20 phút | **`0.26 giây`** (tự chỉ mặt Default VHost + Top 5 IP 404/5xx) | **Rút từ ~20 phút xuống < 2 phút chốt hướng xử lý** |
| **3. Trắng trang WP (`index.php` 0B) / Tái nhiễm `NODE_OPTIONS`** | ~15–25 phút | **`0.26 giây`** (báo `[ALERT]` trực tiếp tệp 0B / profile hook) | **Tránh chép đè mù, giữ nguyên bằng chứng pháp chứng** |

*(Bộ kiểm thử tự động `unittest` đạt `7/7 PASS` trong `0.001s` cho toàn bộ parser Apache, Nginx, systemd PHP-FPM, access log + redaction và `NODE_OPTIONS`.)*

---

## 4. Lộ trình áp dụng thí điểm (0 chi phí, 0 gián đoạn)

- **Tuần 1:** Áp dụng thí điểm nội bộ trên nhóm ticket L2/L3 cho các ca `HTTP 503/504`, đầy đĩa và quá tải CPU/RAM (chỉ chạy lệnh đọc qua SSH, xuất báo cáo Markdown đính kèm ticket).
- **Tuần 2–4:** Thống kê thời gian xử lý trung bình (MTTD/MTTR) trước và sau khi dùng; bổ sung thêm chữ ký kiểm tra đặc thù của hạ tầng công ty (ví dụ: cPanel/LiteSpeed, MariaDB lock wait).
- **Lợi ích trực tiếp:** Chuẩn hóa chất lượng bàn giao giữa Tier 1 → Tier 2/3, rút ngắn thời gian phản hồi khách hàng và tạo nền tảng tự động hóa cho đội vận hành.
