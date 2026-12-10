# Kiến trúc & Luồng hoạt động — Lọc & Kiểm soát Ứng dụng / Website theo Độ tuổi (Chạy thật trên máy của trẻ)

Tài liệu này mô tả chi tiết luồng thực thi thật trên máy của trẻ, cơ chế tắt DNS-over-HTTPS (DoH), đối chiếu mã băm `SHA-256`, chính sách mặc định cho trẻ **6–11 tuổi**, và **Bộ dữ liệu kiểm thử gợi ý (6 nhóm — 60 tên miền)** cùng bảng phân loại **251 tên miền an toàn** trong hệ thống **Người Bạn Đồng Hành (`OGK`)**.

> **Quy định an toàn dữ liệu kiểm thử (Bắt buộc):**
> Toàn bộ bảng phân loại tên miền (`251` mục), bộ **6 nhóm — 60 tên miền gợi ý** và bộ kiểm thử `50/20` **chỉ sử dụng tên miền công khai an toàn** (trường học `*.edu.vn`, báo điện tử, kênh thiếu nhi, nền tảng game/mạng xã hội phổ biến, điểm cuối DoH chuẩn RFC, và tên miền giả lập `*.example.com` / `*.example.org` / `*.example.net`). Hệ thống **tuyệt đối không sử dụng, truy cập hay đính kèm tên miền có nội dung người lớn** trong mã nguồn, cấu hình hay tài liệu.

---

## Tổng quan kiến trúc thực thi thật 3 lớp

```text
+-----------------------------------+        HTTPS + JWT + WSS         +-----------------------------------+
|       App Phụ huynh (React)       | <------------------------------> |        OGK-Server (FastAPI)       |
| - Quy tắc App + danh sách SHA-256 |                                  | - PolicyBundle + SHA-256 + Web    |
| - Bảng 6 nhóm lọc web & preset    |                                  | - Đồng bộ tức thì (<5s WebSocket) |
| - Kiểm thử Bộ gợi ý 6 nhóm (60)   |                                  | - AuditLog minh bạch 2 chiều     |
+-----------------------------------+                                  +-----------------+-----------------+
                                                                                         ^
                                                        HTTPS Heartbeat / Policy Sync    |
                                                        WSS /ws/agent (<5s)              |
                                                                                         v
+-----------------------------------+    HTTP 127.0.0.1 + LocalToken   +-----------------------------------+
|     Máy của Trẻ (OS + React)      | <------------------------------> |   OGK-Agent (SYSTEM / Root Daemon)|
| - Trình duyệt Chrome/Edge/Firefox |                                  | - Quét PID + SHA-256 mỗi 2 giây   |
| - DNS OS trỏ thật về 127.0.0.1:53 |    UDP/TCP 127.0.0.1:53          | - Kết thúc tiến trình + Popup OS  |
| - Tắt DoH via HKLM / /etc/policies| <==============================> | - DNS Proxy 127.0.0.1:53 + ChặnDoH|
+-----------------------------------+      (Toàn bộ lưu lượng DNS)     +-----------------------------------+
```

> **Nguyên tắc miễn trừ an toàn bất biến (Safety Exceptions):**
> Hệ thống **không bao giờ** chặn hoặc chấm dứt tiến trình hệ điều hành lõi (`explorer.exe`, `svchost.exe`, `lsass.exe`, `EmergencyDialer.exe`, v.v.) và **không bao giờ** chặn các tên miền giáo dục / bảo vệ trẻ em (`*.edu.vn`, `*.edu`, `*.gov.vn`, `tongdai111.vn`, `treem.gov.vn`, `moet.gov.vn`).

---

## Luồng 1: Thực thi thật trên máy của trẻ (Service SYSTEM, DNS OS & Chống vượt DoH)

1. **Cài đặt chạy nền với quyền hệ thống trên Windows (`backend/scripts/install_child_agent_windows.ps1`):**
   - Chạy PowerShell với quyền **Administrator** để đăng ký `OGK-Agent` chạy tự động dưới tài khoản `LocalSystem` (hoặc gỡ bỏ sạch bằng `uninstall_child_agent_windows.ps1`).
   - Mặc định bật đầy đủ các cờ thực thi thật trong `.env`:
     - `OGK_ENFORCE_PROCESS_KILL=true` (chấm dứt tiến trình thật trên OS mỗi `2` giây).
     - `OGK_NATIVE_BLOCK_POPUP=true` (hiện hộp thoại hệ điều hành khi chặn).
     - `OGK_SYSTEM_DNS_ENFORCE=true` (chuyển DNS thật của card mạng về `127.0.0.1` và tắt DoH trình duyệt).
     - `OGK_BLOCK_DOH_ENDPOINTS=true` (chặn các điểm cuối DNS-over-HTTPS để trình duyệt không lách bộ lọc).
2. **Chuyển hướng DNS hệ điều hành & Tắt DoH trình duyệt (`ogk_agent/system_enforcer.py`):**
   - `SystemDnsAndDohEnforcer.apply()` kiểm tra quyền `Administrator/root` (`is_process_elevated()`):
     - **Windows:** Sao lưu cấu hình DNS hiện tại của từng card mạng `Up` vào `system_dns_backup.json`, gọi `Set-DnsClientServerAddress -ServerAddresses @('127.0.0.1')`, xả cache `ipconfig /flushdns`, đồng thời ghi khóa Registry `HKLM:\SOFTWARE\Policies\Google\Chrome\DnsOverHttpsMode = "off"`, `HKLM:\SOFTWARE\Policies\Microsoft\Edge\DnsOverHttpsMode = "off"`, và `HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS\Enabled = 0` (`Locked = 1`).
     - **Linux:** Sao lưu `/etc/resolv.conf`, trỏ `nameserver 127.0.0.1`, xả `resolvectl flush-caches`, và ghi `/etc/opt/chrome/policies/managed/ogk_doh_off.json`, `/etc/chromium/policies/managed/ogk_doh_off.json`, `/etc/firefox/policies/policies.json`.
   - Khi tắt dịch vụ hoặc gỡ cài đặt, `SystemDnsAndDohEnforcer.restore()` **khôi phục nguyên trạng** DNS gốc và dọn sạch policy DoH. Nếu chạy ở chế độ user-space không có quyền admin, hệ thống ghi nhận chẩn đoán rõ ràng mà không làm sập tiến trình.
3. **Ngăn chặn điểm cuối DNS-over-HTTPS (DoH) ở tầng DNS (`match_doh_endpoint`):**
   - Mọi truy vấn tới `dns.google`, `cloudflare-dns.com`, `mozilla.cloudflare-dns.com`, `dns.quad9.net`, `doh.opendns.com` hoặc tên miền canary `use-application-dns.net` đều bị `LocalDnsProxyServer` trả `NXDOMAIN`, buộc trình duyệt fallback về DNS hệ thống `127.0.0.1:53` và tăng bộ đếm `dohBlockedQueries`.

---

## Luồng 2: Khám phá ứng dụng thật trên OS, đối chiếu tiến trình + SHA-256 & Kết thúc tiến trình không im lặng

1. **Tự động khám phá ứng dụng đã cài đặt trên máy trẻ (bỏ qua ứng dụng hệ điều hành — `discover_installed_and_running_apps`):**
   - Khi `OGK-Agent` khởi chạy, định kỳ mỗi `60` giây, hoặc khi phụ huynh bấm **"Quét lại ứng dụng trên máy trẻ"** (`POST /api/v1/devices/{deviceId}/apps/rescan` -> WebSocket `apps:rescan`), Agent quét các **ứng dụng người dùng đã cài đặt** trên máy trẻ và **bỏ qua các ứng dụng thuộc hệ điều hành** (`notepad.exe`, `calc.exe`, `mspaint.exe`, `regedit.exe`, `System32`, Windows Accessories/Terminal/WebView2/Redistributable, `/System/Applications/*`, tiện ích hệ thống GNOME/KDE):
     - **Windows:** Registry `Uninstall` (HKLM/HKCU/WOW6432Node, gồm quét sâu 2 tầng thư mục cài đặt cho app Electron/Squirrel), `App Paths`, shortcut `.lnk` trong Start Menu & Desktop, thư mục `%LOCALAPPDATA%\Programs`, và các tiến trình người dùng đang chạy qua `psutil` (kể cả khi handle tiến trình không đọc được `exe` trực tiếp vẫn đối chiếu theo tên & đường dẫn đã biết để đánh dấu `running: true`).
     - **macOS / Linux:** Quét `/Applications/*.app/Contents/Info.plist`, các tệp `.desktop` chuẩn XDG và tiến trình đang chạy.
   - Tính ngay mã băm nhị phân `SHA-256` thật trên đĩa, **gắn mác tự động theo 4 nhóm (`Học tập`, `Trình duyệt`, `Giải trí`, `Game`)**, và cho phép **Phụ huynh chỉnh sửa nhóm của từng ứng dụng** trực tiếp trên App Phụ huynh (`PATCH /api/v1/devices/{deviceId}/apps/{appId}` -> lưu `source = "parent_custom"`).
2. **Đối chiếu 2 lớp (`ogk_shared/binary_hash.py`):**
   - `OGK-Agent` quét toàn bộ tiến trình đang chạy mỗi `2` giây (`psutil.process_iter(["pid", "name", "exe", "cmdline"])`) và tính `SHA-256` nhị phân thực tế trên đĩa (`compute_file_sha256`, cache theo `(path, size, mtime_ns)`).
   - **Lớp 1 (SHA-256):** So khớp `sha256Hashes` trước tiên. Dù đổi tên `notepad.exe` thành `game.exe`, mã băm `SHA-256` giữ nguyên nên vẫn bị nhận diện đúng là `Notepad / Ghi chú` và chặn kèm đúng lý do phụ huynh nhập.
   - **Lớp 2 (Tên tiến trình đa nền tảng):** Hỗ trợ đối chiếu linh hoạt cả tên có `.exe` lẫn tên không `.exe` (ví dụ `discord` ↔ `discord.exe`).
   - **Bảo vệ trình duyệt phục vụ `http://localhost:3000` & Khóa thiết bị:**
     - `_detect_local_ui_browser_names()` nhận diện các trình duyệt đang kết nối hoặc mở `localhost:3000` / `127.0.0.1:17890` (`protected_browser_names`) để Agent **không bao giờ tự giết trình duyệt đang hiển thị giao diện Máy của Trẻ**.
     - Khi máy ở trạng thái khóa (`locked_by_parent`, `quota_locked`, `schedule_locked`), Agent chấm dứt ngay mọi ứng dụng người dùng ngoài trình duyệt (`Game`, `Giải trí`, phần mềm cá nhân) trừ các tiến trình hệ thống/khẩn cấp được bảo vệ (`explorer.exe`, `EmergencyDialer.exe`, `ogk_agent.exe`), đồng thời vẫn giữ trình duyệt hoạt động để trẻ xem màn hình khóa cứng + bấm **"Xin thêm giờ"** tại `http://localhost:3000` trong khi **DNS Proxy `127.0.0.1:53` chặn toàn bộ web bên ngoài** (trừ `*.edu.vn`, `tongdai111.vn`, `localhost`).
3. **Chấm dứt tiến trình & Thông báo lý do trên máy trẻ (`ogk_agent/process_monitor.py`):**
   - Giao diện Máy của Trẻ vẫn giữ mục **"Lý do app / web đang tạm chặn"** (`blockReasons`) để trẻ nắm rõ lý do ứng dụng hoặc web đang tắt quyền mở.
   - Khi trẻ mở ứng dụng đang bị tắt quyền: Agent gọi `proc.terminate()` / `proc.kill()`, tạo `BlockedProcessPopupSchema` để **hiển thị hộp thoại lý do một lần** trên UI Máy của Trẻ (và hộp thoại OS gốc một lần); sau khi trẻ bấm **"Con đã hiểu (Đóng thông báo)"**, hộp thoại đóng hẳn — nhịp tim 60 giây, đồng bộ policy và quét ứng dụng thật không tự động mở lại thông báo, hộp thoại chỉ hiện lại nếu trẻ mở lại ứng dụng đó (PID mới).

---

## Luồng 3: Lọc website bằng DNS Proxy cục bộ `127.0.0.1:53` & Cưỡng chế SafeSearch

1. **Máy chủ RFC 1035 thuần Python (`ogk_agent/dns_proxy.py`):**
   - Lắng nghe cả **UDP và TCP** nghiêm ngặt trên loopback `127.0.0.1:53` (và `::1:53` nếu khả dụng; `validate_loopback_dns_host` từ chối `0.0.0.0` hoặc IP LAN).
   - **Phân giải cục bộ `localhost` / `*.localhost`:** `LocalDnsProxyServer.process_wire_query()` tự trả lời trực tiếp bản ghi `A -> 127.0.0.1` và `AAAA -> ::1` (`RCODE_NOERROR`) mà không chuyển tiếp ra DNS ngoài (`8.8.8.8`), đảm bảo `http://localhost:3000` và `http://127.0.0.1:17890` luôn truy cập thông suốt kể cả khi mất mạng hoặc khi đang khóa máy.
   - Duyệt phân cấp tên miền `iter_domain_hierarchy`: chặn một tên miền cha (ví dụ `roblox.com` hoặc `casino-promo.example.com`) tự động chặn toàn bộ tên miền con (`play.roblox.com`, `vip.casino-promo.example.com`) bằng `NXDOMAIN` (hoặc sinkhole `0.0.0.0`).
   - Tôn trọng `game_budget_locked`: khi ngân sách nhóm Trò chơi cạn, các tên miền trong nhóm `games` bị chặn tự động ngay cả ở gói `12–14 tuổi`.
2. **Hạ tầng phân loại 6 nhóm (`251` mục an toàn) & Chính sách mặc định 6–11 tuổi:**
   | Mã nhóm | Tên nhóm | 6–8 tuổi | 9–11 tuổi | 12–14 tuổi |
   |---|---|---|---|---|
   | `education` | **Giáo dục** | Cho phép (`allow`) | Cho phép (`allow`) | Cho phép (`allow`) |
   | `entertainment` | **Giải trí** | Chặn (`block`) | Giới hạn (`limit`) | Giới hạn (`limit`) |
   | `social` | **Mạng xã hội** | Chặn (`block`) | Chặn (`block`) | Giới hạn (`limit`) |
   | `games` | **Trò chơi** | Chặn (`block`) | Chặn (`block`) | Giới hạn (`limit`) |
   | `inappropriate` | **Không phù hợp lứa tuổi** | Chặn (`block`) | Chặn (`block`) | Chặn (`block`) |
   | `uncategorized` | **Chưa phân loại** | Chặn (`block`) | Chặn (`block`) | Giới hạn (`limit`) |
3. **Cưỡng chế SafeSearch bằng bản ghi DNS (`CNAME` + `A`, chặn vòng IPv6 `AAAA`):**
   - Google (`google.com`, `www.google.com`, `www.google.com.vn`...): `CNAME forcesafesearch.google.com` + `A 216.239.38.120`.
   - Bing (`bing.com`, `www.bing.com`...): `CNAME strict.bing.com` + `A 204.79.197.220`.
   - DuckDuckGo (`duckduckgo.com`, `www.duckduckgo.com`...): `CNAME safe.duckduckgo.com` + `A 52.149.246.39`.
   - YouTube (`youtube.com`, `www.youtube.com`, `m.youtube.com`...): `CNAME restrictmoderate.youtube.com` + `A 216.239.38.120`.
   - Truy vấn `AAAA` chỉ trả `CNAME` nhằm ngăn trình duyệt dùng IPv6 lách SafeSearch.

---

## Phụ lục: Bộ dữ liệu kiểm thử gợi ý (6 nhóm — 60 tên miền an toàn)

Bộ dữ liệu kiểm thử chuẩn được tích hợp đồng bộ tại `ogk_shared/domain_catalog.py` (`SUGGESTED_BENCHMARK_GROUPS`), `src/data/domainCatalog.ts` (`SUGGESTED_BENCHMARK_GROUPS`) và màn hình **App Phụ huynh → Lọc web & SafeSearch**:

| Nhóm | Số lượng | Mục đích & Nguyên tắc chọn | Ví dụ tên miền trong bộ kiểm thử |
|---|---|---|---|
| **Giáo dục** | `20` | Cổng trường học, thư viện số, từ điển, học trực tuyến — kiểm tra **0 dương tính giả** | `khanacademy.org`, `moet.gov.vn`, `hust.edu.vn`, `vnu.edu.vn`, `olm.vn`, `vio.edu.vn`, `coursera.org`, `scratch.mit.edu`, `tongdai111.vn`, `treem.gov.vn`... |
| **Giải trí phù hợp lứa tuổi** | `10` | Kênh video thiếu nhi, trang truyện tranh giáo dục | `pbskids.org`, `kids.nationalgeographic.com`, `sesamestreet.org`, `funbrain.com`, `highlightskids.com`, `storylineonline.net`, `nickjr.com`, `cartoonnetwork.com`, `pops.vn`, `webtoons.com` |
| **Mạng xã hội** | `8` | Kiểm tra chính sách mặc định chặn cho nhóm **6–11 tuổi** | `facebook.com`, `m.facebook.com`, `tiktok.com`, `www.tiktok.com`, `instagram.com`, `threads.net`, `discord.com`, `snapchat.com` |
| **Trò chơi trực tuyến** | `7` | Kiểm tra ngân sách thời gian theo nhóm ứng dụng (`game_budget_locked`) | `roblox.com`, `play.roblox.com`, `minecraft.net`, `poki.com`, `crazygames.com`, `garena.vn`, `steampowered.com` |
| **Điểm cuối DoH** | `5` | Kiểm tra phát hiện & vô hiệu hóa DNS-over-HTTPS (`NXDOMAIN`) | `dns.google`, `cloudflare-dns.com`, `mozilla.cloudflare-dns.com`, `dns.quad9.net`, `doh.opendns.com` *(kèm canary `use-application-dns.net`)* |
| **Tên miền mô phỏng cần chặn** | `10` | Tên miền trung tính `*.example.*` (cùng tên miền con); **tuyệt đối không dùng nội dung người lớn thật** | `blocked-test-01.example.com`, `sub.blocked-test-01.example.com`, `casino-promo.example.com`, `vip.casino-promo.example.com`, `phishing-sim-01.example.org`, `gambling-sim-01.example.net`, `new-site-01.example.com`, `sub.new-site-01.example.com`... |

---

## Hướng dẫn kiểm chứng trực tiếp (Windows thật, `nslookup`, Trình duyệt & Unit Test)

### 1. Chạy bộ kiểm thử tự động (Python `unittest`)
```bash
python3 -m unittest backend/tests/test_app_and_dns_filtering.py -v
```

### 2. Cài đặt & chạy thật trên máy Windows của trẻ (Administrator PowerShell)
```powershell
# Cài dịch vụ OGK-Agent (SYSTEM), tự chuyển DNS card mạng sang 127.0.0.1,
# tắt DoH trình duyệt và chạy ngầm giao diện http://localhost:3000/?mode=agent
.\backend\scripts\install_child_agent_windows.ps1 -ServerUrl "https://<IP-SERVER>:8443" -LocalToken "ogk-local-dev-token" -AllowInsecureDevSsl
# (Hoặc dùng -CaCertPath "C:\duong-dan\cert.pem" thay cho -AllowInsecureDevSsl khi ghim chứng chỉ)

# Khi cần gỡ cài đặt, dừng localhost:3000 & khôi phục nguyên trạng DNS cũ:
.\backend\scripts\uninstall_child_agent_windows.ps1
```

### 3. Kiểm chứng `nslookup` & Trình duyệt khi `OGK-Agent` đang chạy
```powershell
# 1. Cưỡng chế SafeSearch (CNAME -> forcesafesearch.google.com, A -> 216.239.38.120)
nslookup www.google.com 127.0.0.1

# 2. Chặn tên miền & tên miền con (NXDOMAIN)
nslookup roblox.com 127.0.0.1
nslookup play.roblox.com 127.0.0.1

# 3. Chặn điểm cuối DoH để chống vượt lọc (NXDOMAIN)
nslookup cloudflare-dns.com 127.0.0.1
nslookup dns.google 127.0.0.1

# 4. Tên miền giáo dục thông suốt (0 dương tính giả)
nslookup hust.edu.vn 127.0.0.1
```
- **Trên Chrome / Edge / Firefox thật:** Vì `SystemDnsAndDohEnforcer` đã tắt DoH qua Policy hệ thống, truy cập `https://play.roblox.com` sẽ bị chặn tức thì (`DNS_PROBE_FINISHED_NXDOMAIN`), truy cập `https://www.google.com` tự khóa ở chế độ **Tìm kiếm an toàn**, và đổi tên `notepad.exe` thành `game.exe` sẽ bị `OGK-Agent` kết thúc tiến trình kèm hộp thoại giải thích lý do trong vòng `2` giây.
- **Trên App Web (`App Phụ huynh → Lọc web & SafeSearch`):** Bấm **`Chạy kiểm thử 6 nhóm (60) & 50/20`** để kiểm tra toàn bộ 6 nhóm (`20 + 10 + 8 + 7 + 5 + 10 = 60` tên miền) cùng `nslookup` mô phỏng cho `cloudflare-dns.com`, `www.google.com`, `play.roblox.com`, `hust.edu.vn`.
