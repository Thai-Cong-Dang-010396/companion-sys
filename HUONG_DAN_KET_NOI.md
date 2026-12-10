# Hướng dẫn Kết nối & Chạy nhanh: App Phụ huynh và Máy của Trẻ (`OGK`)

Tài liệu này hướng dẫn chi tiết cách khởi chạy và kết nối thật giữa **App Phụ huynh (`OGK-Server` + React UI)** và **Máy của Trẻ (`OGK-Agent` + React UI)** trong 2 tình huống:
1. **Trường hợp 1 — Chạy trên 1 máy (Local Dev)**: Test toàn bộ hệ thống trên cùng một máy tính.
2. **Trường hợp 2 — Chạy trên 2 máy khác nhau qua mạng (Kiến trúc thực tế)**: Máy Phụ huynh / Server và Máy của Trẻ giao tiếp qua mạng LAN/Internet (HTTPS + WSS), ghép đôi thiết bị bằng mã 8 ký tự và giữ API Agent khóa chặt ở `127.0.0.1` trên máy trẻ.

---

## Tổng hợp Script chạy nhanh đã chuẩn bị (`scripts/`)

| Script | Hệ điều hành | Chức năng |
|---|---|---|
| `scripts/start-parent.ps1` | Windows (PowerShell) | Tự cài `.venv`, tạo cert HTTPS dev (`127.0.0.1` + IP LAN), chạy `OGK-Server` cổng `8443` và React UI cổng `3000` |
| `scripts/start-parent.sh` | Linux / macOS | Tương đương bản PowerShell cho Bash |
| `scripts/start-child-agent.ps1` | Windows (PowerShell) | Tự cài `.venv`, chạy `OGK-Agent` tại `127.0.0.1:17890`, hỗ trợ tham số `-ServerUrl`, `-PairCode` (tự ghép đôi) và `-WithUi` |
| `scripts/start-child-agent.sh` | Linux / macOS | Tương đương bản PowerShell cho Bash (`--server-url=...`, `--pair-code=...`, `--with-ui`) |

---

## Trường hợp 1: Chạy trên MỘT MÁY (Local Dev)

Phù hợp khi lập trình viên muốn kiểm tra toàn bộ luồng thật từ Backend SQLite WAL -> WebSocket -> React UI trên một máy duy nhất.

### 1.1. Khởi chạy bằng 2 lệnh nhanh

**Terminal 1 — Chạy `OGK-Server` (HTTPS `8443`) + React Frontend (`3000`):**
- **Windows PowerShell:**
  ```powershell
  .\scripts\start-parent.ps1
  ```
- **Linux / macOS:**
  ```bash
  ./scripts/start-parent.sh
  ```

**Terminal 2 — Chạy `OGK-Agent` (`127.0.0.1:17890`):**
- **Windows PowerShell:**
  ```powershell
  .\scripts\start-child-agent.ps1 -LocalToken "ogk-local-dev-token"
  ```
- **Linux / macOS:**
  ```bash
  ./scripts/start-child-agent.sh --local-token="ogk-local-dev-token"
  ```

### 1.2. Tin cậy chứng chỉ HTTPS tự ký (chỉ làm 1 lần trên trình duyệt)
1. Mở trình duyệt vào **`https://127.0.0.1:8443/health`**.
2. Chọn **Advanced (Nâng cao) → Tiếp tục truy cập `127.0.0.1`** để trình duyệt cho phép gọi HTTPS + WSS tới `OGK-Server` local.
3. Với kết nối từ `OGK-Agent` tới `https://127.0.0.1:8443` / `https://localhost:8443`, `AgentSettings` **tự động nhận diện tệp `backend/certs/cert.pem`** làm CA tin cậy (khi chưa đặt `OGK_CA_CERT_PATH`) nên xác thực TLS 1.2+ hoạt động thông suốt ngay lập tức.

### 1.3. Đăng nhập & Kết nối trên giao diện (`http://localhost:3000`)

#### A. Phía App Phụ huynh (`OGK-Server`)
1. Ở tab **App Phụ huynh**, điền vào màn hình **Đăng nhập App Phụ huynh**:
   - **URL OGK-Server (HTTPS)**: `https://127.0.0.1:8443`
   - **Email / Tài khoản**: `phuhuynh@ogk.local`
   - **Mật khẩu**: `ogk-demo-parent-change-me`
   - **Device ID của con**: `pc-phong-hoc` (hoặc chọn thiết bị mới ghép đôi trong danh sách thả xuống)
2. Bấm **Đăng nhập vào App Phụ huynh** → Dashboard tải dữ liệu từ SQLite WAL và kết nối `wss://127.0.0.1:8443/ws`.
3. Ở tab **Ứng dụng × Khung giờ**, nếu danh sách vẫn hiện mục `seed` ban đầu hoặc vừa cài thêm phần mềm trên máy trẻ, bấm **"Quét lại ứng dụng trên máy trẻ"** (hoặc chờ nhịp tim 60 giây) để đồng bộ ngay ứng dụng thật cùng mã băm `SHA-256`.

#### B. Phía Máy của Trẻ (`OGK-Agent`)
1. Chuyển sang tab **Máy của Trẻ (Agent)** (không cần đăng nhập Phụ huynh).
2. Bấm nút **`127.0.0.1:17890`** ở góc trên phải header Agent (hoặc **Cấu hình cổng / Token**):
   - **Tắt** công tắc **Chế độ Mock (`VITE_USE_MOCK`)**.
   - **Cổng HTTP cục bộ**: `17890`
   - **Local Token (`X-OGK-Local-Token`)**: `ogk-local-dev-token` *(khớp với token truyền ở Terminal 2)*
3. Bấm **Lưu & Kết nối lại** → Giao diện lấy dữ liệu thật từ `http://127.0.0.1:17890/api/v1/agent/status`.
4. **Lưu ý khi bật DNS Proxy (`127.0.0.1:53`) hoặc khóa máy:** `OGK-Agent` tự phân giải `localhost` về `127.0.0.1` / `::1` và **không bao giờ đóng trình duyệt đang mở `http://localhost:3000`**, nên trẻ vẫn xem được đồng hồ đếm ngược, màn hình khóa và nút **Xin thêm giờ** ngay cả khi mọi trang web giải trí bên ngoài đang bị chặn.

---

## Trường hợp 2: Chạy trên HAI MÁY KHÁC NHAU qua mạng (Kiến trúc thực tế)

### 2.1. Sơ đồ kết nối giữa 2 máy
```text
[ MÁY A: Phụ huynh + OGK-Server ]                     [ MÁY B: Máy của Trẻ ]
  - OGK-Server: 0.0.0.0:8443 (HTTPS + WSS)  <======>   - OGK-Agent (Windows Service SYSTEM)
  - React Parent UI: http://localhost:3000    Mạng LAN    chỉ mở 127.0.0.1:17890 nội bộ
  - IP ví dụ: 192.168.1.50                    hoặc VPN    - React Child UI: http://localhost:3000
                                                HTTPS       nối tới 127.0.0.1:17890
```

> **Nguyên tắc bảo mật kiến trúc**:
> - Chỉ **`OGK-Server` (cổng `8443`)** mở ra mạng LAN/Internet qua HTTPS.
> - **`OGK-Agent` (cổng `17890`)** trên Máy B **LUÔN bind `127.0.0.1`** (không bao giờ mở ra mạng ngoài); mọi giao tiếp ra ngoài từ Máy B đều do `OGK-Agent` chủ động kết nối tới `OGK-Server` bằng `access_token` + `refresh_token` sau khi ghép đôi.

---

### 2.2. Cài đặt trên MÁY A (Phụ huynh & `OGK-Server`)

1. **Chạy Script khởi động nhanh** trên Máy A:
   - Windows: `.\scripts\start-parent.ps1`
   - Linux/macOS: `./scripts/start-parent.sh`
   Script sẽ tự in ra địa chỉ IP LAN của Máy A, ví dụ: **`OGK-Server LAN : https://192.168.1.50:8443`**.
2. **Mở tường lửa (Firewall) cho cổng `8443` trên Máy A** để Máy B kết nối vào được:
   - **Windows PowerShell (Administrator)**:
     ```powershell
     New-NetFirewallRule -DisplayName "OGK-Server HTTPS 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow
     ```
   - **Ubuntu/Debian (`ufw`)**:
     ```bash
     sudo ufw allow 8443/tcp
     ```
3. **Tin cậy SSL trên trình duyệt Máy A**: Mở `https://192.168.1.50:8443/health` (hoặc `https://127.0.0.1:8443/health`) và bấm chấp nhận chứng chỉ dev 1 lần.
   - **Lưu ý khi IP máy test thay đổi (DHCP / đổi mạng Wi-Fi)**:
     - Mỗi lần chạy `start-parent.ps1` / `start-parent.sh` (hoặc `python -m ogk_server.dev_cert`), hệ thống tự động quét toàn bộ IP hiện tại của máy và đối chiếu với `SubjectAlternativeName` (SAN) trong `backend/certs/cert.pem`.
     - Nếu IP mới chưa có trong `cert.pem` (hoặc cert sắp hết hạn), **`cert.pem` & `key.pem` sẽ tự động được sinh lại** (nếu IP không đổi thì giữ nguyên cert cũ để tránh mất trust trình duyệt).
     - Để chủ động ép sinh lại chứng chỉ hoặc thêm IP/host VPN/Tailscale vào SAN:
       - Windows: `.\scripts\start-parent.ps1 -ForceRenewCert` (hoặc `-ExtraHosts "100.64.0.5,ogk-test.local"`)
       - Linux/macOS: `./scripts/start-parent.sh --renew-cert` (hoặc `--extra-hosts="100.64.0.5,ogk-test.local"`)
       - Trực tiếp bằng Python: `python -m ogk_server.dev_cert --force`
     - Mẹo: Trong mạng LAN có IP động, bạn có thể dùng **tên máy (`.local`)** như `https://<ten-may-A>.local:8443` vì `dev_cert.py` luôn nhúng sẵn `<hostname>` và `<hostname>.local` vào SAN của `cert.pem`.
4. **Đăng nhập App Phụ huynh** tại `http://localhost:3000`:
   - URL: `https://127.0.0.1:8443` (hoặc `https://192.168.1.50:8443`)
   - Tài khoản: `phuhuynh@ogk.local` / `ogk-demo-parent-change-me`
5. **Tạo mã ghép đôi 8 ký tự (hiệu lực 10 phút)** cho Máy B:
   - Mở PowerShell / Terminal khác trên Máy A (thay `<PARENT_JWT>` bằng token sau khi login, hoặc gọi login lấy token):
   - **Windows PowerShell:**
     ```powershell
     $login = Invoke-RestMethod -Uri "https://127.0.0.1:8443/api/v1/auth/login" -Method POST `
       -ContentType "application/json" `
       -Body '{"username":"phuhuynh@ogk.local","password":"ogk-demo-parent-change-me"}' -SkipCertificateCheck

     $pair = Invoke-RestMethod -Uri "https://127.0.0.1:8443/api/v1/enrollment/codes" -Method POST `
       -Headers @{ Authorization = "Bearer $($login.token)" } -ContentType "application/json" `
       -Body '{"deviceName":"May-Be-An","childName":"An","childAge":11}' -SkipCertificateCheck

     Write-Host "MA GHEP DOI 8 KY TU (han 10 phut): $($pair.code)" -ForegroundColor Green
     ```
   - **Linux / macOS (`curl`):**
     ```bash
     TOKEN=$(curl -sk -X POST https://127.0.0.1:8443/api/v1/auth/login \
       -H "Content-Type: application/json" \
       -d '{"username":"phuhuynh@ogk.local","password":"ogk-demo-parent-change-me"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")

     curl -sk -X POST https://127.0.0.1:8443/api/v1/enrollment/codes \
       -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
       -d '{"deviceName":"May-Be-An","childName":"An","childAge":11}'
     ```
   Ghi lại mã 8 ký tự (ví dụ: `K9M4P7Q2`).

---

### 2.3. Cài đặt & Ghép đôi trên MÁY B (Máy của Trẻ — `OGK-Agent`)

1. Copy thư mục dự án (hoặc tối thiểu thư mục `backend/` + `scripts/`, hoặc cả repo nếu mở giao diện Child UI trên Máy B).
2. Chạy script khởi động kèm địa chỉ IP của Máy A và mã 8 ký tự vừa tạo (thêm `-WithUi` / `--with-ui` nếu muốn mở giao diện **Máy của Trẻ** trực tiếp trên Máy B):
   - **Windows PowerShell (Máy B):**
     ```powershell
     .\scripts\start-child-agent.ps1 `
       -ServerUrl "https://192.168.1.50:8443" `
       -LocalToken "token-may-tre-bi-mat" `
       -PairCode "K9M4P7Q2" `
       -WithUi
     ```
   - **Linux / macOS (Máy B):**
     ```bash
     ./scripts/start-child-agent.sh \
       --server-url="https://192.168.1.50:8443" \
       --local-token="token-may-tre-bi-mat" \
       --pair-code="K9M4P7Q2" \
       --with-ui
     ```
3. Ngay khi chạy xong, terminal Máy B sẽ báo:
   `[GHEP DOI THANH CONG] Device ID moi: dev-xxxxxxxxxx`
   Đồng thời Agent tự động lưu `access_token`, `refresh_token`, tải policy về SQLite WAL (`ProgramData\OGK-Agent\agent_cache.db`), chạy nhịp tim 60 giây và giữ kết nối WebSocket `/ws/agent/dev-xxxxxxxxxx`.

4. **Xem giao diện Máy của Trẻ trên Máy B (`http://localhost:3000`)**:
   - Chuyển sang tab **Máy của Trẻ (Agent)**.
   - Bấm **`127.0.0.1:17890`** → Tắt **Mock** → nhập Local Token `token-may-tre-bi-mat` → **Lưu & Kết nối lại**.

5. **Gắn `Device ID` mới vào App Phụ huynh trên Máy A & Đồng bộ ứng dụng thật**:
   - Trên App Phụ huynh (Máy A), mở hộp thoại **Ghép đôi thiết bị mới** (tự động cập nhật danh sách thiết bị sau khi ghép đôi) hoặc đổi **Device ID của con** sang **`dev-xxxxxxxxxx`** vừa ghép đôi → bấm **Lưu & Test kết nối**.
   - Ngay khi thiết bị `Online`, bấm **"Quét lại ứng dụng trên máy trẻ"** trong mục **Ứng dụng × Khung giờ** để nhận toàn bộ ứng dụng cài đặt/đang chạy thật từ Máy B.

---

### 2.4. Kết nối qua Internet (khác mạng Wi-Fi)
Nếu Máy A và Máy B **không chung mạng LAN**:
1. Trên Máy A, chạy `OGK-Server` cổng `8443` (hoặc HTTP nội bộ cổng `8000`) và trỏ một HTTPS Tunnel có chứng chỉ hợp lệ như **Cloudflare Tunnel** hoặc **ngrok**:
   ```bash
   # Ví dụ dùng Cloudflare Tunnel (tạo URL https://xxxx.trycloudflare.com tự động có SSL chuẩn)
   cloudflared tunnel --url https://127.0.0.1:8443 --no-tls-verify
   ```
2. Dùng URL `https://xxxx.trycloudflare.com` thay cho `https://192.168.1.50:8443` ở cả:
   - **App Phụ huynh** (URL OGK-Server)
   - **Máy của Trẻ (`-ServerUrl "https://xxxx.trycloudflare.com" -StrictSsl`)**
3. Thêm origin của Frontend vào `OGK_CORS_ORIGINS` trong `backend/.env` trên Máy A nếu Phụ huynh truy cập từ domain web khác `localhost:3000`.

---

### 2.5. Cài `OGK-Agent` thành Windows Service chạy ngầm quyền `SYSTEM` (triển khai thật trên Máy B)
Sau khi đã ghép đôi thành công ở bước 2.3 (thông tin token đã nằm trong `C:\ProgramData\OGK-Agent\agent_cache.db`), tắt tiến trình `run-local` và chạy PowerShell với quyền **Administrator**:

```powershell
cd C:\duong-dan-toi-du-an\backend
.venv\Scripts\Activate.ps1

# Khuyên dùng script cài đặt tự động (cài ACL ProgramData, Windows Service SYSTEM, bật DNS 127.0.0.1 & tắt DoH):
.\scripts\install_child_agent_windows.ps1 -ServerUrl "https://192.168.1.50:8443" -LocalToken "token-may-tre-bi-mat"

# Hoặc tự ghi cấu hình cố định vào backend\.env rồi cài service:
# OGK_AGENT_SERVER_URL=https://192.168.1.50:8443
# OGK_LOCAL_TOKEN=token-may-tre-bi-mat
# OGK_CA_CERT_PATH=C:\duong-dan-toi-cert.pem   (hoặc OGK_SERVER_CERT_SHA256=<pin>)
# python -m ogk_agent.windows_service --startup auto install
# python -m ogk_agent.windows_service start
```
Từ lúc này, mỗi khi Máy B khởi động Windows, `OGKAgentService` tự chạy ngầm dưới tài khoản `LocalSystem`, bảo vệ policy kể cả khi trẻ tắt mạng (áp dụng `fail-open` sau 3 ngày), tự chuyển DNS sang `127.0.0.1` + tắt DoH (và khôi phục nguyên trạng khi chạy `.\scripts\uninstall_child_agent_windows.ps1`), giữ `http://localhost:3000` luôn mở được cho giao diện **Máy của Trẻ**.

---

## Kiểm tra nhanh kết nối giữa 2 máy đã thông suốt chưa

1. **Test Xin–Duyệt (Máy B → Máy A)**: Trên Máy B, bấm **Xin thêm giờ** → gửi lý do. Ngay lập tức ở tab **Yêu cầu** trên App Phụ huynh (Máy A) sẽ hiện lời xin mới qua WebSocket; khi Phụ huynh bấm **Duyệt**, `OGK-Agent` trên Máy B cập nhật lại đồng hồ đếm ngược.
2. **Test Lệnh khẩn `< 5s` (Máy A → Máy B)**: Trên App Phụ huynh (Máy A), bấm **Khóa máy ngay**, **Mở khóa**, hoặc **`+15 phút`** (ở Tổng quan hoặc **Điều khiển từ xa**) → lệnh đẩy qua WebSocket xuống Máy B trong dưới 5 giây, đồng hồ đếm ngược trên Máy B cập nhật ngay và khi khóa máy trẻ vẫn mở được `http://localhost:3000` để xem màn hình khóa + xin thêm giờ.
