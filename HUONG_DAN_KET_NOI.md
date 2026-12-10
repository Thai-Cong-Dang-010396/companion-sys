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
1. Chuyển sang tab **Máy của Trẻ (Agent)** (hoặc mở thẳng `http://localhost:3000/?mode=agent`, không cần đăng nhập Phụ huynh).
2. Nếu tự chạy dev bằng `start-child-agent.ps1` / `start-child-agent.sh`, bấm nút **`127.0.0.1:17890`** ở góc trên phải header Agent (hoặc **Cấu hình cổng / Token**):
   - **Tắt** công tắc **Chế độ Mock (`VITE_USE_MOCK`)**.
   - **Cổng HTTP cục bộ**: `17890`
   - **Local Token (`X-OGK-Local-Token`)**: `ogk-local-dev-token` *(khớp với token truyền ở Terminal 2)*
   *(Lưu ý: Nếu cài bằng `.\backend\scripts\install_child_agent_windows.ps1`, giao diện chạy ngầm tại `http://localhost:3000/?mode=agent` đã tự cấu hình sẵn token và tắt Mock.)*
3. Bấm **Lưu & Kết nối lại** → Giao diện lấy dữ liệu thật từ `http://127.0.0.1:17890/api/v1/agent/status`.
4. **Lưu ý khi bật DNS Proxy (`127.0.0.1:53`) hoặc khóa máy:** `OGK-Agent` tự phân giải `localhost` về `127.0.0.1` / `::1` và **không bao giờ đóng trình duyệt đang mở `http://localhost:3000`**, nên trẻ vẫn xem được đồng hồ đếm ngược, màn hình khóa và nút **Xin thêm giờ** ngay cả khi mọi trang web giải trí bên ngoài đang bị chặn.

---

## Trường hợp 2: Chạy trên HAI MÁY KHÁC NHAU qua mạng (Kiến trúc thực tế)

### 2.1. Sơ đồ kết nối giữa 2 máy
```text
[ MÁY A: Phụ huynh + OGK-Server ]                     [ MÁY B: Máy của Trẻ ]
  - OGK-Server: 0.0.0.0:8443 (HTTPS + WSS)  <======>   - OGK-Agent (Windows Service SYSTEM)
  - React Parent UI: http://localhost:3000    Mạng LAN    chỉ mở 127.0.0.1:17890 nội bộ
  - IP ví dụ: 192.168.1.50                    hoặc VPN    - Child UI chạy ngầm: http://localhost:3000/?mode=agent
                                                HTTPS       nối tới 127.0.0.1:17890 (đã nạp sẵn Token)
```

> **Nguyên tắc bảo mật kiến trúc**:
> - Chỉ **`OGK-Server` (cổng `8443`)** mở ra mạng LAN/Internet qua HTTPS.
> - **`OGK-Agent` (cổng `17890`)** và giao diện **`http://localhost:3000`** trên Máy B **LUÔN bind `127.0.0.1`** (không mở ra mạng ngoài); mọi giao tiếp ra ngoài từ Máy B đều do `OGK-Agent` chủ động kết nối tới `OGK-Server` bằng `access_token` + `refresh_token` sau khi ghép đôi.
> - Trên App Phụ huynh (Máy A), trạng thái thiết bị chỉ hiển thị **Online** khi `OGK-Agent` của Máy B thực sự giữ kết nối WebSocket / heartbeat với `OGK-Server`, và tự chuyển sang **Offline** ngay khi Agent ngắt kết nối hoặc mất tín hiệu quá 90 giây.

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
   - **Cách nhanh trên App Phụ huynh (khuyên dùng):** Bấm nút **Ghép đôi máy trẻ** trên thanh tiêu đề → nhập tên bé, tuổi, tên máy → bấm **Tạo mã ghép đôi 8 ký tự** (ví dụ: `K9M4P7Q2`).
   - *(Hoặc gọi API bằng PowerShell/Terminal nếu tự động hóa script:)*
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

---

### 2.3. Cài đặt & Ghép đôi trên MÁY B (Máy của Trẻ — Chạy ngầm Windows thật)

#### Cách A — Cài đặt chuẩn chạy ngầm cả Agent (`SYSTEM`) + Giao diện `localhost:3000` (Khuyên dùng trên Windows)
1. Copy thư mục dự án lên Máy B, sau đó chuẩn bị `.venv` Python trong `backend\` (nếu chưa có):
   ```powershell
   cd C:\duong-dan-toi-du-an\backend
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
2. Mở **PowerShell với quyền Administrator** và chạy `install_child_agent_windows.ps1`:
   - Nếu nối tới `OGK-Server` dev trong LAN dùng chứng chỉ tự ký (`dev_cert.py`):
     ```powershell
     cd C:\duong-dan-toi-du-an\backend
     .\scripts\install_child_agent_windows.ps1 `
       -ServerUrl "https://192.168.1.50:8443" `
       -LocalToken "ogk-local-dev-token" `
       -AllowInsecureDevSsl
     ```
   - Nếu đã copy `certs\cert.pem` từ Máy A sang Máy B (khuyên dùng để ghim TLS chặt):
     ```powershell
     cd C:\duong-dan-toi-du-an\backend
     .\scripts\install_child_agent_windows.ps1 `
       -ServerUrl "https://192.168.1.50:8443" `
       -LocalToken "ogk-local-dev-token" `
       -CaCertPath "C:\duong-dan-toi-cert.pem"
     ```
3. **Script tự động hoàn tất mọi bước sau (không cần mở CMD phụ):**
   - Ghi `.env` vào cả `backend\.env` và `C:\ProgramData\OGK-Agent\.env` (tránh lỗi service chạy từ `System32` không đọc được token/URL).
   - Cài đặt & khởi chạy `OGKAgentService` quyền `SYSTEM` (tự động dự phòng bằng Task Scheduler `OGKAgentServiceTask` nếu `pythonservice.exe` không phản hồi) và kiểm tra thực tế `http://127.0.0.1:17890/health` + `/api/v1/agent/status` khớp token.
   - Bật DNS Proxy `127.0.0.1:53`, chuyển DNS card mạng sang `127.0.0.1` và tắt DoH trên trình duyệt.
   - Build giao diện `dist/` và khởi chạy ngầm máy chủ cục bộ **`http://localhost:3000/?mode=agent`** (Task `OGKChildUI`, tự nạp sẵn `X-OGK-Local-Token` và chế độ Trẻ), sau đó mở thẳng trình duyệt để trẻ tương tác.
4. **Ghép đôi Máy B với Máy A ngay trên giao diện:**
   - Trên trình duyệt Máy B đang mở `http://localhost:3000/?mode=agent`, bấm **"Ghép đôi mã 8 ký tự"**.
   - Nhập mã 8 ký tự vừa tạo ở Máy A (ví dụ `K9M4P7Q2`), kiểm tra địa chỉ Server `https://192.168.1.50:8443` và bấm **Ghép đôi ngay**.
   - Ngay khi ghép đôi xong: Máy A tự động nhận `Device ID` mới, hiện trạng thái **Online** và tự quét danh sách ứng dụng thật từ Máy B.

#### Cách B — Chạy thử nhanh (Dev foreground) hoặc trên Linux/macOS
- **Windows PowerShell (Máy B):**
  ```powershell
  .\scripts\start-child-agent.ps1 `
    -ServerUrl "https://192.168.1.50:8443" `
    -LocalToken "ogk-local-dev-token" `
    -PairCode "K9M4P7Q2" `
    -WithUi
  ```
- **Linux / macOS (Máy B):**
  ```bash
  ./scripts/start-child-agent.sh \
    --server-url="https://192.168.1.50:8443" \
    --local-token="ogk-local-dev-token" \
    --pair-code="K9M4P7Q2" \
    --with-ui
  ```
*(Khi chạy bằng `-WithUi` / `--with-ui` trên môi trường dev `npm run dev`, nếu cần cấu hình thủ công thì bấm **`127.0.0.1:17890`** trên UI → tắt **Mock** → nhập đúng Local Token → **Lưu & Kết nối lại**.)*

---

### 2.4. Kết nối qua Internet (khác mạng Wi-Fi)
Nếu Máy A và Máy B **không chung mạng LAN**:
1. Trên Máy A, chạy `OGK-Server` cổng `8443` và trỏ một HTTPS Tunnel có chứng chỉ hợp lệ như **Cloudflare Tunnel** hoặc **ngrok**:
   ```bash
   # Ví dụ dùng Cloudflare Tunnel (tạo URL https://xxxx.trycloudflare.com tự động có SSL chuẩn)
   cloudflared tunnel --url https://127.0.0.1:8443 --no-tls-verify
   ```
2. Dùng URL `https://xxxx.trycloudflare.com` thay cho `https://192.168.1.50:8443` ở cả:
   - **App Phụ huynh** (URL OGK-Server)
   - **Máy của Trẻ** (`.\scripts\install_child_agent_windows.ps1 -ServerUrl "https://xxxx.trycloudflare.com" -LocalToken "ogk-local-dev-token"`, giữ xác thực SSL chuẩn)
3. Thêm origin của Frontend vào `OGK_CORS_ORIGINS` trong `backend/.env` trên Máy A nếu Phụ huynh truy cập từ domain web khác `localhost:3000`.

---

### 2.5. Quản lý, kiểm tra log & gỡ cài đặt trên Máy B (Windows)
- **Xem log hoạt động / chẩn đoán lỗi Agent:**
  ```powershell
  Get-Content "$env:ProgramData\OGK-Agent\logs\agent_service.log" -Tail 50
  ```
- **Kiểm tra Agent và UI `localhost:3000` đang chạy ngầm:**
  ```powershell
  Invoke-RestMethod http://127.0.0.1:17890/health
  Invoke-RestMethod http://127.0.0.1:3000/healthz
  ```
- **Gỡ cài đặt hoàn toàn & khôi phục nguyên trạng DNS + DoH gốc (Administrator PowerShell):**
  ```powershell
  cd C:\duong-dan-toi-du-an\backend
  .\scripts\uninstall_child_agent_windows.ps1
  # Thêm -RemoveData nếu muốn xóa luôn ProgramData\OGK-Agent và file .env:
  # .\scripts\uninstall_child_agent_windows.ps1 -RemoveData
  ```
Từ lúc cài xong cho đến khi gỡ bỏ, mỗi khi Máy B khởi động Windows, `OGK-Agent` (`SYSTEM`) và giao diện `http://localhost:3000/?mode=agent` tự chạy ngầm, bảo vệ policy kể cả khi trẻ tắt mạng (`fail-open` sau 3 ngày), và khôi phục sạch DNS cũ khi gỡ cài đặt.

---

## Kiểm tra nhanh kết nối giữa 2 máy đã thông suốt chưa

1. **Test trạng thái Online / Offline thật**: Khi Agent trên Máy B đang chạy và đã ghép đôi, App Phụ huynh hiện **Online**; khi dừng/gỡ Agent trên Máy B (`uninstall_child_agent_windows.ps1` hoặc tắt máy), App Phụ huynh chuyển sang **Offline**.
2. **Test Xin–Duyệt (Máy B → Máy A)**: Trên Máy B tại `http://localhost:3000/?mode=agent`, bấm **Xin thêm giờ** → gửi lý do. Ngay lập tức ở tab **Yêu cầu** trên App Phụ huynh (Máy A) sẽ hiện lời xin mới qua WebSocket; khi Phụ huynh bấm **Duyệt**, `OGK-Agent` trên Máy B cập nhật lại đồng hồ đếm ngược.
3. **Test Lệnh khẩn `< 5s` (Máy A → Máy B)**: Trên App Phụ huynh (Máy A), bấm **Khóa máy ngay**, **Mở khóa**, hoặc **`+15 phút`** (ở Tổng quan hoặc **Điều khiển từ xa**) → lệnh đẩy qua WebSocket xuống Máy B trong dưới 5 giây, đồng hồ đếm ngược trên Máy B cập nhật ngay và khi khóa máy trẻ vẫn mở được `http://localhost:3000/?mode=agent` để xem màn hình khóa + xin thêm giờ.

