# Người Bạn Đồng Hành (OGK) — Kiến trúc Hệ thống & Đặc tả Backend/Agent

Hệ thống kiểm soát máy tính cho trẻ theo triết lý **minh bạch & đồng thuận** gồm 3 thành phần chính:

1. **Frontend Web (`React + Vite + TypeScript`)**: Hai giao diện tách biệt rõ luồng kết nối:
   - **App Phụ huynh**: Kết nối **HTTPS + Bearer JWT + WebSocket** tới `OGK-Server` (bắt buộc đăng nhập để vào dashboard).
   - **Máy của Trẻ (Agent)**: Kết nối trực tiếp tới dịch vụ cục bộ qua **HTTP `http://127.0.0.1:<port>`** kèm header **`X-OGK-Local-Token`** (không qua màn hình đăng nhập Phụ huynh).
2. **`OGK-Server` (`Python 3.11+ / FastAPI / SQLAlchemy / SQLite WAL / Uvicorn`)**: Trung tâm điều phối chính sách, ghép đôi thiết bị, đồng bộ heartbeat/batch idempotent và phát lệnh khẩn WebSocket `< 5s`.
3. **`OGK-Agent` (`Windows Service SYSTEM / pywin32 / psutil / SQLite WAL ProgramData`)**: Dịch vụ nền chạy đặc quyền `LocalSystem` trên máy trẻ, lưu bộ nhớ đệm policy tại `%ProgramData%\OGK-Agent\agent_cache.db`, giám sát tiến trình bằng `psutil`, thực thi chính sách **fail-open sau `N = 3` ngày mất mạng**, và mở Local HTTP API chỉ bind `127.0.0.1`.

> 📘 **Tài liệu chi tiết luồng Quản lý Thời gian Sử dụng (7 yêu cầu cốt lõi):** Xem [`README_SCREEN_TIME.md`](./README_SCREEN_TIME.md) để hiểu rõ luồng hoạt động của hạn mức ngày thường/cuối tuần, ma trận lịch tuần 7×48 (`≤5s`), đếm giờ thực loại bỏ idle `>5p`, cảnh báo `10/5/1p` + ân hạn `60s`, chống lùi đồng hồ `-3h`, ngân sách độc lập theo nhóm ứng dụng và cơ chế thưởng giờ theo nhiệm vụ.
>
> 🛡️ **Tài liệu chi tiết luồng Lọc & Kiểm soát Ứng dụng/Website theo Độ tuổi (5 yêu cầu cốt lõi):** Xem [`README_CONTENT_FILTERING.md`](./README_CONTENT_FILTERING.md) để hiểu rõ kiểm soát tiến trình theo tên + **mã băm SHA-256** (chống đổi tên tệp thực thi), cửa sổ giải thích không im lặng, **DNS Proxy cục bộ `127.0.0.1:53`** (tự phân giải `localhost` nội bộ để giao diện `localhost:3000` luôn truy cập được), bảng phân loại **6 nhóm (251 mục an toàn)** cho trẻ 6–11 tuổi, cưỡng chế **SafeSearch (`CNAME` + `A`)**, và bộ kiểm thử an toàn `60` tên miền gợi ý / `50/20` tên miền (tuyệt đối không sử dụng tên miền người lớn).

---

## 1. Sơ đồ kiến trúc tổng thể

```text
+-----------------------------------+          HTTPS + Bearer JWT           +------------------------------------+
|       App Phụ huynh (React)       | <-----------------------------------> |     OGK-Server (FastAPI/Uvicorn)   |
|  - Đăng nhập / JWT                |          WSS /ws (Realtime)           |  - SQLite (WAL mode)               |
|  - Hồ sơ A-G, App, Lọc web, duyệt |   (remote:command, request:created)   |  - Enrollment (8 ký tự / 10 phút)  |
+-----------------------------------+                                       |  - Heartbeat 60s + Policy Version  |
                                                                            |  - Batch Idempotency + Audit Logs  |
                                                                            +-----------------+------------------+
                                                                                              ^
                                              HTTPS Heartbeat (60s) / Batch Sync              |
                                              WSS /ws/agent/{device_id} (<5s ACK)             |
                                                                                              v
+-----------------------------------+    HTTP 127.0.0.1:17890               +------------------------------------+
|     Máy của Trẻ - UI (React)      | <-----------------------------------> |  OGK-Agent (Windows Service SYSTEM)|
|  - Hiển thị giờ còn lại, lý do    |    Header: X-OGK-Local-Token          |  - pywin32 ServiceFramework        |
|  - Nút "Xin thêm giờ"             |    (Loopback-only 127.0.0.1)          |  - SQLite WAL (ProgramData)        |
|  - Trình duyệt mở localhost:3000  |                                       |  - Quét app thật + psutil SHA-256  |
|    luôn được giữ kể cả khi khóa   |    UDP/TCP 127.0.0.1:53               |  - DNS Proxy nội bộ + Chặn DoH     |
|                                   | <===================================> |  - Fail-open sau OFFLINE_GRACE_DAYS|
+-----------------------------------+                                       +------------------------------------+
```

---

## 2. Chính sách hết hạn ngoại tuyến mặc định (`Fail-Open` sau `N = 3` ngày)

### Cấu hình mặc định
- `OFFLINE_GRACE_DAYS=3` (cấu hình được qua biến môi trường trên cả `OGK-Server` và `OGK-Agent`).
- `OFFLINE_GRACE_MODE=fail_open` (có thể đổi sang `fail_closed` nếu môi trường đặc biệt yêu cầu).

### Hành vi theo dòng thời gian mất kết nối liên tục
1. **Trong `N = 3` ngày đầu (`0 <= elapsed < 3 ngày`)**:
   - Agent tiếp tục **thực thi nghiêm ngặt** bộ nhớ đệm policy trong SQLite WAL (`%ProgramData%\OGK-Agent\agent_cache.db`).
   - Đếm thời lượng dùng máy, kiểm soát app đang chạy qua `psutil`, và đệm mọi sự kiện phát sinh vào bảng `buffered_events` kèm `idempotency_key`.
   - Ngăn chặn hành vi rút dây mạng / tắt Wi-Fi tạm thời trong ngày hoặc cuối tuần để lách giới hạn.
2. **Sau `N = 3` ngày mất kết nối liên tục (`elapsed >= 3 ngày`)**:
   - Agent tự động chuyển sang trạng thái **nới lỏng (`fail_open`)**: `graceExpired = true`, tạm ngừng giới hạn thời gian và không khóa cứng app học tập/làm việc (`serviceStatus = "paused"`, `limitPausedToday = true`).
   - Ghi nhận sự kiện audit `grace_fail_open` (kèm `idempotencyKey`, số ngày ngoại tuyến, thời điểm kích hoạt) vào hàng đợi SQLite WAL để gửi về `OGK-Server` (`GET /api/v1/devices/{deviceId}/audit-logs`) ngay khi có mạng lại.
   - Khi nhận lại được heartbeat thành công từ `OGK-Server`, Agent khôi phục bộ đếm `last_server_contact_at`, tắt `grace_expired`, ghi sự kiện `grace_recovered`, và đẩy toàn bộ log lên server.

### Lý do bảo vệ lựa chọn `Fail-Open sau N = 3 ngày`
1. **An toàn giáo dục & học tập là ưu tiên cao nhất (Tránh khóa cứng thiết bị vĩnh viễn)**: Nếu gia đình đi du lịch, đổi nhà mạng, mất kết nối hoặc `OGK-Server` bảo trì dài ngày mà Agent dùng `fail_closed` vô thời hạn, trẻ có thể bị khóa máy hoàn toàn và không làm được bài tập/thi trực tuyến.
2. **Ngưỡng `3 ngày` cân bằng giữa chống lách luật và trải nghiệm thực tế**: Trẻ khó có thể tắt mạng liên tục 72 giờ chỉ để lách giới hạn một buổi chơi game (trong 72 giờ đó chính sách cục bộ vẫn khóa chặt và ghi log). Ngược lại, 3 ngày đủ dài để phụ huynh nhận biết thiết bị đã offline trên Dashboard và xử lý sự cố mạng nếu có.
3. **Minh bạch tuyệt đối bằng Audit Log**: Dù nới lỏng sau 3 ngày, mọi sự kiện nới lỏng đều được đánh dấu rõ trên giao diện và đồng bộ vào `audit_logs` khi có mạng lại — phù hợp triết lý *"đồng thuận & đối thoại"* thay vì khóa mù quáng.

---

## 3. Đặc tả các vòng đời & giao thức bắt buộc

### A. Ghép đôi thiết bị (Enrollment)
1. **Phụ huynh tạo mã 8 ký tự (hạn 10 phút)** trên Dashboard:
   - `POST /api/v1/enrollment/codes` (`Authorization: Bearer <parent_jwt>`)
   - Trả về: `{ "code": "K9M4P7Q2", "expiresAt": "...", "expiresInSeconds": 600 }`
2. **Agent gửi mã kèm `device_fingerprint`**:
   - `POST /api/v1/enrollment/pair`
   - Body: `{ "code": "K9M4P7Q2", "deviceFingerprint": "...", "deviceName": "PC-Phòng-học", "osVersion": "Windows 11" }`
   - Server kiểm tra: tồn tại (404), chưa dùng (409), chưa quá 10 phút (410). Hợp lệ -> cấp `deviceId`, `accessToken` JWT ngắn hạn (`30m`) và `refreshToken` dài hạn (`30 ngày`).
3. **Làm mới token (Refresh Token Rotation)**:
   - `POST /api/v1/enrollment/refresh` với `{ "deviceId": "...", "refreshToken": "..." }`.
   - Token cũ bị thu hồi ngay sau khi cấp cặp token mới (chống replay).

### B. Nhịp tim 60 giây (Heartbeat) & Đồng bộ Policy / Ứng dụng thật
- Mỗi `60 giây` (`OGK_HEARTBEAT_INTERVAL_SEC=60`), Agent gọi:
  - `POST /api/v1/agent-sync/heartbeat` (`Authorization: Bearer <agent_access_token>`)
  - Gửi kèm: `deviceId`, `status`, `usedMinutesToday`, `entertainmentRemaining`, `policyVersion`, `offlineBufferedCount`, `graceExpired`, `activeProcesses`, và `activeApps` (danh sách ứng dụng thật cài đặt/đang chạy trên máy trẻ kèm `executablePath` & `sha256`).
- Server tự động hợp nhất `activeApps` thay thế các mục `seed` ban đầu, phát sự kiện `device:snapshot` lên Dashboard Phụ huynh, và trả về `{ "serverTime": "...", "latestPolicyVersion": 5, "policyOutdated": true, "pendingCommands": [...] }`.
- Nếu `policyOutdated == true` (lệch `policy_version`), Agent lập tức gọi `GET /api/v1/agent-sync/policy`, kiểm chứng chữ ký HMAC-SHA256 và cập nhật SQLite WAL cục bộ (`agent_cache.db`).

### C. Lệnh khẩn qua WebSocket (`< 5s` + ACK)
- Phụ huynh gửi lệnh qua `POST /api/v1/devices/{deviceId}/remote-commands` với `type`:
  - Lệnh khẩn: `lock_now` (khóa ngay), `unlock` (mở khóa), `add_minutes_15` (cộng thêm `+15 phút`), `break_15` (cho nghỉ 15 phút), `pause_today` (tạm dừng giới hạn hôm nay), `wipe_child_data` (xóa sạch cache cục bộ), hoặc `rescan_apps` (ép quét lại ứng dụng thật).
- Server lưu lệnh vào DB, đẩy khung JSON `{"type": "emergency:command", "payload": ...}` (hoặc `apps:rescan`) ngay qua kênh WebSocket `/ws/agent/{deviceId}` tới Agent (mục tiêu độ trễ `< 5 giây`).
- Agent áp dụng tức thì vào SQLite cache (`locked_by_parent`, `bonusMinutes`, `active_notice_json`), phản hồi `{"type": "command:ack", ...}` về Server và Server đẩy `remote:command`, `command:ack`, `device:snapshot` lên WebSocket `/ws` của App Phụ huynh.
- Khi `locked_by_parent=true` (hoặc khóa do hết giờ/ngoài khung giờ): Agent đóng ngay các ứng dụng người dùng ngoài trình duyệt, giữ nguyên trình duyệt để trẻ luôn mở được `http://localhost:3000` (xem màn hình khóa cứng + nút **Xin thêm giờ**), đồng thời `LocalDnsProxyServer` (`127.0.0.1:53`) tự phân giải `localhost`/`*.localhost` về `127.0.0.1`/`::1` và chặn mọi tên miền web bên ngoài trừ ngoại lệ an toàn (`*.edu.vn`, `tongdai111.vn`, v.v.).

### D. Chế độ ngoại tuyến & Idempotency
- Khi mất mạng, Agent ghi từng sự kiện (`usage_tick`, `app_blocked`, `web_blocked`, `grace_fail_open`, `grace_recovered`, `clock_tamper_detected`) vào bảng SQLite `buffered_events` với `idempotency_key` duy nhất (`UNIQUE`).
- Khi có mạng trở lại, Agent gửi theo lô tới `POST /api/v1/agent-sync/events/batch`.
- `OGK-Server` ràng buộc `UniqueConstraint("device_id", "idempotency_key")` trên bảng `usage_events`: nếu lô bị gửi trùng do rớt mạng giữa chừng, Server bỏ qua khóa trùng (`duplicateCount`), tuyệt đối **không cộng trùng thời gian sử dụng**.

### E. Local HTTP cho Agent UI (`127.0.0.1` + `X-OGK-Local-Token`)
- `OGK-Agent` bind **duy nhất** tới `127.0.0.1:17890` (`OGK_AGENT_HOST=127.0.0.1`), từ chối mọi IP ngoài loopback và kiểm tra header `X-OGK-Local-Token` bằng `hmac.compare_digest`.
- Endpoints khớp 100% với `src/client/httpClient.ts`:
  - `GET /api/v1/agent/status` -> `AgentStatusResponse`
  - `GET /api/v1/agent/state` -> `OgkStateSnapshot`
  - `POST /api/v1/agent/requests` -> lưu cục bộ và chuyển lên `OGK-Server` (hoặc đệm khi mất mạng)
  - `POST /api/v1/agent/consent/ack`, `POST /api/v1/agent/tasks/{taskId}/complete`, `POST /api/v1/agent/notices/{noticeId}/ack`, `POST /api/v1/agent/block-popups/{popupId}/ack`
  - `POST /api/v1/agent/apps/rescan` (quét lại app thật + đồng bộ heartbeat) & `POST /api/v1/agent/wipe` (xóa cache cục bộ)
  - `GET /api/v1/agent/dns/status`, `POST /api/v1/agent/dns/test`, `POST /api/v1/agent/dns/benchmark`, `GET /api/v1/agent/domain-catalog`, `POST /api/v1/agent/enforcement/{apply|restore}`

### F. Bảng ánh xạ chức năng A–G trên giao diện React
| Mã | Chức năng trên React UI | Endpoint Backend (`OGK-Server` / `OGK-Agent`) |
|----|------------------------|-----------------------------------------------|
| A  | Hồ sơ & Độ tuổi        | `PUT /api/v1/devices/{deviceId}/age-profile`, `PUT .../schedule-matrix` |
| B  | Ứng dụng × Khung giờ   | `PATCH /api/v1/devices/{deviceId}/apps/{appId}`, `POST .../apps/rescan` |
| C  | Thời gian máy          | `GET /api/v1/devices/{deviceId}/state`, `PUT .../category-budgets`, `POST /api/v1/agent-sync/events/batch` |
| D  | Lọc web & SafeSearch   | `PATCH /api/v1/devices/{deviceId}/web-categories/{categoryId}`, `PATCH .../safesearch`, `POST .../dns/{test\|benchmark}` |
| E  | Báo cáo tổng hợp       | `GET /api/v1/devices/{deviceId}/state` (`reports`, `weeklyUsage`), `GET .../audit-logs` |
| F  | Xin – Duyệt & Nhiệm vụ | `POST /api/v1/agent/requests` -> `POST /api/v1/devices/{deviceId}/requests/{requestId}`, `POST/PATCH .../tasks` |
| G  | Điều khiển từ xa       | `POST /api/v1/devices/{deviceId}/remote-commands` (`lock_now`, `unlock`, `add_minutes_15`, `break_15`, `pause_today`) + WSS `/ws/agent/{deviceId}` & `/ws` |

---

## 4. TypeScript Client & Types tương thích nối trực tiếp vào Frontend

Frontend React hiện có trong `src/types.ts`, `src/client/types.ts`, `src/client/httpClient.ts` và `src/client/wsClient.ts` đã bám sát các schema JSON của backend:

```ts
// Khớp với src/client/types.ts & backend/ogk_shared/schemas.py
export type RemoteCommandType =
  | 'break_15'
  | 'pause_today'
  | 'lock_now'
  | 'unlock'
  | 'add_minutes_15';

export interface AgentStatusResponse {
  childName: string;
  childAge?: number;
  deviceName: string;
  dateLabel: string;
  usedMinutesToday: number;
  dailyLimitMinutes: number;
  remainingMinutesToday: number;
  remainingSecondsToday?: number | null;
  entertainmentRemaining: number;
  limitPausedToday: boolean;
  lockedByParent?: boolean;
  quotaLocked?: boolean;
  scheduleLocked?: boolean;
  graceRemainingSeconds?: number;
  profileTier: '6-8' | '9-11' | '12-14';
  profileLabel: string;
  serviceStatus: 'running' | 'paused' | 'locked' | 'offline';
  serviceStatusLabel: string;
  allowedCategories: Array<{
    id: string;
    name: string;
    subtitle: string;
    statusLabel: string;
    statusTone: 'open' | 'warning' | 'closed';
    iconType: 'math' | 'browser' | 'video' | 'game' | 'chat';
  }>;
  blockReasons: Array<{
    kind: 'app' | 'web';
    targetName: string;
    reason: string;
    durationLabel?: string | null;
    unlockHint?: string;
  }>;
  apps: AppRule[];
  remoteNotice: RemoteCommandNotice | null;
  blockedPopups?: BlockedProcessPopup[];
  dnsStats?: DnsProxyStats | null;
  syncedAt: string;
  // Metadata toàn vẹn, ngoại tuyến & công khai
  policyVersion?: number;
  policySignature?: string;
  signatureValid?: boolean;
  visibleIndicatorActive?: boolean;
  offlineGraceDays?: number;
  offlineGraceMode?: 'fail_open' | 'fail_closed';
  graceExpired?: boolean;
  bufferedEventCount?: number;
}

// Kết nối Parent HTTPS + Bearer JWT
// GET  ${serverUrl}/api/v1/devices/${deviceId}/state
// POST ${serverUrl}/api/v1/devices/${deviceId}/remote-commands
// WSS  ${wsUrl}?deviceId=${deviceId} (handshake: { type: 'auth:subscribe', payload: { token, deviceId } })

// Kết nối Agent Local HTTP (không qua login Phụ huynh)
// GET  http://127.0.0.1:${agentPort}/api/v1/agent/status   (header: X-OGK-Local-Token)
// POST http://127.0.0.1:${agentPort}/api/v1/agent/requests (header: X-OGK-Local-Token)
```

---

## 5. Danh sách các file Backend & Tài liệu đã tạo

### Backend Shared & OGK-Server (`/backend/`)
- `backend/requirements.txt` & `backend/pyproject.toml` — Khai báo phụ thuộc Python 3.11+, FastAPI, Uvicorn, SQLAlchemy, PyJWT, cryptography, passlib/argon2, psutil, pytest, pywin32 (Windows).
- `backend/.env.example` — Mẫu biến môi trường (`OFFLINE_GRACE_DAYS=3`, `OFFLINE_GRACE_MODE=fail_open`, `OGK_RETENTION_DAYS=90`, JWT, Local Token, TLS, DNS proxy).
- `backend/ogk_shared/schemas.py`, `activity_events.py`, `binary_hash.py`, `crypto_utils.py`, `domain_catalog.py`, `safety_policy.py` — Pydantic v2 schemas, lược đồ sự kiện 7 trường tối giản, kiểm tra SHA-256 + bảo vệ trình duyệt localhost, mã hóa AES-256-GCM / HMAC-SHA256, danh mục 251 tên miền an toàn & quy tắc miễn trừ an toàn trẻ em.
- `backend/ogk_server/config.py`, `database.py`, `models.py`, `security.py`, `seed.py`, `ws_hub.py`, `services.py`, `dev_cert.py`, `main.py` — Máy chủ FastAPI + SQLite WAL + chứng chỉ HTTPS dev SAN tự động + hợp nhất ứng dụng thật từ Agent + WebSocket realtime `< 5s`.

### OGK-Agent, DNS Proxy & Windows Service (`/backend/ogk_agent/`)
- `backend/ogk_agent/config.py` — Cấu hình `AgentSettings` (`127.0.0.1`, `ProgramData\OGK-Agent`, tự động tin cậy `backend/certs/cert.pem` cho loopback khi dev, `OFFLINE_GRACE_DAYS=3`).
- `backend/ogk_agent/local_store.py` — Bộ nhớ đệm SQLite WAL cục bộ (`agent_state`, `buffered_events`, `local_requests`, `blocked_popups`, nâng cấp rule `seed` -> app thật).
- `backend/ogk_agent/grace_policy.py` — Động cơ đánh giá `fail-open` sau `N = 3` ngày mất mạng + ghi nhận audit event.
- `backend/ogk_agent/dns_proxy.py` — Máy chủ DNS RFC 1035 cục bộ trên `127.0.0.1:53` (UDP/TCP), phân giải nội bộ `localhost`/`*.localhost`, chặn tên miền/tên miền con, cưỡng chế SafeSearch (`CNAME`+`A`) và chặn điểm cuối DoH.
- `backend/ogk_agent/system_enforcer.py` — Sao lưu & chuyển DNS card mạng sang `127.0.0.1`, tắt DoH Chrome/Edge/Firefox bằng chính sách hệ thống và khôi phục nguyên trạng khi tắt/gỡ Agent.
- `backend/ogk_agent/process_monitor.py` — Khám phá ứng dụng thật trên OS (Registry, App Paths, Start Menu/Desktop `.lnk`, `%LOCALAPPDATA%\Programs`, POSIX `.desktop`/`.app`, `psutil`), tính SHA-256 nhị phân, chấm dứt tiến trình vi phạm kèm hộp thoại giải thích, và bảo vệ trình duyệt đang mở `localhost:3000`.
- `backend/ogk_agent/sync_worker.py` — Vòng lặp ghép đôi, làm mới token, heartbeat 60s, tải `/policy` khi lệch version, kiểm chứng HMAC-SHA256, batch sync idempotent, và lắng nghe WebSocket lệnh khẩn / `apps:rescan`.
- `backend/ogk_agent/local_api.py` — Local HTTP API chỉ bind `127.0.0.1` xác thực `X-OGK-Local-Token`.
- `backend/ogk_agent/windows_service.py` & `backend/scripts/{install,uninstall}_child_agent_windows.ps1` — Dịch vụ Windows `LocalSystem` (`OGKAgentService`), cài đặt ACL và chế độ chạy `run-local`.

### Kiểm thử tự động (`/backend/tests/`)
- `backend/tests/conftest.py` — Fixture SQLite WAL tách biệt cho Server & Agent.
- `backend/tests/test_enrollment.py` — Test mã ghép đôi 8 ký tự, hết hạn 10 phút (`410`), chống dùng lại (`409`), và xoay vòng `refresh_token`.
- `backend/tests/test_heartbeat_and_policy.py` — Test heartbeat 60s phát hiện lệch `policy_version`, tự gọi `GET /policy` và cập nhật SQLite WAL cache.
- `backend/tests/test_websocket_commands.py` — Test lệnh khẩn `lock_now`, `unlock`, `add_minutes_15` qua WebSocket live `< 5s` kèm ACK.
- `backend/tests/test_offline_idempotency_and_grace.py` — Test đệm sự kiện offline, batch sync trùng `idempotency_key` và `fail-open` sau `N = 3` ngày.
- `backend/tests/test_local_agent_api.py` — Test `127.0.0.1` + `X-OGK-Local-Token` và gửi yêu cầu khi offline.
- `backend/tests/test_app_and_dns_filtering.py` — Test SHA-256 chống đổi tên tệp thực thi, khám phá app thật trên OS, bảo vệ trình duyệt mở `localhost:3000`, DNS Proxy `localhost`/SafeSearch/DoH/`60` & `50/20` tên miền, và `SystemDnsAndDohEnforcer`.
- `backend/tests/test_screen_time_management.py` — Test 7 yêu cầu thời gian sử dụng (T2–T6/T7–CN, lịch `7×48`, đếm thực loại idle `>5p`, cảnh báo + ân hạn 60s, chống lùi đồng hồ, ngân sách nhóm, thưởng nhiệm vụ).
- `backend/tests/test_safety_invariants.py`, `test_security_privacy_audit.py`, `test_parent_auth.py`, `test_profile_consent_and_reports.py`, `test_agent_runtime_startup.py`, `test_dev_cert.py` — Test miễn trừ an toàn trẻ em, bảo mật 8 lớp / quyền riêng tư / HMAC / audit / xóa 90 ngày, đăng nhập & TOTP, báo cáo đồng bộ, khởi động Agent và cert SAN.

---

## 6. Hướng dẫn chạy Dev, Windows Service (`pywin32`) & Kiểm thử

### A. Chạy Frontend React (cổng `3000`)
```bash
npm install
npm run dev
```

### B. Cài đặt môi trường Python 3.11+ & Chạy `OGK-Server` (Dev)
```bash
cd backend
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
# source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env

# Khởi chạy OGK-Server (FastAPI + Uvicorn)
uvicorn ogk_server.main:app --host 0.0.0.0 --port 8443 --reload
```
*(Nếu chạy HTTPS local bằng mkcert/self-signed cert để nối trực tiếp với trình duyệt, thêm `--ssl-keyfile key.pem --ssl-certfile cert.pem`.)*

### C. Chạy `OGK-Agent` trên máy dev (cục bộ `127.0.0.1:17890`)
```bash
cd backend
# Đặt OGK_LOCAL_TOKEN khớp với token nhập trong giao diện "Máy của Trẻ (Agent)"
set OGK_LOCAL_TOKEN=your-local-agent-token
python -m ogk_agent.windows_service run-local
```

### D. Cài đặt chạy ngầm Windows Service (`SYSTEM`) + Giao diện `localhost:3000`
Chạy **PowerShell với quyền Administrator** trên Windows 10/11:
```powershell
cd C:\path\to\repo\backend
.venv\Scripts\Activate.ps1

# Khuyên dùng: Tự cài OGKAgentService (SYSTEM, có fallback Task Scheduler),
# chuyển DNS sang 127.0.0.1 + tắt DoH, kiểm tra /health + token và chạy ngầm http://localhost:3000/?mode=agent
.\scripts\install_child_agent_windows.ps1 -ServerUrl "https://<IP-SERVER>:8443" -LocalToken "ogk-local-dev-token" -AllowInsecureDevSsl
# (Hoặc truyền -CaCertPath "C:\path\cert.pem" nếu ghim chứng chỉ LAN; xem log tại %ProgramData%\OGK-Agent\logs\agent_service.log)

# Gỡ cài đặt hoàn toàn Agent + giao diện nền localhost:3000 và khôi phục DNS + DoH gốc:
.\scripts\uninstall_child_agent_windows.ps1
```
*(Nếu thao tác thủ công trực tiếp với `pywin32`: dùng `python -m ogk_agent.windows_service --startup auto install`, `start`, `stop`, `remove`, hoặc `sc query OGKAgentService`.)*

### E. Chạy bộ kiểm thử `pytest` cho toàn bộ vòng đời
```bash
cd backend
pytest -v
```
Chạy riêng từng nhóm kịch bản:
```bash
# 1. Enrollment hợp lệ / hết hạn 10 phút / refresh token
pytest -v tests/test_enrollment.py

# 2. Heartbeat 60s & phát hiện lệch policy_version
pytest -v tests/test_heartbeat_and_policy.py

# 3. Lệnh khẩn WebSocket < 5s (lock_now, unlock, add_minutes_15) + ACK
pytest -v tests/test_websocket_commands.py

# 4. Batch sync trùng idempotency_key & Fail-open sau N = 3 ngày
pytest -v tests/test_offline_idempotency_and_grace.py

# 5. Local HTTP 127.0.0.1 + X-OGK-Local-Token cho Agent UI
pytest -v tests/test_local_agent_api.py
```

---

## 7. Ghi nhận hoạt động, Mô hình `1:n:m`, Bảo mật & Quyền riêng tư (`PRIVACY.md`)

### A. Lược đồ 7 trường tối giản & Đồng bộ Phụ huynh ↔ Trẻ
- **Lược đồ sự kiện duy nhất**: `{ ts, device_id, child_id, type, subject, duration_sec, policy_id }` với `type ∈ { app_start, app_stop, domain_query, blocked_app, blocked_domain, quota_warning, locked, unlock_request, override_granted }`.
- Trường `subject` được chuẩn hóa về **tên ứng dụng** hoặc **tên miền gốc cấp hai (`eTLD+1`)** — tuyệt đối không lưu URL đầy đủ, path hay query string.
- **Đồng bộ 2 phía**:
  - Tab **Báo cáo** trên App Phụ huynh và khu vực **“Hôm nay em đã dùng gì”** trên máy Trẻ đọc cùng một nguồn tổng hợp: thời lượng theo ngày & tuần, Top 10 ứng dụng, Top 10 tên miền, số lần bị chặn, và danh sách yêu cầu của trẻ.
  - Dữ liệu lưu trữ tối đa **90 ngày** (`OGK_RETENTION_DAYS=90`) với tác vụ tự động dọn dẹp trên cả Server và Agent; nút **“Xóa toàn bộ dữ liệu của con tôi”** (`DELETE /api/v1/children/{child_id}/data`) xóa sạch dữ liệu trên Server và gửi ngay lệnh khẩn `wipe_child_data` để Agent xóa bộ đệm cục bộ.

### B. Mô hình `1 phụ huynh : n trẻ : m thiết bị`, SLA đồng bộ & Toàn vẹn HMAC
- Hỗ trợ tạo/chuyển nhiều hồ sơ trẻ (`/api/v1/children`) và ghép đôi nhiều thiết bị trên từng trẻ, kèm nút gỡ & thu hồi thiết bị tức thì (`DELETE /api/v1/devices/{device_id}` + `revoked_devices`).
- **Cam kết đồng bộ**:
  - Thay đổi chính sách trên Dashboard có hiệu lực trên máy trẻ qua `AgentSyncWorker` / WebSocket trong vòng **≤ 60 giây**.
  - Lệnh khẩn (`lock_now`, `unlock`, `add_minutes_15`, `pause_today`, `wipe_child_data`) được đẩy qua WebSocket trong vòng **< 5 giây** kèm ACK.
- **Chống giả mạo chính sách**: Mỗi bản chính sách mang `policyVersion` tăng đơn điệu và chữ ký **HMAC-SHA256 (`policySignature`)**; Agent kiểm chứng chữ ký trước khi lưu hoặc áp dụng và từ chối mọi gói chính sách bị sửa đổi.
- **Nhật ký kiểm toán đầy đủ**: Mọi thay đổi đều ghi nhận `actor`, `createdAt`, `actorIp`, `oldValue`, `newValue` — trẻ được quyền xem minh bạch toàn bộ nhật ký này.

### C. Ma trận bảo mật 8 lớp & Cam kết Anti-Stalkerware
Xem chi tiết từng trường dữ liệu tại [`PRIVACY.md`](./PRIVACY.md) và script triển khai đặc quyền Windows tại [`backend/scripts/install_child_agent_windows.ps1`](./backend/scripts/install_child_agent_windows.ps1):
1. **Xác thực phụ huynh**: Hash mật khẩu Argon2id / scrypt (`passlib`), tối thiểu 10 ký tự, khóa tạm 15 phút sau 5 lần sai, giới hạn tần suất theo IP, hỗ trợ TOTP 2FA.
2. **Phiên làm việc**: Cookie `HttpOnly`, `Secure`, `SameSite=Lax` (hạn 12 giờ), hủy phiên phía máy chủ khi đăng xuất (`POST /api/v1/auth/logout`), chống CSRF (`X-CSRF-Token` + `Origin`/`Host`).
3. **Kênh truyền**: TLS 1.2+ bắt buộc; Agent ghim chứng chỉ/SPKI SHA-256 (`OGK_SERVER_CERT_SHA256`) và từ chối nếu không khớp.
4. **Định danh thiết bị**: Access token 15 phút + refresh token xoay vòng gắn `device_id` + danh sách thu hồi `revoked_devices`.
5. **Dữ liệu lưu trữ**: Mã hóa trường nhạy cảm bằng AES-256-GCM (kèm DPAPI trên Windows), băm SHA-256 bí mật thiết bị, không hardcode khóa.
6. **Phân quyền RBAC**: 3 vai trò `parent`, `child-view`, `admin`; kiểm tra quyền sở hữu ngay tại tầng truy vấn DB chống IDOR.
7. **Đặc quyền cục bộ**: Tài khoản trẻ không nằm trong `Administrators`; ACL thư mục Agent chỉ cho `SYSTEM` và `Administrators` ghi.
8. **Chống lạm dụng**: Không có chế độ ẩn; nếu không hiển thị được chỉ báo công khai (`OGK_REQUIRE_VISIBLE_INDICATOR=true`), Agent tự dừng dịch vụ.

