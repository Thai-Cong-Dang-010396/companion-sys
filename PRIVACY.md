# Chính sách Quyền riêng tư, Tối giản Dữ liệu & Phạm vi Sử dụng Hợp pháp — Người Bạn Đồng Hành (`OGK`)

Tài liệu này mô tả đầy đủ lược đồ dữ liệu được thu thập, mục đích sử dụng của từng trường, thời hạn lưu trữ, phân quyền truy cập, các trường đã loại bỏ theo nguyên tắc tối giản dữ liệu, và **phạm vi sử dụng hợp pháp** của hệ thống **Người Bạn Đồng Hành (`OGK`)**.

---

## 1. Bảng ánh xạ Trường dữ liệu ↔ Mục đích ↔ Thời hạn lưu ↔ Ai xem được

### 1A. Lược đồ sự kiện hoạt động tối giản (chỉ đúng 7 trường)

Mọi sự kiện hoạt động truyền giữa `OGK-Agent` và `OGK-Server` chỉ được phép mang **đúng 7 trường** dưới đây (`extra="forbid"` ở tầng Pydantic và `CHECK` / schema cố định ở SQLite):

| Trường dữ liệu | Kiểu & Lược đồ | Mục đích | Thời hạn lưu | Ai xem được |
|---|---|---|---|---|
| `ts` | ISO-8601 UTC timestamp | Sắp xếp sự kiện theo ngày/tuần, tính biểu đồ thời lượng theo ngày và theo tuần, tự động xóa khi quá 90 ngày | **90 ngày** (tự động xóa trên Server & Agent; xóa ngay khi bấm *Xóa toàn bộ dữ liệu của con tôi*) | Phụ huynh sở hữu (`parent`), Trẻ xem báo cáo của chính mình (`child-view`), Quản trị hệ thống (`admin`) |
| `device_id` | Chuỗi định danh thiết bị (`dev-...`) | Phân biệt số liệu khi một trẻ có nhiều thiết bị (`1:n:m`) và liên kết đúng bộ đếm của thiết bị đó | **90 ngày** trên bảng sự kiện; tồn tại đến khi phụ huynh gỡ/thu hồi thiết bị | Phụ huynh sở hữu (`parent`), Trẻ thuộc hồ sơ (`child-view`), `OGK-Agent` của thiết bị đó, `admin` |
| `child_id` | Chuỗi định danh hồ sơ trẻ (`child-...`) | Tổng hợp thời lượng ngày/tuần theo từng hồ sơ trẻ và hỗ trợ xóa sạch đồng loạt dữ liệu theo trẻ | **90 ngày** trên bảng sự kiện; tồn tại đến khi phụ huynh xóa hồ sơ trẻ | Phụ huynh sở hữu (`parent`), Trẻ thuộc hồ sơ (`child-view`), `admin` |
| `type` | Enum: `app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request`, `override_granted` | Phân loại loại sự kiện để vẽ thống kê thời lượng, đếm số lần bị chặn, cảnh báo hạn mức và lịch sử mở khóa | **90 ngày** (tự động xóa định kỳ & xóa ngay theo yêu cầu) | Phụ huynh sở hữu (`parent`), Trẻ (`child-view` — hiển thị qua màn hình *Hôm nay em đã dùng gì*), `admin` |
| `subject` | Tên tiến trình/ứng dụng hoặc **tên miền cấp hai (`eTLD+1`)** — ví dụ `olm.vn`, `roblox.com` | Hiển thị Top 10 ứng dụng và Top 10 tên miền gốc để gia đình trao đổi thói quen dùng máy mà **không lưu URL đầy đủ** | **90 ngày** (tự động xóa định kỳ & xóa ngay theo yêu cầu) | Phụ huynh sở hữu (`parent`), Trẻ (`child-view`), `admin` |
| `duration_sec` | Số nguyên không âm (`>= 0`, giây) | Tính tổng thời lượng sử dụng thực theo ngày, theo tuần và biểu đồ nhóm ứng dụng | **90 ngày** (tự động xóa định kỳ & xóa ngay theo yêu cầu) | Phụ huynh sở hữu (`parent`), Trẻ (`child-view`), `admin` |
| `policy_id` | Chuỗi phiên bản/ID chính sách (ví dụ `pol-v3`) | Đối chiếu chính sách nào đang có hiệu lực khi xảy ra cảnh báo, khóa máy hoặc chặn truy cập | **90 ngày** trên bảng sự kiện (tự động xóa định kỳ & xóa ngay theo yêu cầu) | Phụ huynh sở hữu (`parent`), Trẻ (`child-view`), `admin` |

### 1B. Hồ sơ, Thiết bị, Xác thực, Chính sách & Nhật ký kiểm toán

| Trường dữ liệu | Kiểu & Lược đồ | Mục đích | Thời hạn lưu | Ai xem được |
|---|---|---|---|---|
| `parent_users.username / email / full_name` | Chuỗi định danh tài khoản phụ huynh | Đăng nhập bảng điều khiển phụ huynh, phân biệt vai trò (`parent`, `child-view`, `admin`) | Đến khi xóa tài khoản | Chủ tài khoản, `admin` |
| `parent_users.password_hash` | Hash Argon2id / scrypt (`passlib`) | Xác thực mật khẩu an toàn, chống lộ mật khẩu gốc | Đến khi đổi mật khẩu hoặc xóa tài khoản | Không ai xem được giá trị gốc (chỉ hệ thống xác thực kiểm chứng) |
| `parent_users.totp_secret` | Chuỗi Base32 mã hóa **AES-256-GCM** | Xác thực 2 yếu tố TOTP (tùy chọn tăng cường) | Đến khi tắt 2FA hoặc xóa tài khoản | Chỉ hệ thống giải mã trong bộ nhớ khi kiểm tra mã OTP 6 số |
| `parent_sessions.csrf_token_hash / expires_at / revoked` | Hash SHA-256 CSRF token + hạn **12 giờ** | Duy trì cookie phiên `HttpOnly; Secure; SameSite=Lax`, chống CSRF và hủy phiên khi đăng xuất | **12 giờ** (hết hạn tự động hoặc hủy ngay khi `POST /api/v1/auth/logout`) | Chỉ máy chủ xác thực phiên |
| `child_profiles.id / name / age / age_tier` | Hồ sơ trẻ (`1 phụ huynh : n trẻ`) | Gắn chế độ theo độ tuổi (`6–8`, `9–11`, `12–14`) và liên kết `m` thiết bị cho từng bé | Đến khi phụ huynh xóa hồ sơ trẻ | Phụ huynh sở hữu (`parent`), Trẻ (`child-view`), `admin` |
| `devices.device_fingerprint_hash` | Băm **SHA-256** phần cứng thiết bị (không lưu raw fingerprint) | Nhận diện thiết bị khi tái ghép đôi và chống giả mạo token giữa các máy | Đến khi gỡ/thu hồi thiết bị (`DELETE /api/v1/devices/{device_id}`) | Chỉ hệ thống đối chiếu ở backend |
| `devices.policy_hmac_key` | Khóa HMAC-SHA256 mã hóa **AES-256-GCM** (server) / **DPAPI + AES-GCM** (agent) | Ký số toàn vẹn (`policySignature`) cho mỗi phiên bản chính sách (`policyVersion`) để Agent từ chối chính sách bị sửa đổi | Đến khi thu hồi hoặc xoay khóa thiết bị | Không hiển thị ra UI; chỉ Server & Agent đã ghép đôi sử dụng |
| `device_app_rules (app_id, name, executable_names, executable_paths, sha256_hashes, source, running_now)` | Danh mục ứng dụng thật trên OS & mã băm nhị phân `SHA-256` | Lập danh sách ứng dụng có thật trên máy trẻ để phụ huynh bật/tắt theo khung giờ và phát hiện tệp thực thi bị đổi tên (không đọc nội dung tệp hay tiêu đề cửa sổ) | Tới khi gỡ thiết bị hoặc xóa dữ liệu trẻ | Phụ huynh sở hữu (`parent`), Trẻ xem danh sách quy tắc áp dụng (`child-view`), `OGK-Agent` |
| `device_refresh_tokens.token_hash / revoked` | Hash SHA-256 refresh token + danh sách thu hồi `revoked_devices` | Cấp lại access token **15 phút** cho Agent và chặn vĩnh viễn thiết bị đã bị phụ huynh gỡ | Tối đa 30 ngày hoặc vô hiệu ngay khi thiết bị bị thu hồi | Chỉ máy chủ cấp phát token |
| `child_requests (title, reason, status, minutes_delta)` | Yêu cầu xin thêm giờ / mở app hoặc tên miền của trẻ | Kênh đối thoại minh bạch giữa con và bố mẹ | **90 ngày** (hoặc xóa ngay khi bấm *Xóa toàn bộ dữ liệu của con tôi*) | Phụ huynh sở hữu, Trẻ thuộc hồ sơ, `admin` |
| `audit_logs (actor, actor_ip, action, old_value, new_value, created_at)` | Nhật ký kiểm toán mọi thay đổi chính sách & hồ sơ | Minh bạch hoàn toàn: ai sửa, lúc nào, từ IP nào, giá trị cũ → mới; con được quyền xem lại | **90 ngày** trên báo cáo thiết bị (hoặc xóa ngay khi bấm *Xóa toàn bộ dữ liệu của con tôi*) | Phụ huynh sở hữu (`parent`), **Trẻ được quyền xem công khai (`child-view` & Agent UI)**, `admin` |

---

## 2. Các trường dữ liệu ĐÃ LOẠI BỎ (nguyên tắc tối giản)

Mọi dữ liệu không có mục đích trực tiếp cho cân bằng thời lượng và lọc theo danh mục an toàn đều bị **cấm thu thập và loại bỏ khỏi lược đồ**:

1. **URL đầy đủ, đường dẫn (`/path`), tham số truy vấn (`?q=...`), đoạn hash (`#...`)**: Loại bỏ hoàn toàn ngay tại tầng thu thập (`normalize_activity_subject` / `extract_second_level_domain`). Chỉ giữ lại tên miền gốc cấp hai (`eTLD+1`, ví dụ `google.com`, `olm.vn`).
2. **Tiêu đề cửa sổ (`window title`), nội dung trang web, nội dung tin nhắn / bài viết**: Không thu thập, không giải mã HTTPS (không MITM proxy).
3. **Thao tác phím (`keylogger`), lịch sử clipboard**: Tuyệt đối không thu thập.
4. **Ảnh chụp màn hình, webcam, ghi âm micro**: Tuyệt đối không thu thập hay có API truy cập.
5. **Dấu vân tay phần cứng thô (`raw device fingerprint`)**: Chỉ lưu hàm băm một chiều SHA-256 (`device_fingerprint_hash`).

---

## 3. Thời hạn lưu trữ 90 ngày & Cơ chế Xóa đồng thời (Server + Agent)

- **Tác vụ tự động xóa sau 90 ngày (`OGK_RETENTION_DAYS=90`)**:
  - Trên **OGK-Server**: tác vụ nền định kỳ (`purge_expired_activity_data`) xóa toàn bộ `activity_events`, `usage_events`, `child_requests`, `task_rewards`, `remote_commands`, `audit_logs` cũ hơn 90 ngày.
  - Trên **OGK-Agent**: tác vụ nền trong `AgentSyncWorker` (`purge_expired_records`) xóa sạch dữ liệu cũ hơn 90 ngày trong SQLite cục bộ (`agent_cache.db`).
- **Nút “Xóa toàn bộ dữ liệu của con tôi”**:
  - Phụ huynh gọi `DELETE /api/v1/children/{child_id}/data`.
  - Server xóa ngay lập tức toàn bộ lịch sử hoạt động, yêu cầu, nhiệm vụ, nhật ký và đặt bộ đếm ngày về `0` cho tất cả thiết bị thuộc trẻ đó.
  - Server lập tức đẩy lệnh khẩn `wipe_child_data` qua WebSocket (trong vòng `< 5 giây`) và hàng đợi lệnh đồng bộ để `OGK-Agent` gọi `wipe_child_data()` xóa sạch bộ đệm SQLite cục bộ của trẻ đồng thời.

---

## 4. Bảo mật truyền tải, lưu trữ & Phân quyền chống IDOR

- **Xác thực phụ huynh**: Hash mật khẩu bằng **Argon2id** (hoặc `scrypt` qua `passlib`), tối thiểu 10 ký tự, khóa tạm **15 phút** sau **5 lần nhập sai**, giới hạn tần suất theo IP và hỗ trợ **TOTP 2FA**.
- **Phiên làm việc**: Cookie `HttpOnly`, `Secure`, `SameSite=Lax` với hạn **12 giờ**; `POST /api/v1/auth/logout` hủy phiên tức thì trên cơ sở dữ liệu máy chủ; bảo vệ mọi thao tác ghi bằng CSRF token (`X-CSRF-Token`) + đối chiếu `Origin`/`Host`.
- **Kênh truyền**: TLS 1.2+ bắt buộc; `OGK-Agent` thực hiện **ghim chứng chỉ / SPKI SHA-256 (`OGK_SERVER_CERT_SHA256`)** cho cả HTTP và WebSocket và từ chối kết nối nếu chứng chỉ không khớp.
- **Định danh thiết bị**: Access token của Agent có hạn **15 phút** kèm xoay vòng `refresh_token`, gắn chặt với `device_id` và kiểm tra bảng thu hồi `revoked_devices` trên mọi request.
- **Mã hóa khi lưu trữ**: Các trường nhạy cảm (`totp_secret`, `policy_hmac_key`, `access_token`, `refresh_token`) được mã hóa bằng **AES-256-GCM** (và bảo vệ thêm bằng **Windows DPAPI** trên Agent Windows); khóa đọc từ biến môi trường / DPAPI / tệp quyền `0600`, không hardcode trong mã nguồn.
- **Toàn vẹn chính sách**: Mỗi thay đổi tăng `policyVersion` đơn điệu và ký **HMAC-SHA256 (`policySignature`)**; Agent kiểm tra chữ ký trước khi áp dụng và từ chối mọi bản tin bị chỉnh sửa.
- **Phân quyền (RBAC) & Chống IDOR**: Hỗ trợ 3 vai trò `parent`, `child-view`, `admin`; kiểm tra quyền sở hữu (`parent_id`, `child_id`) trực tiếp trong câu truy vấn cơ sở dữ liệu chứ không chỉ ẩn nút trên giao diện.

---

## 5. Phạm vi sử dụng hợp pháp & Chống lạm dụng (Anti-Stalkerware Commitment)

1. **Phạm vi sử dụng hợp pháp duy nhất**: **Người Bạn Đồng Hành (`OGK`)** chỉ được phép sử dụng bởi phụ huynh hoặc người giám hộ hợp pháp để quản lý thời gian dùng máy và an toàn mạng cho **trẻ vị thành niên (dưới 18 tuổi) trong phạm vi hộ gia đình** trên thiết bị gia đình sở hữu/quản lý.
2. **Nghiêm cấm sử dụng để theo dõi người lớn hoặc cài đặt bí mật**: Mọi hành vi sử dụng phần mềm để giám sát vợ/chồng, nhân viên, hoặc người trưởng thành khi không có quyền giám hộ hợp pháp đều bị nghiêm cấm và đi ngược lại thiết kế kỹ thuật của sản phẩm.
3. **Không có chế độ ẩn (`No Stealth Mode`)**:
   - Sản phẩm **không hỗ trợ** cờ `--stealth`, `--hidden`, hay chạy ngầm giấu giao diện. Nếu phát hiện tùy chọn ẩn, `OGK-Agent` sẽ từ chối khởi động ngay lập tức.
   - Khi chạy bình thường, giao diện Máy của Trẻ hiển thị rõ ràng trạng thái đồng hành, đồng hồ đếm ngược, quy tắc hiện hành, thông báo từ bố mẹ, màn hình khóa kèm nút xin thêm giờ và liên kết xem nhật ký thay đổi (giữ giao diện sạch sẽ cho trẻ, không phơi bày nhật ký kỹ thuật hệ thống). **Nếu cờ công khai bị tắt hoặc không xác nhận được chỉ báo (`OGK_REQUIRE_VISIBLE_INDICATOR=true`), `OGK-Agent` sẽ tự động dừng dịch vụ.**
4. **Giới hạn đặc quyền cục bộ trên Windows**:
   - Tài khoản đăng nhập của trẻ **không** được phép thuộc nhóm `Administrators`.
   - Thư mục cấu hình và dữ liệu cục bộ của Agent (`C:\ProgramData\OGK-Agent`) được thiết lập ACL chỉ cho phép `NT AUTHORITY\SYSTEM` và `BUILTIN\Administrators` ghi/sửa.
5. **Bảo toàn liên lạc khẩn cấp**: Ngay cả khi khóa máy do hết hạn mức hay ngoài khung giờ, cuộc gọi khẩn cấp của hệ điều hành và đầu số trợ giúp trẻ em (**111, 112, 113, 114, 115**) cùng cổng thông tin trường học (`*.edu.vn`) không bao giờ bị chặn.
