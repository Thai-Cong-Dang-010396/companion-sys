# Kiến trúc & Luồng hoạt động — Quản lý Thời gian Sử dụng (Screen Time Management)

Tài liệu này mô tả chi tiết luồng dữ liệu, máy trạng thái, cơ chế chống gian lận và cách kiểm chứng cho **7 yêu cầu quản lý thời gian sử dụng** trong hệ thống **Người Bạn Đồng Hành (`OGK`)** giữa **App Phụ huynh (React)**, **`OGK-Server` (FastAPI/SQLite WAL)** và **`OGK-Agent` (LocalService + Local UI)**.

---

## Tổng quan kiến trúc 3 lớp

```text
+---------------------------+        HTTPS + JWT + WSS         +---------------------------+
|   App Phụ huynh (React)   | <------------------------------> |    OGK-Server (FastAPI)   |
| - Hạn mức T2–T6 / T7–CN   |                                  | - PolicyBundle + version  |
| - Ma trận lịch tuần 7×48  |                                  | - TaskReward + AuditLog   |
| - Ngân sách nhóm ứng dụng |                                  | - Lệnh Khóa / Mở / +15p   |
| - Giao & duyệt nhiệm vụ   |                                  +-------------+-------------+
+---------------------------+                                                ^
                                              HTTPS Heartbeat (60s)          |
                                              WSS /ws/agent (<5s)            |
                                              Batch Events (Idempotent)      v
+---------------------------+    HTTP 127.0.0.1 + LocalToken   +---------------------------+
|    Máy của Trẻ (React)    | <------------------------------> |  OGK-Agent (Python/SQLite)|
| - Đếm ngược thực từng giây|                                  | - Monotonic Tick Loop 2s  |
| - Cảnh báo 10 / 5 / 1 phút|                                  | - OS Idle GetLastInputInfo|
| - Thanh đếm ân hạn 60 giây|                                  | - Anti-Clock-Tamper Guard |
| - Màn khóa cứng + Xin giờ |                                  | - 7×48 Slot + Lock App/DNS|
+---------------------------+                                  +---------------------------+
```

> **Nguyên tắc an toàn bất biến (Safety Invariant):** Dù khóa do hết hạn mức ngày, ngoài khung giờ 7×48, khóa nhóm ứng dụng hay lệnh khóa từ xa, hệ thống **không bao giờ** chặn cuộc gọi khẩn cấp của hệ điều hành (`112`, `113`, `114`, `115`), Tổng đài quốc gia bảo vệ trẻ em (`111`) và cổng thông tin trường học (`*.edu.vn`).

---

## Luồng 1: Hạn mức theo ngày (Ngày thường T2–T6 & Cuối tuần T7–CN)

1. **Cấu hình trên App Phụ huynh (`Hồ sơ & Độ tuổi`):**
   - Phụ huynh chọn nhóm tuổi hoặc chỉnh trực tiếp `weekdayLimitMinutes` (Thứ 2 – Thứ 6) và `weekendLimitMinutes` (Thứ 7 – Chủ nhật), ví dụ `90` phút ngày thường hoặc `3` phút để kiểm thử nhanh.
   - Có tùy chọn `resetUsageToday` để đặt lại bộ đếm hôm nay về `0` khi kiểm chứng.
2. **Lưu, đồng bộ Policy & Lệnh khẩn từ xa (`+15 phút`, `Khóa máy ngay`, `Mở khóa máy`):**
   - Khi lưu hồ sơ (`PUT /api/v1/devices/{deviceId}/age-profile`), `OGK-Server` tăng `policy_version`, ký HMAC-SHA256, ghi `AuditLog`, đặt `consentPending = true` và đẩy WebSocket xuống `OGK-Agent`.
   - Hàm `compute_effective_daily_limit(policy, local_now)` chọn `weekendLimitMinutes` nếu `weekday() >= 5` (T7/CN) hoặc `weekdayLimitMinutes` nếu T2–T6, rồi cộng thêm `bonusMinutes`.
   - Trên App Phụ huynh (cả thanh tóm tắt Tổng quan lẫn thẻ **Điều khiển từ xa**), phụ huynh có nút bấm trực tiếp **Cộng thêm `+15 phút` (`add_minutes_15`)**, **Khóa máy ngay (`lock_now`)** và **Mở khóa (`unlock`)**: khi gửi `add_minutes_15`, `bonusMinutes` tăng thêm `15` phút và nếu máy đang bị `quotaLocked` hoặc `lockedByParent` mà tổng thời gian mới lớn hơn đã dùng, hệ thống tự động mở khóa và đồng bộ ngay (`< 5s`) xuống `OGK-Agent`.
3. **Thực thi khóa đúng hạn, đồng hồ đếm ngược thực từng giây & Khóa cứng trên Máy của Trẻ:**
   - Trong `OGK-Agent`, vòng lặp `advance_usage_tick` tích lũy `active_seconds_today` từng giây theo `time.monotonic()` và trả về `remainingSecondsToday` chính xác từng giây cho giao diện Máy của Trẻ (`ChildAgent.tsx` đếm ngược 1 giây/lần khi không tạm dừng và tự khớp lại theo `remainingSecondsToday` ngay khi có lệnh khóa, mở khóa hoặc `+15 phút`).
   - Khi `active_seconds_today >= eff_limit * 60`, Agent chuyển sang 60 giây ân hạn (nếu `apply_grace=True`) rồi khóa cứng (`quotaLocked = True`). Khi máy bị khóa (`lockedByParent`, `quotaLocked`, hoặc `scheduleLocked`), giao diện Máy của Trẻ hiển thị màn hình khóa toàn trang kèm nút **"Xin thêm giờ"** và các liên kết ngoại lệ an toàn; phía OS, `OGK-Agent` đóng các ứng dụng người dùng ngoài trình duyệt và `LocalDnsProxyServer` (`127.0.0.1:53`) chặn toàn bộ website bên ngoài trừ `localhost` (để giữ `http://localhost:3000` luôn hoạt động) và các miền trường học/bảo vệ trẻ em (`*.edu.vn`, `tongdai111.vn`).

---

## Luồng 2: Ma trận lịch tuần cho phép/khóa độ phân giải 30 phút (7×48)

1. **Cấu trúc dữ liệu:**
   - `scheduleMatrix`: mảng 2 chiều `7 × 48` phần tử `boolean` (`7` ngày `T2..CN`, mỗi ngày `48` ô `30` phút từ `00:00` đến `23:30`).
   - Ánh xạ thời gian thực:
     - `dayIdx = local_now.weekday()` (`0` = Thứ 2 ... `6` = Chủ nhật).
     - `slotIdx = local_now.hour * 2 + (1 if local_now.minute >= 30 else 0)`.
     - Nếu `scheduleMatrix[dayIdx][slotIdx] == False` -> ngoài khung giờ cho phép.
2. **Đảm bảo khóa trong `≤ 5 giây`:**
   - Khi phụ huynh lưu lưới (`PUT /api/v1/devices/{deviceId}/schedule-matrix`), Server đẩy `policy:updated` qua WebSocket `/ws/agent/{device_id}` tới Agent ngay lập tức (`< 1s`).
   - Vòng lặp `_usage_quota_loop` trong `sync_worker.py` chạy chu kỳ **`2.0 giây`** (và `OgkMockAdapter` cũng tick mỗi `1.0 giây`), kiểm tra `is_schedule_slot_allowed(scheduleMatrix, local_now)`.
   - Ngay khi bước vào ô bị khóa (tối đa `2 giây`, luôn `≤ 5 giây`), Agent đặt `schedule_locked = True`, tạm dừng đếm thời gian dùng máy, phát sự kiện `schedule_locked`, khóa tiến trình giải trí và hiển thị banner thông báo rõ ràng.

---

## Luồng 3: Đếm thời gian sử dụng thực & Độ chính xác (≤ ±30 giây/giờ)

1. **Tích lũy đơn điệu không trôi (`time.monotonic()`):**
   - `sync_worker.py` đo khoảng trôi giữa 2 tick bằng `now_mono - prev_mono` với biến tích lũy phần dư số thực (`mono_acc`).
   - Phần nguyên giây (`whole = int(mono_acc)`) được đưa vào `advance_usage_tick(whole)`, phần lẻ giữ lại cộng dồn cho tick sau. Nhờ vậy trong `3600 giây` (1 giờ), sai số lượng tử tối đa chỉ `< 2 giây` (vượt chuẩn yêu cầu `≤ ±30 giây/giờ`).
2. **Không tính khi máy khóa hoặc không có thao tác `> 5 phút` (`> 300 giây`):**
   - `process_monitor.get_os_idle_seconds()` gọi API Windows `user32.GetLastInputInfo` + `kernel32.GetTickCount64` để lấy thời gian rỗi thực tế từ thao tác bàn phím/chuột gần nhất (trên Linux/môi trường test hỗ trợ `idle_seconds_override`).
   - Điều kiện đếm `counting_active`:
     ```text
     counting_active = (not locked_by_parent)
                       and (not quota_locked)
                       and (not schedule_locked)
                       and (not limit_paused_today)
                       and (not fail_open_active)
                       and (idle_seconds <= 300)
     ```
   - Khi `idle_seconds > 300`, `isIdlePaused = True`: bộ đếm dừng hẳn và UI hiển thị `"Đang tạm dừng đồng hồ: Máy không có thao tác quá 5 phút"`.

---

## Luồng 4: Cảnh báo trước 10, 5 và 1 phút + Khoảng ân hạn 60 giây lưu bài

1. **Các mốc cảnh báo tiến dần (`activeWarningLevel`):**
   - Mỗi tick, `compute_warning_level(remaining_seconds, grace_remaining, quota_locked, paused_or_locked)` xác định ngưỡng:
     - `remaining_seconds <= 600` (`10 phút`) -> mức `10`
     - `remaining_seconds <= 300` (`5 phút`) -> mức `5`
     - `remaining_seconds <= 60` (`1 phút`) -> mức `1`
   - Mỗi mốc chỉ phát thông báo mới 1 lần mỗi ngày (`warned_levels_json`) để tránh làm phiền lặp lại, đồng thời hiển thị banner cảnh báo trên máy trẻ.
2. **Máy trạng thái 60 giây ân hạn (`graceRemainingSeconds`):**
   - Khi `active_seconds_today` chạm `eff_limit * 60` lần đầu (với `apply_grace=True`), máy **chưa khóa cứng ngay**:
     - `grace_remaining_seconds` được khởi tạo `= 60`, `activeWarningLevel = 0`, `quotaLocked = False`.
     - Sự kiện `grace_started` được đẩy về Server và UI trẻ hiện thanh đếm ngược đỏ/cam `"Ân hạn lưu bài: Còn XX giây trước khi khóa máy!"`.
   - Trong 60 giây tiếp theo, mỗi giây `grace_remaining_seconds` giảm dần về `0` mà không tăng thêm `usedMinutesToday`.
   - Khi `grace_remaining_seconds == 0`, Agent kích hoạt khóa cứng `quota_locked = True`, gửi `grace_expired` + `quota_locked` và khóa các app ngoài danh mục ngoại lệ.

---

## Luồng 5: Chống chỉnh đồng hồ hệ thống để kéo dài thời gian

1. **Cơ chế phát hiện 2 đồng hồ (Wall-Clock vs Monotonic Clock):**
   - Agent lưu cặp dấu thời gian của tick trước trong SQLite WAL: `last_wall_epoch` (`time.time()`) và `last_monotonic_sec` (`time.monotonic()`).
   - Ở mỗi tick:
     - `wall_delta = current_epoch - last_wall_epoch`
     - `mono_delta = mono_now - last_mono`
   - **Phát hiện lùi đồng hồ (`wall_delta < -30s`)** hoặc **lệch pha bất thường (`|wall_delta - mono_delta| > 120s`)** (ví dụ trẻ chỉnh lùi đồng hồ Windows `-3 giờ = -10800s`):
     1. Agent **bác bỏ** thời gian hệ thống vừa nhảy; thay vào đó tính `trusted_epoch = last_wall_epoch + mono_delta`.
     2. **Giữ nguyên `usage_date`, `active_seconds_today`, `used_minutes_today` và `quota_locked`** — tuyệt đối không reset ngày mới và không tăng thêm hạn mức.
     3. Tăng `clock_tamper_count`, tạo thông báo cảnh báo bảo mật và đẩy sự kiện **`clock_tamper_detected`** lên `OGK-Server` để hiển thị banner cảnh báo đỏ trên App Phụ huynh + ghi vào `audit_logs`.

---

## Luồng 6: Ngân sách độc lập theo nhóm ứng dụng

1. **Cấu hình mặc định & tùy chỉnh (`PUT /api/v1/devices/{deviceId}/category-budgets`):**
   - Hỗ trợ 4 nhóm tương ứng với danh mục ứng dụng:
     - `Học tập`: `dailyLimitMinutes = null` (**Không giới hạn**)
     - `Trình duyệt`: `120` phút (tùy chỉnh được hoặc đặt Không giới hạn)
     - `Giải trí`: `60` phút
     - `Game`: `45` phút
2. **Hai (hoặc nhiều) bộ đếm độc lập hoạt động song song:**
   - Agent lưu `category_seconds_json` (`{"Học tập": 1800, "Game": 2700, ...}`).
   - `process_monitor.detect_active_category()` xác định ứng dụng đang mở thuộc nhóm nào (`activeCategory`) để cộng giây riêng cho nhóm đó mà không ảnh hưởng nhóm khác.
   - Khi nhóm `Game` đạt `45 * 60 = 2700s`, chỉ `Game` chuyển sang `locked = True` (sự kiện `category_locked`), tiến trình game bị chặn trong khi nhóm `Học tập` (không giới hạn) vẫn chạy bình thường và bộ đếm riêng của `Học tập` vẫn hoạt động độc lập.

---

## Luồng 7: Cơ chế thưởng giờ khi hoàn thành nhiệm vụ do phụ huynh giao

1. **Phụ huynh tạo nhiệm vụ (`POST /api/v1/devices/{deviceId}/tasks`):**
   - Nhập tiêu đề, mô tả, số phút thưởng `rewardMinutes` (1–240 phút). Nhiệm vụ có trạng thái `assigned` và đồng bộ xuống máy trẻ qua `PolicyBundle`.
2. **Trẻ hoàn thành & gửi xác nhận (`POST /api/v1/agent/tasks/{taskId}/complete` -> `/api/v1/agent-sync/tasks/{taskId}/complete`):**
   - Trẻ nhập ghi chú (tùy chọn) và bấm `"Báo đã hoàn thành (+XXp)"` -> trạng thái chuyển thành `submitted`.
3. **Phụ huynh duyệt & cộng thưởng (`PATCH /api/v1/devices/{deviceId}/tasks/{taskId}/review`):**
   - Khi `decision == "approved"`:
     - Nhiệm vụ chuyển sang `approved`.
     - `bonusMinutes += task.rewardMinutes`, `entertainmentRemaining += task.rewardMinutes`.
     - Nếu máy đang bị `quotaLocked` và tổng hạn mức mới `eff_limit > usedMinutesToday`, hệ thống **tự động mở khóa (`quotaLocked = False`)**, ghi vào `auditLogs` và đẩy `policy:updated` / `device:snapshot` xuống máy trẻ ngay lập tức.

---

## Kiểm thử tự động

File kiểm thử cho cả 7 yêu cầu trên nằm tại `backend/tests/test_screen_time_management.py`.
Chạy bằng `pytest`:

```bash
cd backend
pytest -v tests/test_screen_time_management.py
```
