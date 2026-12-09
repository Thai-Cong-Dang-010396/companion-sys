from __future__ import annotations

import json
import uuid

from sqlalchemy.orm import Session

from ogk_server.config import ServerSettings
from ogk_server.models import (
    ChildProfileModel,
    ChildRequestModel,
    Device,
    DeviceAppRule,
    DeviceWebCategory,
    ParentUser,
)
from ogk_server.security import hash_password, needs_password_rehash, verify_password
from ogk_shared.schemas import (
    AgeProfileOptionSchema,
    AgeTierId,
    CategoryDistributionItemSchema,
    ParentReportSummarySchema,
    TopWeeklyAppItemSchema,
    WeeklyUsageDaySchema,
    utc_now,
)

DEFAULT_AGE_PROFILES: list[AgeProfileOptionSchema] = [
    AgeProfileOptionSchema(
        id=AgeTierId.AGE_6_8,
        ageRange="6–8 tuổi",
        title="Chặt chẽ",
        dailyLimitMinutes=90,
        weekdayLimitMinutes=90,
        weekendLimitMinutes=90,
        bullets=[
            "Chỉ app học tập",
            "Không game",
            "Web allowlist",
            "90 phút/ngày",
        ],
    ),
    AgeProfileOptionSchema(
        id=AgeTierId.AGE_9_11,
        ageRange="9–11 tuổi",
        title="Cân bằng",
        dailyLimitMinutes=120,
        weekdayLimitMinutes=120,
        weekendLimitMinutes=120,
        bullets=[
            "Học tập + giải trí có hạn",
            "Game cuối tuần",
            "Lọc web theo danh mục",
            "120 phút/ngày",
        ],
    ),
    AgeProfileOptionSchema(
        id=AgeTierId.AGE_12_14,
        ageRange="12–14 tuổi",
        title="Nới dần",
        dailyLimitMinutes=180,
        weekdayLimitMinutes=180,
        weekendLimitMinutes=180,
        bullets=[
            "Tự quản phần lớn",
            "Chỉ chặn nội dung độc hại",
            "Báo cáo cùng xem",
            "Thỏa thuận thời gian",
        ],
    ),
]

DEFAULT_WEEKLY_USAGE: list[WeeklyUsageDaySchema] = [
    WeeklyUsageDaySchema(day="T2", minutes=95),
    WeeklyUsageDaySchema(day="T3", minutes=110),
    WeeklyUsageDaySchema(day="T4", minutes=85),
    WeeklyUsageDaySchema(day="T5", minutes=100),
    WeeklyUsageDaySchema(day="T6", minutes=90),
    WeeklyUsageDaySchema(day="T7", minutes=145, overLimit=True),
    WeeklyUsageDaySchema(day="CN", minutes=130, overLimit=True),
]

DEFAULT_REPORTS = ParentReportSummarySchema(
    weeklyTotalDuration="11g 15p",
    dailyDurationMinutes=0,
    dailyDurationLabel="0p",
    topWeeklyApps=[
        TopWeeklyAppItemSchema(
            id="top-1",
            name="Phần mềm Toán",
            category="Học tập",
            duration="4g 20p",
            iconType="math",
        ),
        TopWeeklyAppItemSchema(
            id="top-2",
            name="Trình duyệt (học)",
            category="Trình duyệt",
            duration="3g 05p",
            iconType="browser",
        ),
        TopWeeklyAppItemSchema(
            id="top-3",
            name="Trình xem video",
            category="Giải trí",
            duration="2g 40p",
            iconType="video",
        ),
        TopWeeklyAppItemSchema(
            id="top-4",
            name="Game xếp hình",
            category="Game",
            duration="1g 10p",
            iconType="game",
        ),
    ],
    topDomains=[],
    blockedAppsCount=0,
    blockedDomainsCount=0,
    totalBlockedCount=0,
    categoryDistribution=[
        CategoryDistributionItemSchema(name="Học tập", percent=58, color="#0D9488"),
        CategoryDistributionItemSchema(name="Trình duyệt", percent=22, color="#0284C7"),
        CategoryDistributionItemSchema(name="Giải trí", percent=14, color="#F59E0B"),
        CategoryDistributionItemSchema(name="Game", percent=6, color="#6366F1"),
    ],
)

DEFAULT_APPS_TEMPLATE = [
    {
        "app_id": "app-math",
        "name": "Phần mềm Toán",
        "verification": "C:\\Apps\\MathStudy\\math.exe · đã ký số + SHA-256",
        "category": "Học tập",
        "schedule_text": "Cả ngày 06:00–21:00",
        "enabled": True,
        "icon_type": "math",
        "executables": ["math.exe", "mathstudy.exe"],
        "sha256_hashes": [],
    },
    {
        "app_id": "app-browser",
        "name": "Trình duyệt (học)",
        "verification": "C:\\Program Files\\Browser\\app.exe · SHA-256 đã xác minh",
        "category": "Trình duyệt",
        "schedule_text": "Cả ngày 06:00–21:00",
        "enabled": True,
        "icon_type": "browser",
        "executables": ["msedge.exe", "chrome.exe", "firefox.exe"],
        "sha256_hashes": [],
    },
    {
        "app_id": "app-video",
        "name": "Trình xem video",
        "verification": "C:\\Apps\\Video\\player.exe · đã ký số + SHA-256",
        "category": "Giải trí",
        "schedule_text": "Tối đa 60 phút/ngày",
        "enabled": True,
        "icon_type": "video",
        "executables": ["player.exe", "vlc.exe"],
        "sha256_hashes": [],
    },
    {
        "app_id": "app-puzzle",
        "name": "Game xếp hình",
        "verification": "D:\\Games\\Puzzle\\puzzle.exe · SHA-256 chống đổi tên",
        "category": "Game",
        "schedule_text": "T7–CN 19:00–20:00",
        "enabled": True,
        "icon_type": "game",
        "executables": ["puzzle.exe", "robloxplayerbeta.exe"],
        "sha256_hashes": [
            "a3f1b2c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80",
        ],
    },
    {
        "app_id": "app-chat",
        "name": "Chat với bạn",
        "verification": "C:\\Apps\\Chat\\chat.exe · đã ký số + SHA-256",
        "category": "Giải trí",
        "schedule_text": "17:00–20:00",
        "enabled": False,
        "icon_type": "chat",
        "executables": ["chat.exe", "discord.exe"],
        "sha256_hashes": [],
    },
    {
        "app_id": "app-notepad",
        "name": "Notepad / Ghi chú",
        "verification": "C:\\Windows\\System32\\notepad.exe · SHA-256 tự động",
        "category": "Học tập",
        "schedule_text": "Mở · Test chặn & chống đổi tên .exe",
        "enabled": True,
        "icon_type": "math",
        "executables": ["notepad.exe"],
        "sha256_hashes": [],
    },
]

DEFAULT_WEB_CATEGORIES_TEMPLATE = [
    {
        "category_id": "education",
        "name": "Giáo dục",
        "policy": "allow",
        "reason": None,
    },
    {
        "category_id": "entertainment",
        "name": "Giải trí",
        "policy": "limit",
        "reason": "Nhóm giải trí chỉ mở trong khung giờ thư giãn theo thỏa thuận.",
    },
    {
        "category_id": "social",
        "name": "Mạng xã hội",
        "policy": "block",
        "reason": "Mạng xã hội tạm chặn với lứa tuổi 6–11 để bảo vệ sự tập trung và an toàn trực tuyến.",
    },
    {
        "category_id": "games",
        "name": "Trò chơi",
        "policy": "block",
        "reason": "Các trang trò chơi tạm chặn để con dành thời gian cho bài học và vận động.",
    },
    {
        "category_id": "inappropriate",
        "name": "Không phù hợp lứa tuổi",
        "policy": "block",
        "reason": "Trang web thuộc nhóm không phù hợp lứa tuổi / tiềm ẩn rủi ro an toàn cho trẻ.",
    },
    {
        "category_id": "uncategorized",
        "name": "Chưa phân loại",
        "policy": "block",
        "reason": "Trang web chưa được phân loại an toàn — mặc định chặn ở chế độ 6–11 tuổi.",
    },
]


def seed_device_defaults(db: Session, device: Device) -> None:
    if not device.apps:
        for item in DEFAULT_APPS_TEMPLATE:
            db.add(
                DeviceAppRule(
                    device_id=device.id,
                    app_id=item["app_id"],
                    name=item["name"],
                    verification=item["verification"],
                    category=item["category"],
                    schedule_text=item["schedule_text"],
                    enabled=item["enabled"],
                    icon_type=item["icon_type"],
                    executables_json=json.dumps(item["executables"]),
                    sha256_hashes_json=json.dumps(item.get("sha256_hashes", [])),
                    executable_paths_json="[]",
                    source="seed",
                    running_now=False,
                )
            )
    if not device.web_categories:
        tier = getattr(device, "age_tier", "9-11") or "9-11"
        from ogk_shared.domain_catalog import get_default_web_categories_for_age

        for cat in get_default_web_categories_for_age(tier):
            db.add(
                DeviceWebCategory(
                    device_id=device.id,
                    category_id=cat["id"],
                    name=cat["name"],
                    policy=cat["policy"],
                    reason=cat["reason"],
                )
            )


def _upsert_user(
    db: Session,
    *,
    user_id: str,
    username: str,
    password: str,
    full_name: str,
    role: str,
    min_len: int,
    child_id: str | None = None,
) -> ParentUser:
    if len(password) < min_len:
        raise ValueError(
            f"Mật khẩu cho tài khoản '{username}' phải có tối thiểu {min_len} ký tự."
        )
    user = db.query(ParentUser).filter(ParentUser.username == username).first()
    if not user:
        user = ParentUser(
            id=user_id,
            username=username,
            email=username,
            password_hash=hash_password(password),
            full_name=full_name,
            role=role,
            child_id=child_id,
            is_2fa_enabled=False,
            totp_enabled=False,
        )
        db.add(user)
        db.flush()
    else:
        if not getattr(user, "role", None):
            user.role = role
        if needs_password_rehash(user.password_hash) and verify_password(
            password, user.password_hash
        ):
            user.password_hash = hash_password(password)
        if user.is_2fa_enabled and not user.totp_enabled:
            user.is_2fa_enabled = False
    return user


def seed_initial_data(db: Session, settings: ServerSettings) -> None:
    if len(settings.default_parent_password) < settings.password_min_length:
        raise ValueError(
            f"OGK_DEFAULT_PARENT_PASSWORD phải có tối thiểu {settings.password_min_length} ký tự."
        )

    parent = _upsert_user(
        db,
        user_id="parent-1",
        username=settings.default_parent_username,
        password=settings.default_parent_password,
        full_name="Phụ huynh",
        role="parent",
        min_len=settings.password_min_length,
    )

    if settings.default_admin_username.strip() and settings.default_admin_password:
        _upsert_user(
            db,
            user_id="admin-1",
            username=settings.default_admin_username.strip(),
            password=settings.default_admin_password,
            full_name="Quản trị hệ thống",
            role="admin",
            min_len=settings.password_min_length,
        )

    if settings.default_child_view_username.strip() and settings.default_child_view_password:
        child = (
            db.query(ChildProfileModel)
            .filter(ChildProfileModel.parent_id == parent.id)
            .first()
        )
        _upsert_user(
            db,
            user_id="child-view-1",
            username=settings.default_child_view_username.strip(),
            password=settings.default_child_view_password,
            full_name="Tài khoản xem của trẻ",
            role="child-view",
            min_len=settings.password_min_length,
            child_id=child.id if child else None,
        )

    db.commit()
