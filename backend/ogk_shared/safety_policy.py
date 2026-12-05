from __future__ import annotations

from typing import TYPE_CHECKING
from urllib.parse import urlparse

if TYPE_CHECKING:
    from ogk_shared.schemas import (
        SafetyExceptionItemSchema,
        WebCategoryRuleSchema,
    )

# Protected domains, numbers, and keywords that MUST NEVER be blocked by web filtering
SCHOOL_PORTAL_SUFFIXES = (
    ".edu.vn",
    ".edu",
    ".ac.vn",
)
SCHOOL_PORTAL_HOSTS = frozenset(
    {
        "moet.gov.vn",
        "vnedu.vn",
        "smas.edu.vn",
        "olm.vn",
        "vio.edu.vn",
        "vioedu.vn",
        "khanacademy.org",
    }
)
SCHOOL_PORTAL_KEYWORDS = (
    "truonghoc",
    "trường học",
    "cong thong tin truong",
    "cổng thông tin trường",
    "lms.",
    "portal.edu",
)

HELPLINE_111_HOSTS = frozenset(
    {
        "tongdai111.vn",
        "111",
        "molisa.gov.vn",
        "treem.gov.vn",
    }
)
HELPLINE_111_KEYWORDS = (
    "tongdai111",
    "tổng đài 111",
    "bao ve tre em 111",
    "bảo vệ trẻ em 111",
)

EMERGENCY_SERVICE_HOSTS = frozenset(
    {
        "112",
        "113",
        "114",
        "115",
        "moh.gov.vn",
        "bocongan.gov.vn",
        "chinhphu.vn",
        "cuuhokhancap.vn",
    }
)
EMERGENCY_SERVICE_KEYWORDS = (
    "cuu ho",
    "cứu hộ",
    "khan cap",
    "khẩn cấp",
    "emergency",
    "cap cuu",
    "cấp cứu",
    "113",
    "114",
    "115",
    "112",
)

PROTECTED_WEB_CATEGORY_IDS = frozenset(
    {
        "web-school",
        "web-helpline-111",
        "web-emergency",
        "school_portal",
        "child_helpline_111",
        "emergency_services",
    }
)

PROTECTED_APP_IDS = frozenset(
    {
        "app-school-portal",
        "app-helpline-111",
        "app-emergency",
        "app-os-emergency-call",
    }
)

# Critical OS processes, lock-screen UI, and OS emergency dialers that MUST NEVER be
# blocked or terminated during process monitoring or device lock.
PROTECTED_OS_AND_EMERGENCY_EXECUTABLES = frozenset(
    {
        "explorer.exe",
        "winlogon.exe",
        "logonui.exe",
        "lockapp.exe",
        "csrss.exe",
        "lsass.exe",
        "services.exe",
        "svchost.exe",
        "dwm.exe",
        "sihost.exe",
        "shellexperiencehost.exe",
        "searchhost.exe",
        "textinputhost.exe",
        "applicationframehost.exe",
        "runtimebroker.exe",
        "dialer.exe",
        "phone.exe",
        "phonelink.exe",
        "yourphone.exe",
        "emergencycall.exe",
        "emergency.exe",
        "callservicesd",
        "facetime",
        "phone",
        "tel",
    }
)

PROTECTED_EXECUTABLE_SUBSTRINGS = (
    "emergency",
    "dialer",
    "phonelink",
    "yourphone",
    "tongdai111",
    "lockapp",
    "logonui",
    "winlogon",
)


def get_default_safety_exceptions() -> list[SafetyExceptionItemSchema]:
    from ogk_shared.schemas import SafetyExceptionItemSchema

    return [
        SafetyExceptionItemSchema(
            id="school_portal",
            title="Cổng thông tin trường học",
            scope="web",
            examples=["*.edu.vn", "moet.gov.vn", "vnedu.vn", "smas.edu.vn", "lms.*"],
            description=(
                "Cổng thông tin nhà trường, sổ liên lạc điện tử và hệ thống học tập chính thức "
                "luôn được phép truy cập, không bị chặn bởi lọc web hay kiểm soát chương trình."
            ),
            alwaysAllowed=True,
        ),
        SafetyExceptionItemSchema(
            id="child_helpline_111",
            title="Tổng đài quốc gia bảo vệ trẻ em 111",
            scope="web",
            examples=["111", "tongdai111.vn", "treem.gov.vn"],
            description=(
                "Đường dây nóng và cổng hỗ trợ bảo vệ trẻ em 111 luôn được mở ở mọi thời điểm."
            ),
            alwaysAllowed=True,
        ),
        SafetyExceptionItemSchema(
            id="emergency_services",
            title="Dịch vụ cứu hộ khẩn cấp",
            scope="web",
            examples=["112 (Cứu nạn)", "113 (Công an)", "114 (PCCC)", "115 (Cấp cứu)", "moh.gov.vn"],
            description=(
                "Các đầu số và cổng dịch vụ cứu hộ, y tế, an ninh khẩn cấp không bao giờ bị lọc hay chặn."
            ),
            alwaysAllowed=True,
        ),
        SafetyExceptionItemSchema(
            id="os_emergency_calls",
            title="Cuộc gọi khẩn cấp của hệ điều hành",
            scope="lock_bypass",
            examples=["Màn hình khóa OS Emergency Call", "111", "112", "113", "114", "115"],
            description=(
                "Việc khóa máy hoặc kiểm soát chương trình chạy không bao giờ chặn màn hình gọi khẩn cấp "
                "và các tiến trình gọi khẩn cấp của hệ điều hành."
            ),
            alwaysAllowed=True,
        ),
    ]


def _normalize_host_or_target(raw: str) -> str:
    text = (raw or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        parsed = urlparse(text)
        host = (parsed.hostname or "").strip().lower()
        if host:
            return host
    if text.startswith("tel:"):
        return text.removeprefix("tel:").strip()
    # Strip path if domain/path passed without scheme
    host_candidate = text.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0]
    return host_candidate.strip(".")


def _match_protected_exception_id(target: str) -> str | None:
    raw_lower = (target or "").strip().lower()
    if not raw_lower:
        return None
    host = _normalize_host_or_target(raw_lower)

    # 1. Helpline 111
    if (
        host in HELPLINE_111_HOSTS
        or any(host.endswith(f".{h}") for h in HELPLINE_111_HOSTS if "." in h)
        or raw_lower == "111"
        or any(kw in raw_lower for kw in HELPLINE_111_KEYWORDS)
    ):
        return "child_helpline_111"

    # 2. Emergency services (112, 113, 114, 115, gov emergency)
    if (
        host in EMERGENCY_SERVICE_HOSTS
        or any(host.endswith(f".{h}") for h in EMERGENCY_SERVICE_HOSTS if "." in h)
        or raw_lower in {"112", "113", "114", "115"}
        or any(kw in raw_lower for kw in EMERGENCY_SERVICE_KEYWORDS)
    ):
        return "emergency_services"

    # 3. School portals
    if (
        host in SCHOOL_PORTAL_HOSTS
        or any(host.endswith(suffix) for suffix in SCHOOL_PORTAL_SUFFIXES)
        or host.startswith("lms.")
        or any(host.endswith(f".{h}") for h in SCHOOL_PORTAL_HOSTS)
        or any(kw in raw_lower for kw in SCHOOL_PORTAL_KEYWORDS)
    ):
        return "school_portal"

    return None


def is_protected_web_domain(domain: str) -> bool:
    """Pure-stdlib predicate checking whether a domain belongs to protected edu/111/emergency hosts."""
    return _match_protected_exception_id(domain) is not None


def is_protected_web_target(target: str) -> SafetyExceptionItemSchema | None:
    """Returns the matching SafetyExceptionItemSchema if target must NEVER be blocked."""
    matched_id = _match_protected_exception_id(target)
    if matched_id is None:
        return None
    exceptions = {item.id: item for item in get_default_safety_exceptions()}
    return exceptions.get(matched_id)


def evaluate_web_access(
    target: str,
    web_categories: list[WebCategoryRuleSchema],
    *,
    category_id: str | None = None,
) -> tuple[bool, str]:
    """
    Determines whether web access to `target` is permitted.
    Safety exceptions ALWAYS override any category block policy.
    """
    from ogk_shared.schemas import WebPolicy

    protected = is_protected_web_target(target)
    if protected is not None:
        return (
            True,
            f"Luôn cho phép theo ngoại lệ an toàn: {protected.title}.",
        )

    if category_id:
        for cat in web_categories:
            if cat.id == category_id and cat.policy == WebPolicy.BLOCK:
                return (
                    False,
                    f"Danh mục “{cat.name}” đang ở chế độ Chặn theo thỏa thuận gia đình.",
                )

    return True, "Được phép truy cập."


def is_protected_executable(exe_name: str) -> bool:
    """
    Returns True if an executable belongs to OS critical / lock-screen / emergency calling
    and must NEVER be blocked or terminated.
    """
    normalized = (exe_name or "").strip().lower()
    if not normalized:
        return False
    base = normalized.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    if base in PROTECTED_OS_AND_EMERGENCY_EXECUTABLES:
        return True
    return any(sub in base for sub in PROTECTED_EXECUTABLE_SUBSTRINGS)


def filter_enforceable_executables(executables: list[str]) -> list[str]:
    return [exe for exe in executables if not is_protected_executable(exe)]


def is_protected_web_category(category_id: str, category_name: str = "") -> bool:
    if category_id in PROTECTED_WEB_CATEGORY_IDS:
        return True
    return is_protected_web_domain(category_name)


def is_protected_app_rule(app_id: str, app_name: str = "") -> bool:
    if app_id in PROTECTED_APP_IDS:
        return True
    lower = (app_name or "").strip().lower()
    return (
        "111" in lower
        or "khẩn cấp" in lower
        or "cứu hộ" in lower
        or "trường học" in lower
        or "emergency" in lower
    )
