from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

STRICT_ACTIVITY_FIELDS = (
    "ts",
    "device_id",
    "child_id",
    "type",
    "subject",
    "duration_sec",
    "policy_id",
)

ALLOWED_ACTIVITY_EVENT_TYPES = frozenset(
    {
        "app_start",
        "app_stop",
        "domain_query",
        "blocked_app",
        "blocked_domain",
        "quota_warning",
        "locked",
        "unlock_request",
        "override_granted",
    }
)

# Multi-label public suffixes commonly encountered in Vietnamese & international educational domains
_MULTI_LABEL_PUBLIC_SUFFIXES = frozenset(
    {
        "edu.vn",
        "gov.vn",
        "org.vn",
        "com.vn",
        "net.vn",
        "ac.vn",
        "info.vn",
        "biz.vn",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "edu.au",
        "org.au",
        "co.jp",
        "ac.jp",
        "co.kr",
    }
)


def extract_second_level_domain(raw_value: str | None) -> str:
    """
    Extracts strictly the second-level domain (eTLD+1) from a domain or URL,
    discarding scheme, credentials, port, path, query string, and fragment.
    Never retains a full URL.
    """
    text = (raw_value or "").strip()
    if not text:
        return "unknown"

    if "://" in text:
        parsed = urlsplit(text)
        host = parsed.hostname or ""
    else:
        # Strip path/query/fragment or port even without scheme
        candidate = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in candidate:
            candidate = candidate.split("@", 1)[1]
        if candidate.startswith("[") and "]" in candidate:
            host = candidate[1 : candidate.index("]")]
        elif ":" in candidate:
            host = candidate.split(":", 1)[0]
        else:
            host = candidate

    host = host.strip().rstrip(".").lower()
    if not host:
        return "unknown"

    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    labels = [lbl for lbl in host.split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels) if labels else "unknown"

    last_two = f"{labels[-2]}.{labels[-1]}"
    if last_two in _MULTI_LABEL_PUBLIC_SUFFIXES and len(labels) >= 3:
        return f"{labels[-3]}.{last_two}"

    return last_two


def normalize_activity_subject(subject: str | None, event_type: str) -> str:
    """
    Ensures activity event `subject` stores only an application name or second-level domain,
    never a full URL, query string, or file path.
    """
    raw = (subject or "").strip()
    if event_type in ("domain_query", "blocked_domain"):
        return extract_second_level_domain(raw)

    if "://" in raw or ("." in raw and "/" in raw and not raw.lower().endswith(".exe")):
        return extract_second_level_domain(raw)

    # Strip Windows/POSIX directory paths if accidentally passed
    cleaned = raw.split("?", 1)[0].split("#", 1)[0].strip()
    if "\\" in cleaned:
        cleaned = cleaned.rsplit("\\", 1)[-1]
    if "/" in cleaned:
        cleaned = cleaned.rsplit("/", 1)[-1]
    return (cleaned or "system")[:120]


@dataclass(frozen=True)
class StrictActivityEventRecord:
    ts: str
    device_id: str
    child_id: str
    type: str
    subject: str
    duration_sec: int
    policy_id: str

    def __post_init__(self) -> None:
        if self.type not in ALLOWED_ACTIVITY_EVENT_TYPES:
            raise ValueError(
                f"Invalid activity event type {self.type!r}; allowed={sorted(ALLOWED_ACTIVITY_EVENT_TYPES)}"
            )
        if self.duration_sec < 0:
            raise ValueError("duration_sec must be >= 0")

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "device_id": self.device_id,
            "child_id": self.child_id,
            "type": self.type,
            "subject": self.subject,
            "duration_sec": int(self.duration_sec),
            "policy_id": self.policy_id,
        }


def build_strict_activity_event(
    *,
    ts: str,
    device_id: str,
    child_id: str,
    event_type: str,
    subject: str,
    duration_sec: int,
    policy_id: str,
) -> StrictActivityEventRecord:
    return StrictActivityEventRecord(
        ts=str(ts),
        device_id=str(device_id),
        child_id=str(child_id or device_id),
        type=str(event_type),
        subject=normalize_activity_subject(subject, str(event_type)),
        duration_sec=max(0, int(duration_sec)),
        policy_id=str(policy_id or "policy-v1"),
    )
