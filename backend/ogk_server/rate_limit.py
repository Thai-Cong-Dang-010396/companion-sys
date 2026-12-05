from __future__ import annotations

import threading
import time
from collections import deque

from fastapi import HTTPException, Request, status


class IpRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by client IP."""

    def __init__(self, *, max_requests: int = 10, window_seconds: int = 60) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1, int(window_seconds))
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def check_or_raise(self, client_ip: str, *, action_label: str = "xác thực") -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        key = client_ip or "unknown"

        with self._lock:
            # Opportunistic cleanup when tracking many IPs
            if len(self._hits) > 2048:
                stale = [
                    ip
                    for ip, dq in self._hits.items()
                    if not dq or dq[-1] < cutoff
                ]
                for ip in stale:
                    del self._hits[ip]

            bucket = self._hits.get(key)
            if bucket is None:
                bucket = deque()
                self._hits[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=(
                        f"Quá nhiều yêu cầu {action_label} từ địa chỉ IP của bạn. "
                        f"Vui lòng thử lại sau {retry_after} giây."
                    ),
                    headers={"Retry-After": str(retry_after)},
                )

            bucket.append(now)


def extract_client_ip(request: Request, *, trust_proxy_headers: bool = False) -> str:
    if trust_proxy_headers:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            candidate = xff.split(",")[0].strip()
            if candidate:
                return candidate
    if request.client and request.client.host:
        return request.client.host
    return "unknown"
