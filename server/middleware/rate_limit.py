"""Sliding-window in-memory API rate limiter middleware."""

from __future__ import annotations

from collections import defaultdict, deque
import time

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware


class SlidingWindowRateLimiter(BaseHTTPMiddleware):
    def __init__(self, app, max_requests_per_minute: int = 180) -> None:
        super().__init__(app)
        self.max_rpm = max_requests_per_minute
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    async def dispatch(self, request: Request, call_next):
        client_ip = request.client.host if request.client else "local"
        key = f"{client_ip}:{request.url.path}"
        now = time.monotonic()
        window_start = now - 60.0
        bucket = self._hits[key]
        while bucket and bucket[0] < window_start:
            bucket.popleft()
        if len(bucket) >= self.max_rpm:
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many requests — slow down and retry shortly."},
            )
        bucket.append(now)
        return await call_next(request)
