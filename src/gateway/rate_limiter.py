"""Rate limiting implementations for the API Gateway."""

import time
import threading
from collections import defaultdict, deque
from typing import Any, Dict, List, Optional, Tuple
from src.core.models import RateLimitAlgorithm, RateLimitRule, GatewayRequest, GatewayResponse


class TokenBucket:
    """Token bucket rate limiter implementation."""

    def __init__(self, rate: float, capacity: int):
        self.rate = rate
        self.capacity = capacity
        self._tokens = float(capacity)
        self._last_refill = time.time()
        self._lock = threading.Lock()

    def _refill(self) -> None:
        now = time.time()
        elapsed = now - self._last_refill
        new_tokens = elapsed * self.rate
        self._tokens = min(self.capacity, self._tokens + new_tokens)
        self._last_refill = now

    def consume(self, tokens: int = 1) -> Tuple[bool, Dict[str, Any]]:
        with self._lock:
            self._refill()
            if self._tokens >= tokens:
                self._tokens -= tokens
                return True, {
                    "allowed": True,
                    "remaining": int(self._tokens),
                    "limit": self.capacity,
                    "retry_after": 0,
                }
            else:
                deficit = tokens - self._tokens
                retry_after = deficit / self.rate if self.rate > 0 else 0
                return False, {
                    "allowed": False,
                    "remaining": 0,
                    "limit": self.capacity,
                    "retry_after": retry_after,
                }

    @property
    def available_tokens(self) -> int:
        with self._lock:
            self._refill()
            return int(self._tokens)

    def reset(self) -> None:
        with self._lock:
            self._tokens = float(self.capacity)
            self._last_refill = time.time()


class SlidingWindowCounter:
    """Sliding window counter rate limiter."""

    def __init__(self, limit: int, window_seconds: int):
        self.limit = limit
        self.window_seconds = window_seconds
        self._requests: deque = deque()
        self._lock = threading.Lock()

    def _cleanup(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._requests and self._requests[0] < cutoff:
            self._requests.popleft()

    def consume(self, tokens: int = 1) -> Tuple[bool, Dict[str, Any]]:
        with self._lock:
            now = time.time()
            self._cleanup(now)
            current_count = len(self._requests)

            if current_count + tokens <= self.limit:
                for _ in range(tokens):
                    self._requests.append(now)
                return True, {
                    "allowed": True,
                    "remaining": self.limit - current_count - tokens,
                    "limit": self.limit,
                    "retry_after": 0,
                }
            else:
                retry_after = 0
                if self._requests:
                    oldest = self._requests[0]
                    retry_after = max(0, oldest + self.window_seconds - now)
                return False, {
                    "allowed": False,
                    "remaining": 0,
                    "limit": self.limit,
                    "retry_after": retry_after,
                }

    @property
    def current_count(self) -> int:
        with self._lock:
            self._cleanup(time.time())
            return len(self._requests)

    def reset(self) -> None:
        with self._lock:
            self._requests.clear()


class FixedWindowCounter:
    """Fixed window counter rate limiter."""

    def __init__(self, limit: int, window_seconds: int):
        self.limit = limit
        self.window_seconds = window_seconds
        self._count: int = 0
        self._window_start: float = time.time()
        self._lock = threading.Lock()

    def _get_window(self, now: float) -> float:
        return now - (now % self.window_seconds)

    def _maybe_reset_window(self, now: float) -> None:
        current_window = self._get_window(now)
        if current_window > self._window_start:
            self._count = 0
            self._window_start = current_window

    def consume(self, tokens: int = 1) -> Tuple[bool, Dict[str, Any]]:
        with self._lock:
            now = time.time()
            self._maybe_reset_window(now)

            if self._count + tokens <= self.limit:
                self._count += tokens
                remaining = self.limit - self._count
                window_end = self._window_start + self.window_seconds
                retry_after = max(0, window_end - now) if remaining == 0 else 0
                return True, {
                    "allowed": True,
                    "remaining": remaining,
                    "limit": self.limit,
                    "retry_after": retry_after,
                }
            else:
                window_end = self._window_start + self.window_seconds
                retry_after = max(0, window_end - now)
                return False, {
                    "allowed": False,
                    "remaining": 0,
                    "limit": self.limit,
                    "retry_after": retry_after,
                }

    @property
    def current_count(self) -> int:
        with self._lock:
            self._maybe_reset_window(time.time())
            return self._count

    def reset(self) -> None:
        with self._lock:
            self._count = 0
            self._window_start = time.time()


class LeakyBucket:
    """Leaky bucket rate limiter implementation."""

    def __init__(self, rate: float, capacity: int):
        self.rate = rate
        self.capacity = capacity
        self._water: float = 0.0
        self._last_leak: float = time.time()
        self._lock = threading.Lock()

    def _leak(self) -> None:
        now = time.time()
        elapsed = now - self._last_leak
        leaked = elapsed * self.rate
        self._water = max(0, self._water - leaked)
        self._last_leak = now

    def consume(self, tokens: int = 1) -> Tuple[bool, Dict[str, Any]]:
        with self._lock:
            self._leak()
            if self._water + tokens <= self.capacity:
                self._water += tokens
                return True, {
                    "allowed": True,
                    "remaining": int(self.capacity - self._water),
                    "limit": self.capacity,
                    "retry_after": 0,
                }
            else:
                deficit = (self._water + tokens) - self.capacity
                retry_after = deficit / self.rate if self.rate > 0 else 0
                return False, {
                    "allowed": False,
                    "remaining": 0,
                    "limit": self.capacity,
                    "retry_after": retry_after,
                }

    @property
    def water_level(self) -> float:
        with self._lock:
            self._leak()
            return self._water

    def reset(self) -> None:
        with self._lock:
            self._water = 0.0
            self._last_leak = time.time()


class RateLimiter:
    """Main rate limiter managing multiple rate limit instances."""

    def __init__(self):
        self._limiters: Dict[str, Any] = {}
        self._rules: Dict[str, RateLimitRule] = {}
        self._global_limit: Optional[int] = None
        self._global_window: int = 60
        self._global_algorithm: RateLimitAlgorithm = RateLimitAlgorithm.TOKEN_BUCKET
        self._whitelist: set = set()
        self._blacklist: set = set()
        self._penalties: Dict[str, float] = {}
        self._penalty_duration: int = 0
        self._stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"allowed": 0, "denied": 0})
        self._lock = threading.Lock()

    def configure_global(self, limit: int, window: int = 60,
                         algorithm: RateLimitAlgorithm = RateLimitAlgorithm.TOKEN_BUCKET) -> None:
        self._global_limit = limit
        self._global_window = window
        self._global_algorithm = algorithm

    def add_rule(self, rule: RateLimitRule) -> None:
        self._rules[rule.key] = rule
        self._create_limiter(rule.key, rule.limit, rule.window_seconds, rule.algorithm)

    def remove_rule(self, key: str) -> bool:
        with self._lock:
            if key in self._rules:
                del self._rules[key]
                if key in self._limiters:
                    del self._limiters[key]
                return True
            return False

    def _create_limiter(self, key: str, limit: int, window: int,
                        algorithm: RateLimitAlgorithm) -> None:
        with self._lock:
            if algorithm == RateLimitAlgorithm.TOKEN_BUCKET:
                rate = limit / window if window > 0 else limit
                self._limiters[key] = TokenBucket(rate, limit)
            elif algorithm == RateLimitAlgorithm.SLIDING_WINDOW:
                self._limiters[key] = SlidingWindowCounter(limit, window)
            elif algorithm == RateLimitAlgorithm.FIXED_WINDOW:
                self._limiters[key] = FixedWindowCounter(limit, window)
            elif algorithm == RateLimitAlgorithm.LEAKY_BUCKET:
                rate = limit / window if window > 0 else limit
                self._limiters[key] = LeakyBucket(rate, limit)

    def _get_limiter(self, key: str) -> Optional[Any]:
        with self._lock:
            if key in self._limiters:
                return self._limiters[key]
            if self._global_limit:
                self._create_limiter(key, self._global_limit, self._global_window, self._global_algorithm)
                return self._limiters.get(key)
            return None

    def check(self, key: str, tokens: int = 1) -> Tuple[bool, Dict[str, Any]]:
        if key in self._blacklist:
            self._stats[key]["denied"] += 1
            return False, {
                "allowed": False,
                "remaining": 0,
                "limit": 0,
                "retry_after": 0,
                "reason": "blacklisted",
            }

        if key in self._whitelist:
            self._stats[key]["allowed"] += 1
            return True, {
                "allowed": True,
                "remaining": -1,
                "limit": -1,
                "retry_after": 0,
                "reason": "whitelisted",
            }

        penalty_until = self._penalties.get(key, 0)
        if penalty_until > time.time():
            self._stats[key]["denied"] += 1
            retry_after = penalty_until - time.time()
            return False, {
                "allowed": False,
                "remaining": 0,
                "limit": 0,
                "retry_after": retry_after,
                "reason": "penalty",
            }

        limiter = self._get_limiter(key)
        if limiter is None:
            self._stats[key]["allowed"] += 1
            return True, {"allowed": True, "remaining": -1, "limit": -1, "retry_after": 0}

        allowed, info = limiter.consume(tokens)
        if allowed:
            self._stats[key]["allowed"] += 1
        else:
            self._stats[key]["denied"] += 1
            if self._penalty_duration > 0:
                self._penalties[key] = time.time() + self._penalty_duration
        return allowed, info

    def extract_key(self, request: GatewayRequest, key_type: str = "client_ip") -> str:
        if key_type == "client_ip":
            return request.client_ip
        elif key_type == "api_key":
            return request.api_key or request.client_ip
        elif key_type == "user_id":
            return request.auth_info.get("user_id", request.client_ip)
        elif key_type == "path":
            return request.path
        elif key_type == "method_path":
            return f"{request.method.value}:{request.path}"
        elif key_type == "client_ip_path":
            return f"{request.client_ip}:{request.path}"
        return request.client_ip

    def check_request(self, request: GatewayRequest,
                      key_type: str = "client_ip") -> Tuple[bool, Dict[str, Any]]:
        key = self.extract_key(request, key_type)
        return self.check(key)

    def add_to_whitelist(self, key: str) -> None:
        with self._lock:
            self._whitelist.add(key)

    def remove_from_whitelist(self, key: str) -> None:
        with self._lock:
            self._whitelist.discard(key)

    def add_to_blacklist(self, key: str) -> None:
        with self._lock:
            self._blacklist.add(key)

    def remove_from_blacklist(self, key: str) -> None:
        with self._lock:
            self._blacklist.discard(key)

    def set_penalty(self, duration: int) -> None:
        self._penalty_duration = duration

    def reset_limiter(self, key: str) -> None:
        with self._lock:
            if key in self._limiters:
                self._limiters[key].reset()

    def reset_all(self) -> None:
        with self._lock:
            for limiter in self._limiters.values():
                limiter.reset()
            self._penalties.clear()

    def get_stats(self) -> Dict[str, Dict[str, int]]:
        with self._lock:
            return dict(self._stats)

    def get_limiter_info(self, key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            if key in self._rules:
                rule = self._rules[key]
                return {
                    "key": rule.key,
                    "limit": rule.limit,
                    "window": rule.window_seconds,
                    "algorithm": rule.algorithm.value,
                }
        return None

    def create_response_headers(self, info: Dict[str, Any]) -> Dict[str, str]:
        headers = {}
        if "limit" in info and info["limit"] > 0:
            headers["X-RateLimit-Limit"] = str(info["limit"])
        if "remaining" in info and info["remaining"] >= 0:
            headers["X-RateLimit-Remaining"] = str(info["remaining"])
        if not info.get("allowed", True) and info.get("retry_after", 0) > 0:
            headers["Retry-After"] = str(int(info["retry_after"]))
        return headers

    def handle_request(self, request: GatewayRequest,
                       key_type: str = "client_ip") -> Optional[GatewayResponse]:
        allowed, info = self.check_request(request, key_type)
        if not allowed:
            response = GatewayResponse.rate_limited(
                info.get("reason", "Rate limit exceeded"),
                request.request_id
            )
            headers = self.create_response_headers(info)
            for k, v in headers.items():
                response.set_header(k, v)
            return response
        return None

    @property
    def whitelist_size(self) -> int:
        return len(self._whitelist)

    @property
    def blacklist_size(self) -> int:
        return len(self._blacklist)

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    @property
    def active_limiters(self) -> int:
        return len(self._limiters)
