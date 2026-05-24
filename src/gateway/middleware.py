"""Middleware pipeline for the API Gateway."""

import time
import gzip
import json
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple
from src.core.models import (
    GatewayRequest, GatewayResponse, MiddlewareContext, HttpMethod
)


class MiddlewareBase:
    """Base class for middleware implementations."""

    def __init__(self, name: str, priority: int = 100):
        self.name = name
        self.priority = priority
        self.enabled = True
        self._request_count = 0
        self._error_count = 0
        self._total_time = 0.0
        self._lock = threading.Lock()

    def process_request(self, ctx: MiddlewareContext) -> MiddlewareContext:
        raise NotImplementedError

    def process_response(self, ctx: MiddlewareContext) -> MiddlewareContext:
        return ctx

    def on_error(self, ctx: MiddlewareContext, error: Exception) -> MiddlewareContext:
        return ctx

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            avg_time = self._total_time / self._request_count if self._request_count > 0 else 0
            return {
                "name": self.name,
                "priority": self.priority,
                "enabled": self.enabled,
                "request_count": self._request_count,
                "error_count": self._error_count,
                "avg_time": avg_time,
            }

    def _record_request(self, elapsed: float, error: bool = False) -> None:
        with self._lock:
            self._request_count += 1
            self._total_time += elapsed
            if error:
                self._error_count += 1


class CORSMiddleware(MiddlewareBase):
    """CORS middleware for handling cross-origin requests."""

    def __init__(self, allowed_origins: List[str] = None,
                 allowed_methods: List[str] = None,
                 allowed_headers: List[str] = None,
                 max_age: int = 3600,
                 allow_credentials: bool = False):
        super().__init__("cors", priority=10)
        self.allowed_origins = allowed_origins or ["*"]
        self.allowed_methods = allowed_methods or [
            "GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"
        ]
        self.allowed_headers = allowed_headers or ["Content-Type", "Authorization", "X-API-Key"]
        self.max_age = max_age
        self.allow_credentials = allow_credentials

    def process_request(self, ctx: MiddlewareContext) -> MiddlewareContext:
        start = time.time()
        origin = ctx.request.get_header("origin", "*")

        if self._is_origin_allowed(origin):
            ctx.set("cors_origin", origin)
        else:
            ctx.set("cors_origin", "")

        self._record_request(time.time() - start)
        return ctx

    def process_response(self, ctx: MiddlewareContext) -> MiddlewareContext:
        origin = ctx.get("cors_origin", "")
        if origin or "*" in self.allowed_origins:
            effective_origin = origin if origin else "*"
            if ctx.response:
                ctx.response.set_header("Access-Control-Allow-Origin", effective_origin)
                ctx.response.set_header("Access-Control-Allow-Methods",
                                       ", ".join(self.allowed_methods))
                ctx.response.set_header("Access-Control-Allow-Headers",
                                       ", ".join(self.allowed_headers))
                ctx.response.set_header("Access-Control-Max-Age", str(self.max_age))
                if self.allow_credentials:
                    ctx.response.set_header("Access-Control-Allow-Credentials", "true")
        return ctx

    def _is_origin_allowed(self, origin: str) -> bool:
        if "*" in self.allowed_origins:
            return True
        return origin in self.allowed_origins


class CompressionMiddleware(MiddlewareBase):
    """Compression middleware for response bodies."""

    def __init__(self, min_size: int = 1024, compress_level: int = 6):
        super().__init__("compression", priority=90)
        self.min_size = min_size
        self.compress_level = compress_level
        self._bytes_saved = 0

    def process_request(self, ctx: MiddlewareContext) -> MiddlewareContext:
        accept_encoding = ctx.request.get_header("accept-encoding", "")
        ctx.set("accepts_gzip", "gzip" in accept_encoding)
        return ctx

    def process_response(self, ctx: MiddlewareContext) -> MiddlewareContext:
        if not ctx.response or not ctx.response.body:
            return ctx
        if not ctx.get("accepts_gzip", False):
            return ctx
        if len(ctx.response.body) < self.min_size:
            return ctx

        original_size = len(ctx.response.body)
        compressed = gzip.compress(ctx.response.body, compresslevel=self.compress_level)
        if len(compressed) < original_size:
            ctx.response.body = compressed
            ctx.response.set_header("Content-Encoding", "gzip")
            with self._lock:
                self._bytes_saved += original_size - len(compressed)
        return ctx

    def get_stats(self) -> Dict[str, Any]:
        stats = super().get_stats()
        stats["bytes_saved"] = self._bytes_saved
        return stats


class RequestLoggingMiddleware(MiddlewareBase):
    """Request/response logging middleware."""

    def __init__(self, log_body: bool = False, log_headers: bool = True,
                 sensitive_headers: List[str] = None):
        super().__init__("request_logging", priority=5)
        self.log_body = log_body
        self.log_headers = log_headers
        self.sensitive_headers = set(sensitive_headers or ["authorization", "x-api-key", "cookie"])
        self._log_entries: List[Dict[str, Any]] = []
        self._max_entries = 1000
        self._lock = threading.Lock()

    def process_request(self, ctx: MiddlewareContext) -> MiddlewareContext:
        start = time.time()
        entry = {
            "request_id": ctx.request.request_id,
            "method": ctx.request.method.value,
            "path": ctx.request.path,
            "client_ip": ctx.request.client_ip,
            "timestamp": ctx.request.timestamp,
        }
        if self.log_headers:
            entry["headers"] = self._sanitize_headers(ctx.request.headers)
        if self.log_body and ctx.request.body:
            entry["body_size"] = len(ctx.request.body)

        ctx.set("log_entry", entry)
        ctx.set("log_start_time", start)
        self._record_request(time.time() - start)
        return ctx

    def process_response(self, ctx: MiddlewareContext) -> MiddlewareContext:
        entry = ctx.get("log_entry", {})
        if ctx.response:
            entry["status_code"] = ctx.response.status_code
            entry["response_time"] = ctx.elapsed_time
        if ctx.aborted:
            entry["aborted"] = True
            entry["abort_reason"] = ctx.abort_reason

        with self._lock:
            self._log_entries.append(entry)
            if len(self._log_entries) > self._max_entries:
                self._log_entries = self._log_entries[-self._max_entries:]
        return ctx

    def _sanitize_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
        sanitized = {}
        for k, v in headers.items():
            if k.lower() in self.sensitive_headers:
                sanitized[k] = "***REDACTED***"
            else:
                sanitized[k] = v
        return sanitized

    def get_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._log_entries[-limit:])

    def clear_logs(self) -> None:
        with self._lock:
            self._log_entries.clear()


class RateLimitMiddleware(MiddlewareBase):
    """Rate limiting middleware wrapper."""

    def __init__(self, rate_limiter: Any, key_type: str = "client_ip"):
        super().__init__("rate_limit", priority=20)
        self.rate_limiter = rate_limiter
        self.key_type = key_type

    def process_request(self, ctx: MiddlewareContext) -> MiddlewareContext:
        start = time.time()
        response = self.rate_limiter.handle_request(ctx.request, self.key_type)
        if response:
            ctx.abort("rate_limited", response)
        self._record_request(time.time() - start)
        return ctx


class CircuitBreakerMiddleware(MiddlewareBase):
    """Circuit breaker middleware wrapper."""

    def __init__(self, circuit_breaker_manager: Any):
        super().__init__("circuit_breaker", priority=25)
        self.cb_manager = circuit_breaker_manager

    def process_request(self, ctx: MiddlewareContext) -> MiddlewareContext:
        start = time.time()
        if ctx.route:
            breaker_name = ctx.route.name or ctx.route.path
            response = self.cb_manager.handle_request(breaker_name, ctx.request)
            if response:
                ctx.abort("circuit_open", response)
        self._record_request(time.time() - start)
        return ctx


class AuthenticationMiddleware(MiddlewareBase):
    """Authentication middleware wrapper."""

    def __init__(self, auth_handler: Any, exempt_paths: List[str] = None):
        super().__init__("authentication", priority=30)
        self.auth_handler = auth_handler
        self.exempt_paths = set(exempt_paths or [])

    def process_request(self, ctx: MiddlewareContext) -> MiddlewareContext:
        start = time.time()
        if ctx.request.path in self.exempt_paths:
            self._record_request(time.time() - start)
            return ctx
        if ctx.route and not ctx.route.auth_required:
            self._record_request(time.time() - start)
            return ctx
        if ctx.route and ctx.route.auth_required:
            success, info = self.auth_handler.authenticate(ctx.request)
            if not success:
                response = GatewayResponse.unauthorized(
                    info.get("error", "Authentication failed"),
                    ctx.request.request_id
                )
                ctx.abort("auth_failed", response)
            else:
                ctx.request.auth_info = info
        self._record_request(time.time() - start)
        return ctx


class CacheMiddleware(MiddlewareBase):
    """Caching middleware wrapper."""

    def __init__(self, cache: Any):
        super().__init__("cache", priority=35)
        self.cache = cache

    def process_request(self, ctx: MiddlewareContext) -> MiddlewareContext:
        start = time.time()
        if ctx.request.method != HttpMethod.GET:
            self._record_request(time.time() - start)
            return ctx
        cache_key = f"{ctx.request.method.value}:{ctx.request.path}"
        cached = self.cache.get(cache_key)
        if cached:
            cached.from_cache = True
            cached.request_id = ctx.request.request_id
            ctx.response = cached
            ctx.abort("cache_hit")
        else:
            ctx.set("cache_key", cache_key)
        self._record_request(time.time() - start)
        return ctx

    def process_response(self, ctx: MiddlewareContext) -> MiddlewareContext:
        cache_key = ctx.get("cache_key")
        if cache_key and ctx.response and ctx.response.is_success:
            self.cache.set(cache_key, ctx.response)
        return ctx


class HeaderInjectionMiddleware(MiddlewareBase):
    """Middleware for injecting custom headers."""

    def __init__(self, headers: Dict[str, str] = None):
        super().__init__("header_injection", priority=95)
        self.headers = headers or {}

    def process_request(self, ctx: MiddlewareContext) -> MiddlewareContext:
        for key, value in self.headers.items():
            ctx.request.set_header(key, value)
        return ctx

    def process_response(self, ctx: MiddlewareContext) -> MiddlewareContext:
        if ctx.response:
            ctx.response.set_header("X-Gateway", "APIGatewayAI")
            ctx.response.set_header("X-Request-Id", ctx.request.request_id)
        return ctx


class TimeoutMiddleware(MiddlewareBase):
    """Request timeout middleware."""

    def __init__(self, default_timeout: float = 30.0):
        super().__init__("timeout", priority=15)
        self.default_timeout = default_timeout

    def process_request(self, ctx: MiddlewareContext) -> MiddlewareContext:
        timeout = self.default_timeout
        if ctx.route and ctx.route.timeout > 0:
            timeout = ctx.route.timeout
        ctx.set("timeout", timeout)
        return ctx

    def process_response(self, ctx: MiddlewareContext) -> MiddlewareContext:
        timeout = ctx.get("timeout", self.default_timeout)
        if ctx.elapsed_time > timeout:
            ctx.metadata["timeout_exceeded"] = True
        return ctx


class IPFilterMiddleware(MiddlewareBase):
    """IP-based access control middleware."""

    def __init__(self, whitelist: List[str] = None, blacklist: List[str] = None):
        super().__init__("ip_filter", priority=12)
        self.whitelist = set(whitelist or [])
        self.blacklist = set(blacklist or [])

    def process_request(self, ctx: MiddlewareContext) -> MiddlewareContext:
        client_ip = ctx.request.client_ip

        if self.blacklist and client_ip in self.blacklist:
            response = GatewayResponse.error(403, "IP blocked", ctx.request.request_id)
            ctx.abort("ip_blocked", response)
            return ctx

        if self.whitelist and client_ip not in self.whitelist:
            response = GatewayResponse.error(403, "IP not whitelisted", ctx.request.request_id)
            ctx.abort("ip_not_whitelisted", response)
            return ctx

        return ctx

    def add_to_blacklist(self, ip: str) -> None:
        self.blacklist.add(ip)

    def remove_from_blacklist(self, ip: str) -> None:
        self.blacklist.discard(ip)

    def add_to_whitelist(self, ip: str) -> None:
        self.whitelist.add(ip)

    def remove_from_whitelist(self, ip: str) -> None:
        self.whitelist.discard(ip)


class MiddlewarePipeline:
    """Manages the middleware pipeline execution."""

    def __init__(self):
        self._middlewares: List[MiddlewareBase] = []
        self._lock = threading.Lock()
        self._execution_count = 0
        self._total_execution_time = 0.0

    def add(self, middleware: MiddlewareBase) -> None:
        with self._lock:
            self._middlewares.append(middleware)
            self._middlewares.sort(key=lambda m: m.priority)

    def remove(self, name: str) -> bool:
        with self._lock:
            for i, mw in enumerate(self._middlewares):
                if mw.name == name:
                    self._middlewares.pop(i)
                    return True
        return False

    def get(self, name: str) -> Optional[MiddlewareBase]:
        with self._lock:
            for mw in self._middlewares:
                if mw.name == name:
                    return mw
        return None

    def execute_request(self, ctx: MiddlewareContext) -> MiddlewareContext:
        start = time.time()
        with self._lock:
            middlewares = [m for m in self._middlewares if m.enabled]
        for mw in middlewares:
            ctx = mw.process_request(ctx)
            if ctx.aborted:
                break
        with self._lock:
            self._execution_count += 1
            self._total_execution_time += time.time() - start
        return ctx

    def execute_response(self, ctx: MiddlewareContext) -> MiddlewareContext:
        with self._lock:
            middlewares = [m for m in self._middlewares if m.enabled]
        for mw in reversed(middlewares):
            ctx = mw.process_response(ctx)
        return ctx

    def execute_error(self, ctx: MiddlewareContext, error: Exception) -> MiddlewareContext:
        with self._lock:
            middlewares = [m for m in self._middlewares if m.enabled]
        for mw in reversed(middlewares):
            ctx = mw.on_error(ctx, error)
        return ctx

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            avg_time = (self._total_execution_time / self._execution_count
                       if self._execution_count > 0 else 0)
            return {
                "middleware_count": len(self._middlewares),
                "execution_count": self._execution_count,
                "avg_execution_time": avg_time,
                "middlewares": [mw.get_stats() for mw in self._middlewares],
            }

    def clear(self) -> None:
        with self._lock:
            self._middlewares.clear()

    @property
    def count(self) -> int:
        return len(self._middlewares)

    def disable(self, name: str) -> bool:
        mw = self.get(name)
        if mw:
            mw.enabled = False
            return True
        return False

    def enable(self, name: str) -> bool:
        mw = self.get(name)
        if mw:
            mw.enabled = True
            return True
        return False
