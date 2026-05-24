"""Main gateway engine that orchestrates all components."""

import time
import threading
from typing import Any, Dict, List, Optional, Tuple
from src.core.config import GatewayConfig
from src.core.models import (
    GatewayRequest, GatewayResponse, Route, HttpMethod, BackendServer,
    MiddlewareContext, LoadBalanceStrategy, RouteMatchType, AuthMethod,
    TrafficMetrics, RateLimitAlgorithm
)
from src.gateway.router import RequestRouter, PathNormalizer
from src.gateway.rate_limiter import RateLimiter
from src.gateway.load_balancer import LoadBalancer
from src.gateway.circuit_breaker import CircuitBreakerManager, CircuitBreakerConfig
from src.gateway.middleware import (
    MiddlewarePipeline, CORSMiddleware, CompressionMiddleware,
    RequestLoggingMiddleware, HeaderInjectionMiddleware, TimeoutMiddleware,
    IPFilterMiddleware, RateLimitMiddleware, CircuitBreakerMiddleware,
    AuthenticationMiddleware, CacheMiddleware
)
from src.gateway.auth import AuthManager
from src.gateway.cache import ResponseCache
from src.gateway.logger import GatewayLogger


class GatewayEngine:
    """Main gateway engine orchestrating all components."""

    def __init__(self, config: Optional[GatewayConfig] = None):
        self.config = config or GatewayConfig()
        self._running = False
        self._start_time: float = 0

        # Core components
        self.router = RequestRouter()
        self.rate_limiter = RateLimiter()
        self.load_balancer = LoadBalancer()
        self.circuit_breaker_manager = CircuitBreakerManager()
        self.auth_manager = AuthManager(self.config.security)
        self.cache = ResponseCache(
            max_size=self.config.cache.max_size,
            default_ttl=self.config.cache.default_ttl,
            eviction_policy=self.config.cache.eviction_policy,
        )
        self.logger = GatewayLogger("gateway", self.config.logging.level)
        self.middleware_pipeline = MiddlewarePipeline()

        # Metrics
        self._total_requests = 0
        self._total_errors = 0
        self._total_response_time = 0.0
        self._active_requests = 0
        self._status_codes: Dict[int, int] = {}
        self._endpoint_stats: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

        # Setup
        self._setup_logging()
        self._setup_rate_limiting()
        self._setup_circuit_breakers()
        self._setup_middleware()

    def _setup_logging(self) -> None:
        from src.gateway.logger import BufferLogHandler, MetricsLogHandler
        buffer = BufferLogHandler("main_buffer")
        metrics = MetricsLogHandler("main_metrics")
        self.logger.add_handler(buffer)
        self.logger.add_handler(metrics)

    def _setup_rate_limiting(self) -> None:
        rl_config = self.config.rate_limit
        if rl_config.enabled:
            algorithm = RateLimitAlgorithm(rl_config.algorithm)
            self.rate_limiter.configure_global(
                rl_config.default_limit,
                rl_config.default_window,
                algorithm,
            )
            for ip in rl_config.blacklist:
                self.rate_limiter.add_to_blacklist(ip)
            for ip in rl_config.whitelist:
                self.rate_limiter.add_to_whitelist(ip)

    def _setup_circuit_breakers(self) -> None:
        cb_config = self.config.circuit_breaker
        if cb_config.enabled:
            config = CircuitBreakerConfig(
                failure_threshold=cb_config.failure_threshold,
                success_threshold=cb_config.success_threshold,
                timeout_seconds=cb_config.timeout_seconds,
                half_open_max_requests=cb_config.half_open_max_requests,
                failure_rate_threshold=cb_config.failure_rate_threshold,
                minimum_requests=cb_config.minimum_requests,
            )
            self.circuit_breaker_manager = CircuitBreakerManager(config)

    def _setup_middleware(self) -> None:
        # Add middleware in priority order
        self.middleware_pipeline.add(HeaderInjectionMiddleware())
        self.middleware_pipeline.add(TimeoutMiddleware(self.config.server.request_timeout))

        if self.config.security.ip_blacklist:
            self.middleware_pipeline.add(IPFilterMiddleware(
                blacklist=self.config.security.ip_blacklist
            ))

        if self.config.rate_limit.enabled:
            self.middleware_pipeline.add(RateLimitMiddleware(self.rate_limiter))

        self.middleware_pipeline.add(CircuitBreakerMiddleware(self.circuit_breaker_manager))
        self.middleware_pipeline.add(AuthenticationMiddleware(self.auth_manager))

        if self.config.cache.enabled:
            self.middleware_pipeline.add(CacheMiddleware(self.cache))

        if self.config.security.cors_enabled:
            self.middleware_pipeline.add(CORSMiddleware(
                allowed_origins=self.config.security.cors_origins,
                allowed_methods=self.config.security.cors_methods,
                allowed_headers=self.config.security.cors_headers,
                max_age=self.config.security.cors_max_age,
            ))

        self.middleware_pipeline.add(CompressionMiddleware())
        self.middleware_pipeline.add(RequestLoggingMiddleware())

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._start_time = time.time()
        self.logger.info("Gateway engine started")

    def stop(self) -> None:
        self._running = False
        self.logger.info("Gateway engine stopped")

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def uptime(self) -> float:
        if self._start_time == 0:
            return 0
        return time.time() - self._start_time

    def add_route(self, route: Route) -> None:
        self.router.add_route(route)
        self.logger.info(f"Route added: {route.path}")
        if route.rate_limit:
            from src.core.models import RateLimitRule
            rule = RateLimitRule(
                key=f"route:{route.path}",
                limit=route.rate_limit,
                window_seconds=route.rate_limit_window,
            )
            self.rate_limiter.add_rule(rule)

    def remove_route(self, path: str) -> bool:
        result = self.router.remove_route(path)
        if result:
            self.logger.info(f"Route removed: {path}")
        return result

    def add_backend(self, group: str, server: BackendServer) -> None:
        if group not in [g for g in self.load_balancer._server_groups]:
            self.load_balancer.register_group(group, [server])
        else:
            self.load_balancer._server_groups.setdefault(group, []).append(server)
        self.logger.info(f"Backend added to group '{group}': {server.url}")

    def process_request(self, request: GatewayRequest) -> GatewayResponse:
        start_time = time.time()

        with self._lock:
            self._total_requests += 1
            self._active_requests += 1

        try:
            # Normalize path
            request.path = PathNormalizer.normalize(request.path)

            # Create middleware context
            ctx = MiddlewareContext(request=request)

            # Execute request middleware
            ctx = self.middleware_pipeline.execute_request(ctx)

            # If middleware aborted, return early
            if ctx.aborted and ctx.response:
                self._record_response(ctx.response, start_time)
                return ctx.response

            # Route the request
            response = self.router.route(request)
            ctx.response = response

            # Execute response middleware
            ctx = self.middleware_pipeline.execute_response(ctx)

            if ctx.response:
                self._record_response(ctx.response, start_time)
                return ctx.response

            response = GatewayResponse.internal_error("No response generated", request.request_id)
            self._record_response(response, start_time)
            return response

        except Exception as e:
            self.logger.log_error(e, "process_request")
            with self._lock:
                self._total_errors += 1
            response = GatewayResponse.internal_error(str(e), request.request_id)
            self._record_response(response, start_time)
            return response

        finally:
            with self._lock:
                self._active_requests -= 1

    def _record_response(self, response: GatewayResponse, start_time: float) -> None:
        response.response_time = time.time() - start_time
        with self._lock:
            self._total_response_time += response.response_time
            code = response.status_code
            self._status_codes[code] = self._status_codes.get(code, 0) + 1
            if response.is_error:
                self._total_errors += 1

    def get_metrics(self) -> TrafficMetrics:
        with self._lock:
            avg_rt = (self._total_response_time / self._total_requests
                     if self._total_requests > 0 else 0)
            uptime = self.uptime
            rps = self._total_requests / uptime if uptime > 0 else 0
            return TrafficMetrics(
                total_requests=self._total_requests,
                successful_requests=self._total_requests - self._total_errors,
                failed_requests=self._total_errors,
                avg_response_time=avg_rt,
                requests_per_second=rps,
                active_connections=self._active_requests,
                status_code_distribution=dict(self._status_codes),
            )

    def get_status(self) -> Dict[str, Any]:
        return {
            "running": self._running,
            "uptime": self.uptime,
            "metrics": self.get_metrics().to_dict(),
            "routes": self.router.get_stats(),
            "rate_limiter": {
                "whitelist_size": self.rate_limiter.whitelist_size,
                "blacklist_size": self.rate_limiter.blacklist_size,
                "rule_count": self.rate_limiter.rule_count,
            },
            "circuit_breakers": self.circuit_breaker_manager.get_all_stats(),
            "cache": self.cache.get_stats(),
            "middleware": self.middleware_pipeline.get_stats(),
            "auth": self.auth_manager.get_stats(),
        }

    def reset_stats(self) -> None:
        with self._lock:
            self._total_requests = 0
            self._total_errors = 0
            self._total_response_time = 0.0
            self._active_requests = 0
            self._status_codes.clear()
            self._endpoint_stats.clear()
        self.router.reset_stats()

    def reload_config(self, new_config: GatewayConfig) -> None:
        self.config = new_config
        self._setup_rate_limiting()
        self._setup_circuit_breakers()
        self.logger.info("Configuration reloaded")

    def health_check(self) -> Dict[str, Any]:
        return {
            "status": "healthy" if self._running else "stopped",
            "uptime": self.uptime,
            "total_requests": self._total_requests,
            "error_rate": (self._total_errors / self._total_requests
                         if self._total_requests > 0 else 0),
        }
