"""Test fixtures for the API Gateway test suite."""

import time
import pytest
from src.core.models import (
    BackendServer, Route, GatewayRequest, GatewayResponse, HttpMethod,
    RouteMatchType, LoadBalanceStrategy, RateLimitAlgorithm, AuthMethod,
    CircuitBreakerConfig, RateLimitRule, ThreatLevel, CircuitState
)
from src.core.config import GatewayConfig, ServerConfig, SecurityConfig, RateLimitConfig, CacheConfig
from src.core.engine import GatewayEngine
from src.gateway.router import RequestRouter, RouteMatcher, PathNormalizer
from src.gateway.rate_limiter import (
    RateLimiter, TokenBucket, SlidingWindowCounter, FixedWindowCounter, LeakyBucket
)
from src.gateway.load_balancer import (
    LoadBalancer, RoundRobinBalancer, WeightedRoundRobinBalancer,
    LeastConnectionsBalancer, RandomBalancer, IPHashBalancer, HealthChecker
)
from src.gateway.circuit_breaker import CircuitBreaker, CircuitBreakerManager
from src.gateway.middleware import (
    MiddlewarePipeline, CORSMiddleware, CompressionMiddleware,
    RequestLoggingMiddleware, HeaderInjectionMiddleware, TimeoutMiddleware,
    IPFilterMiddleware, RateLimitMiddleware, CacheMiddleware
)
from src.gateway.auth import (
    AuthManager, APIKeyAuthenticator, JWTAuthenticator, HMACAuthenticator
)
from src.gateway.cache import ResponseCache, LRUCache, LFUCache, FIFOCache
from src.gateway.logger import GatewayLogger, BufferLogHandler, MetricsLogHandler
from src.agents.traffic_analyzer import TrafficAnalyzer, TimeSeriesBuffer
from src.agents.threat_detector import ThreatDetector, RequestAnalyzer, IPReputation
from src.agents.optimizer import Optimizer, CacheOptimizer, LoadBalancerOptimizer
from src.agents.anomaly_monitor import AnomalyMonitor, MetricTracker, CorrelationMonitor


@pytest.fixture
def backend_server():
    def factory(host="localhost", port=8080, weight=1):
        return BackendServer(host=host, port=port, weight=weight)
    return factory


@pytest.fixture
def sample_servers():
    return [
        BackendServer(host="server1", port=8080, weight=1),
        BackendServer(host="server2", port=8081, weight=2),
        BackendServer(host="server3", port=8082, weight=1),
    ]


@pytest.fixture
def sample_route(sample_servers):
    return Route(
        path="/api/v1/users",
        methods=[HttpMethod.GET, HttpMethod.POST],
        targets=sample_servers,
        match_type=RouteMatchType.EXACT,
        name="users_route",
        auth_required=False,
    )


@pytest.fixture
def parameterized_route(sample_servers):
    return Route(
        path="/api/v1/users/{id}",
        methods=[HttpMethod.GET],
        targets=sample_servers,
        match_type=RouteMatchType.PARAMETERIZED,
        name="user_detail_route",
    )


@pytest.fixture
def prefix_route(sample_servers):
    return Route(
        path="/api/v1/",
        methods=[HttpMethod.GET],
        targets=sample_servers,
        match_type=RouteMatchType.PREFIX,
        name="api_prefix_route",
    )


@pytest.fixture
def sample_request():
    def factory(method=HttpMethod.GET, path="/api/v1/users", client_ip="192.168.1.1",
                headers=None, query_params=None, body=None):
        return GatewayRequest(
            method=method,
            path=path,
            headers=headers or {},
            query_params=query_params or {},
            body=body,
            client_ip=client_ip,
        )
    return factory


@pytest.fixture
def router():
    r = RequestRouter()
    return r


@pytest.fixture
def rate_limiter():
    rl = RateLimiter()
    return rl


@pytest.fixture
def token_bucket():
    return TokenBucket(rate=10, capacity=20)


@pytest.fixture
def sliding_window():
    return SlidingWindowCounter(limit=100, window_seconds=60)


@pytest.fixture
def fixed_window():
    return FixedWindowCounter(limit=100, window_seconds=60)


@pytest.fixture
def leaky_bucket():
    return LeakyBucket(rate=10, capacity=20)


@pytest.fixture
def load_balancer():
    return LoadBalancer()


@pytest.fixture
def round_robin():
    return RoundRobinBalancer()


@pytest.fixture
def circuit_breaker():
    return CircuitBreaker("test_breaker")


@pytest.fixture
def cb_manager():
    return CircuitBreakerManager()


@pytest.fixture
def middleware_pipeline():
    return MiddlewarePipeline()


@pytest.fixture
def auth_manager():
    config = SecurityConfig(auth_enabled=True)
    return AuthManager(config)


@pytest.fixture
def api_key_auth():
    return APIKeyAuthenticator()


@pytest.fixture
def jwt_auth():
    return JWTAuthenticator(secret="test-secret")


@pytest.fixture
def hmac_auth():
    return HMACAuthenticator(secret="test-secret")


@pytest.fixture
def response_cache():
    return ResponseCache(max_size=100, default_ttl=300)


@pytest.fixture
def lru_cache():
    return LRUCache(max_size=100)


@pytest.fixture
def gateway_logger():
    return GatewayLogger("test", "DEBUG")


@pytest.fixture
def traffic_analyzer():
    return TrafficAnalyzer(window_seconds=300)


@pytest.fixture
def threat_detector():
    return ThreatDetector()


@pytest.fixture
def optimizer():
    return Optimizer()


@pytest.fixture
def anomaly_monitor():
    return AnomalyMonitor()


@pytest.fixture
def gateway_config():
    config = GatewayConfig()
    config.server.host = "127.0.0.1"
    config.server.port = 8080
    config.rate_limit.enabled = True
    config.rate_limit.default_limit = 100
    config.cache.enabled = True
    config.security.auth_enabled = False
    return config


@pytest.fixture
def gateway_engine(gateway_config):
    engine = GatewayEngine(gateway_config)
    return engine


@pytest.fixture
def sample_response():
    def factory(status_code=200, body=None, request_id="test-123"):
        resp = GatewayResponse(status_code=status_code, request_id=request_id)
        if body:
            resp.set_json_body(body)
        return resp
    return factory


@pytest.fixture
def ip_reputation():
    return IPReputation()


@pytest.fixture
def request_analyzer():
    return RequestAnalyzer()


@pytest.fixture
def time_series_buffer():
    return TimeSeriesBuffer(max_points=100, window_seconds=60)


@pytest.fixture
def metric_tracker():
    return MetricTracker("test_metric", window_size=100, alert_threshold=3.0)


@pytest.fixture
def correlation_monitor():
    return CorrelationMonitor()


@pytest.fixture
def health_checker():
    return HealthChecker()


@pytest.fixture
def path_normalizer():
    return PathNormalizer()
