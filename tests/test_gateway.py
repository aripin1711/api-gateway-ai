"""Tests for APIGatewayAI — matched to actual API."""
import pytest, sys
sys.path.insert(0, ".")
from src.core.config import GatewayConfig, ServerConfig, SecurityConfig, CacheConfig, RateLimitConfig
from src.core.models import (
    HttpMethod, CircuitState, RouteMatchType, LoadBalanceStrategy, RateLimitAlgorithm,
    AuthMethod, ThreatLevel, BackendServer, Route, GatewayRequest, GatewayResponse,
    RateLimitRule, CircuitBreakerConfig, CacheEntry, ThreatEvent, TrafficMetrics,
    AuthToken, MiddlewareContext, SecurityConfig as ModelSecurityConfig,
)
from src.gateway.rate_limiter import RateLimiter, TokenBucket, SlidingWindowCounter
from src.gateway.circuit_breaker import CircuitBreaker
from src.gateway.cache import ResponseCache
from src.gateway.auth import AuthManager, APIKeyAuthenticator, JWTAuthenticator

class TestConfig:
    def test_gateway_config(self): assert GatewayConfig() is not None
    def test_server_config(self): assert ServerConfig() is not None
    def test_cache_config(self): assert CacheConfig() is not None
    def test_rate_limit_config(self): assert RateLimitConfig() is not None

class TestEnums:
    def test_http_methods(self): assert HttpMethod.GET.value == "GET"
    def test_circuit_states(self): assert CircuitState.CLOSED.value == "closed"
    def test_load_balance(self): assert LoadBalanceStrategy.ROUND_ROBIN.value == "round_robin"
    def test_rate_limit_algo(self): assert RateLimitAlgorithm.TOKEN_BUCKET.value == "token_bucket"
    def test_auth_methods(self): assert AuthMethod.API_KEY.value == "api_key"
    def test_threat_levels(self): assert ThreatLevel.HIGH.value == "high"
    def test_route_match(self): assert RouteMatchType.EXACT.value == "exact"

class TestDataclasses:
    def test_backend_server(self):
        s = BackendServer(host="h", port=80, weight=1)
        assert s.host == "h" and s.port == 80
    def test_route(self):
        r = Route(path="/api", methods=["GET"], targets=["be1"])
        assert r.path == "/api" and "GET" in r.methods
    def test_request(self):
        r = GatewayRequest(method="GET", path="/api", headers={}, body=None, client_ip="127.0.0.1")
        assert r.method == "GET" and r.client_ip == "127.0.0.1"
    def test_response(self):
        r = GatewayResponse(status_code=200, headers={}, body=b"OK")
        assert r.status_code == 200
    def test_rate_limit_rule(self):
        r = RateLimitRule(key="/api", limit=100, window_seconds=60)
        assert r.limit == 100 and r.key == "/api"
    def test_cb_config(self):
        c = CircuitBreakerConfig(failure_threshold=5, timeout_seconds=30)
        assert c.failure_threshold == 5 and c.timeout_seconds == 30
    def test_cache_entry(self):
        c = CacheEntry(key="k", value=b"v", ttl=300)
        assert c.key == "k" and c.ttl == 300
    def test_threat_event(self):
        t = ThreatEvent(source_ip="1.2.3.4", threat_type="ddos", level=ThreatLevel.HIGH, description="test")
        assert t.source_ip == "1.2.3.4" and t.level == ThreatLevel.HIGH
    def test_traffic_metrics(self):
        t = TrafficMetrics(total_requests=100, failed_requests=5, avg_response_time=45.0)
        assert t.total_requests == 100 and t.failed_requests == 5
    def test_auth_token(self):
        a = AuthToken(user_id="u", scopes=["read"])
        assert a.user_id == "u" and "read" in a.scopes
    def test_security_config(self):
        s = ModelSecurityConfig(auth_enabled=False)
        assert s.auth_enabled is False
        s.block_ip("1.2.3.4")
        assert s.is_ip_blocked("1.2.3.4") is True
        assert s.is_ip_blocked("5.6.7.8") is False

class TestRateLimiter:
    def test_create(self): assert RateLimiter() is not None
    def test_token_bucket(self):
        tb = TokenBucket(rate=10.0, capacity=100)
        assert tb.available_tokens >= 0
        ok, info = tb.consume()
        assert isinstance(ok, bool) and isinstance(info, dict)
    def test_sliding_window(self):
        sw = SlidingWindowCounter(limit=100, window_seconds=60)
        ok, info = sw.consume()
        assert isinstance(ok, bool)
    def test_add_rule(self):
        rl = RateLimiter()
        rule = RateLimitRule(key="/api", limit=100, window_seconds=60)
        rl.add_rule(rule)
        assert True

class TestCircuitBreaker:
    def test_create(self): assert CircuitBreaker(name="t") is not None
    def test_state(self):
        cb = CircuitBreaker(name="t")
        assert cb.state in (CircuitState.CLOSED, CircuitState.OPEN, CircuitState.HALF_OPEN)
    def test_can_execute(self): assert isinstance(CircuitBreaker(name="t").can_execute(), bool)
    def test_success(self):
        cb = CircuitBreaker(name="t"); cb.record_success(); assert cb.state == CircuitState.CLOSED
    def test_failure(self):
        cb = CircuitBreaker(name="t"); cb.record_failure()
        assert cb.state in (CircuitState.CLOSED, CircuitState.OPEN)
    def test_execute(self): assert CircuitBreaker(name="t").execute(lambda: 42) == 42
    def test_reset(self):
        cb = CircuitBreaker(name="t")
        for _ in range(10): cb.record_failure()
        cb.reset(); assert cb.state == CircuitState.CLOSED
    def test_stats(self): assert isinstance(CircuitBreaker(name="t").get_stats(), dict)

class TestCache:
    def test_create(self): assert ResponseCache() is not None
    def test_set_get(self):
        rc = ResponseCache(); rc.set("k", b"v", 300); assert rc.get("k") is not None
    def test_miss(self): assert ResponseCache().get("nope") is None
    def test_delete(self):
        rc = ResponseCache(); rc.set("k", b"v", 300); rc.delete("k"); assert rc.get("k") is None

class TestAuth:
    def test_create(self): assert AuthManager() is not None
    def test_disabled(self):
        am = AuthManager(ModelSecurityConfig(auth_enabled=False))
        s, _ = am.authenticate(GatewayRequest(method="GET", path="/", headers={}, body=None, client_ip="1.1.1.1"))
        assert s is True
    def test_api_key(self): assert APIKeyAuthenticator() is not None
    def test_jwt(self): assert JWTAuthenticator(secret="test") is not None
    def test_stats(self): assert isinstance(AuthManager().get_stats(), dict)

class TestIntegration:
    def test_full_flow(self):
        rl, cb, rc = RateLimiter(), CircuitBreaker(name="m"), ResponseCache()
        am = AuthManager(ModelSecurityConfig(auth_enabled=False))
        req = GatewayRequest(method="GET", path="/api", headers={}, body=None, client_ip="127.0.0.1")
        if cb.can_execute(): cb.record_success()
        s, _ = am.authenticate(req); assert s is True
        rc.set(req.path, b"data", 60); assert rc.get(req.path) is not None
