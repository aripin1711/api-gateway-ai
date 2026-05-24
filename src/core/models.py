"""Core data models for the API Gateway."""

import time
import uuid
import hashlib
import json
from enum import Enum
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Callable, Union


class HttpMethod(Enum):
    """HTTP methods supported by the gateway."""
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"

    @classmethod
    def from_string(cls, method: str) -> "HttpMethod":
        method = method.upper().strip()
        for m in cls:
            if m.value == method:
                return m
        raise ValueError(f"Unsupported HTTP method: {method}")

    @classmethod
    def all_methods(cls) -> List[str]:
        return [m.value for m in cls]


class CircuitState(Enum):
    """Circuit breaker states."""
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class RouteMatchType(Enum):
    """Types of route matching."""
    EXACT = "exact"
    PREFIX = "prefix"
    REGEX = "regex"
    PARAMETERIZED = "parameterized"


class LoadBalanceStrategy(Enum):
    """Load balancing strategies."""
    ROUND_ROBIN = "round_robin"
    WEIGHTED_ROUND_ROBIN = "weighted_round_robin"
    LEAST_CONNECTIONS = "least_connections"
    RANDOM = "random"
    IP_HASH = "ip_hash"
    LEAST_RESPONSE_TIME = "least_response_time"


class RateLimitAlgorithm(Enum):
    """Rate limiting algorithms."""
    TOKEN_BUCKET = "token_bucket"
    SLIDING_WINDOW = "sliding_window"
    FIXED_WINDOW = "fixed_window"
    LEAKY_BUCKET = "leaky_bucket"


class AuthMethod(Enum):
    """Authentication methods."""
    API_KEY = "api_key"
    JWT = "jwt"
    BASIC = "basic"
    HMAC = "hmac"
    NONE = "none"


class ThreatLevel(Enum):
    """Threat severity levels."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class BackendServer:
    """Represents a backend server."""
    host: str
    port: int
    weight: int = 1
    is_healthy: bool = True
    active_connections: int = 0
    total_requests: int = 0
    failed_requests: int = 0
    total_response_time: float = 0.0
    last_health_check: float = field(default_factory=time.time)
    tags: Dict[str, str] = field(default_factory=dict)

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def avg_response_time(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return self.total_response_time / self.total_requests

    @property
    def error_rate(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return self.failed_requests / self.total_requests

    def record_request(self, response_time: float, success: bool = True) -> None:
        self.total_requests += 1
        self.total_response_time += response_time
        if not success:
            self.failed_requests += 1

    def increment_connections(self) -> int:
        self.active_connections += 1
        return self.active_connections

    def decrement_connections(self) -> int:
        if self.active_connections > 0:
            self.active_connections -= 1
        return self.active_connections

    def reset_stats(self) -> None:
        self.total_requests = 0
        self.failed_requests = 0
        self.total_response_time = 0.0
        self.active_connections = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "weight": self.weight,
            "is_healthy": self.is_healthy,
            "active_connections": self.active_connections,
            "total_requests": self.total_requests,
            "failed_requests": self.failed_requests,
            "avg_response_time": self.avg_response_time,
            "error_rate": self.error_rate,
            "tags": self.tags,
        }


@dataclass
class Route:
    """Represents a route configuration."""
    path: str
    methods: List[HttpMethod] = field(default_factory=lambda: [HttpMethod.GET])
    match_type: RouteMatchType = RouteMatchType.EXACT
    targets: List[BackendServer] = field(default_factory=list)
    rate_limit: Optional[int] = None
    rate_limit_window: int = 60
    auth_required: bool = False
    auth_method: AuthMethod = AuthMethod.API_KEY
    timeout: float = 30.0
    retry_count: int = 0
    strip_prefix: bool = False
    headers: Dict[str, str] = field(default_factory=dict)
    tags: Dict[str, str] = field(default_factory=dict)
    priority: int = 0
    name: str = ""
    load_balance_strategy: LoadBalanceStrategy = LoadBalanceStrategy.ROUND_ROBIN

    def matches_path(self, request_path: str) -> bool:
        if self.match_type == RouteMatchType.EXACT:
            return request_path == self.path
        elif self.match_type == RouteMatchType.PREFIX:
            return request_path.startswith(self.path)
        elif self.match_type == RouteMatchType.PARAMETERIZED:
            return self._match_parameterized(request_path)
        return False

    def _match_parameterized(self, request_path: str) -> bool:
        route_parts = self.path.strip("/").split("/")
        request_parts = request_path.strip("/").split("/")
        if len(route_parts) != len(request_parts):
            return False
        for rp, rqp in zip(route_parts, request_parts):
            if rp.startswith("{") and rp.endswith("}"):
                continue
            if rp != rqp:
                return False
        return True

    def extract_params(self, request_path: str) -> Dict[str, str]:
        params = {}
        if self.match_type != RouteMatchType.PARAMETERIZED:
            return params
        route_parts = self.path.strip("/").split("/")
        request_parts = request_path.strip("/").split("/")
        for rp, rqp in zip(route_parts, request_parts):
            if rp.startswith("{") and rp.endswith("}"):
                param_name = rp[1:-1]
                params[param_name] = rqp
        return params

    def matches_method(self, method: HttpMethod) -> bool:
        return method in self.methods

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "methods": [m.value for m in self.methods],
            "match_type": self.match_type.value,
            "targets": [t.to_dict() for t in self.targets],
            "rate_limit": self.rate_limit,
            "auth_required": self.auth_required,
            "name": self.name,
            "priority": self.priority,
        }


@dataclass
class GatewayRequest:
    """Represents an incoming gateway request."""
    method: HttpMethod
    path: str
    headers: Dict[str, str] = field(default_factory=dict)
    query_params: Dict[str, str] = field(default_factory=dict)
    body: Optional[bytes] = None
    client_ip: str = "0.0.0.0"
    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: float = field(default_factory=time.time)
    route_params: Dict[str, str] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    auth_info: Dict[str, Any] = field(default_factory=dict)

    def get_header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), self.headers.get(name, default))

    def set_header(self, name: str, value: str) -> None:
        self.headers[name.lower()] = value

    def get_query_param(self, name: str, default: str = "") -> str:
        return self.query_params.get(name, default)

    @property
    def content_type(self) -> str:
        return self.get_header("content-type", "application/json")

    @property
    def user_agent(self) -> str:
        return self.get_header("user-agent", "")

    @property
    def authorization(self) -> str:
        return self.get_header("authorization", "")

    @property
    def api_key(self) -> str:
        return self.get_header("x-api-key", "")

    def get_body_as_dict(self) -> Dict[str, Any]:
        if self.body is None:
            return {}
        try:
            return json.loads(self.body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "method": self.method.value,
            "path": self.path,
            "headers": self.headers,
            "client_ip": self.client_ip,
            "request_id": self.request_id,
            "timestamp": self.timestamp,
        }


@dataclass
class GatewayResponse:
    """Represents a gateway response."""
    status_code: int = 200
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[bytes] = None
    request_id: str = ""
    response_time: float = 0.0
    from_cache: bool = False
    error_message: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def set_header(self, name: str, value: str) -> None:
        self.headers[name.lower()] = value

    def get_header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def set_json_body(self, data: Any) -> None:
        self.body = json.dumps(data).encode("utf-8")
        self.headers["content-type"] = "application/json"

    def get_body_as_dict(self) -> Dict[str, Any]:
        if self.body is None:
            return {}
        try:
            return json.loads(self.body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}

    @property
    def is_success(self) -> bool:
        return 200 <= self.status_code < 300

    @property
    def is_error(self) -> bool:
        return self.status_code >= 400

    @property
    def is_redirect(self) -> bool:
        return 300 <= self.status_code < 400

    @classmethod
    def error(cls, status_code: int, message: str, request_id: str = "") -> "GatewayResponse":
        resp = cls(status_code=status_code, request_id=request_id, error_message=message)
        resp.set_json_body({"error": message, "status_code": status_code})
        return resp

    @classmethod
    def success(cls, data: Any = None, request_id: str = "") -> "GatewayResponse":
        resp = cls(status_code=200, request_id=request_id)
        if data is not None:
            resp.set_json_body(data)
        return resp

    @classmethod
    def not_found(cls, message: str = "Not Found", request_id: str = "") -> "GatewayResponse":
        return cls.error(404, message, request_id)

    @classmethod
    def unauthorized(cls, message: str = "Unauthorized", request_id: str = "") -> "GatewayResponse":
        return cls.error(401, message, request_id)

    @classmethod
    def rate_limited(cls, message: str = "Rate limit exceeded", request_id: str = "") -> "GatewayResponse":
        return cls.error(429, message, request_id)

    @classmethod
    def service_unavailable(cls, message: str = "Service Unavailable", request_id: str = "") -> "GatewayResponse":
        return cls.error(503, message, request_id)

    @classmethod
    def bad_request(cls, message: str = "Bad Request", request_id: str = "") -> "GatewayResponse":
        return cls.error(400, message, request_id)

    @classmethod
    def internal_error(cls, message: str = "Internal Server Error", request_id: str = "") -> "GatewayResponse":
        return cls.error(500, message, request_id)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status_code": self.status_code,
            "headers": self.headers,
            "request_id": self.request_id,
            "response_time": self.response_time,
            "from_cache": self.from_cache,
            "error_message": self.error_message,
        }


@dataclass
class RateLimitRule:
    """Rate limiting rule configuration."""
    key: str
    limit: int
    window_seconds: int = 60
    algorithm: RateLimitAlgorithm = RateLimitAlgorithm.TOKEN_BUCKET
    burst_limit: Optional[int] = None
    penalty_seconds: int = 0
    description: str = ""

    def __post_init__(self):
        if self.limit <= 0:
            raise ValueError("Rate limit must be positive")
        if self.window_seconds <= 0:
            raise ValueError("Window seconds must be positive")
        if self.burst_limit is not None and self.burst_limit < self.limit:
            raise ValueError("Burst limit must be >= limit")


@dataclass
class CircuitBreakerConfig:
    """Circuit breaker configuration."""
    failure_threshold: int = 5
    success_threshold: int = 3
    timeout_seconds: float = 30.0
    half_open_max_requests: int = 3
    failure_rate_threshold: float = 0.5
    minimum_requests: int = 10
    monitor_interval: float = 5.0
    excluded_exceptions: List[str] = field(default_factory=list)

    def __post_init__(self):
        if self.failure_threshold <= 0:
            raise ValueError("Failure threshold must be positive")
        if self.success_threshold <= 0:
            raise ValueError("Success threshold must be positive")
        if self.timeout_seconds <= 0:
            raise ValueError("Timeout must be positive")


@dataclass
class CacheEntry:
    """Cache entry with TTL support."""
    key: str
    value: Any
    created_at: float = field(default_factory=time.time)
    ttl: float = 300.0
    access_count: int = 0
    last_accessed: float = field(default_factory=time.time)
    size_bytes: int = 0
    tags: List[str] = field(default_factory=list)

    @property
    def is_expired(self) -> bool:
        return time.time() - self.created_at > self.ttl

    @property
    def age(self) -> float:
        return time.time() - self.created_at

    def access(self) -> Any:
        self.access_count += 1
        self.last_accessed = time.time()
        return self.value

    def to_dict(self) -> Dict[str, Any]:
        return {
            "key": self.key,
            "created_at": self.created_at,
            "ttl": self.ttl,
            "access_count": self.access_count,
            "is_expired": self.is_expired,
            "age": self.age,
            "size_bytes": self.size_bytes,
        }


@dataclass
class ThreatEvent:
    """Represents a detected security threat."""
    threat_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    threat_type: str = ""
    level: ThreatLevel = ThreatLevel.LOW
    source_ip: str = ""
    description: str = ""
    timestamp: float = field(default_factory=time.time)
    request_id: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    mitigated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "threat_id": self.threat_id,
            "threat_type": self.threat_type,
            "level": self.level.value,
            "source_ip": self.source_ip,
            "description": self.description,
            "timestamp": self.timestamp,
            "mitigated": self.mitigated,
        }


@dataclass
class TrafficMetrics:
    """Traffic metrics snapshot."""
    total_requests: int = 0
    successful_requests: int = 0
    failed_requests: int = 0
    avg_response_time: float = 0.0
    requests_per_second: float = 0.0
    active_connections: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    timestamp: float = field(default_factory=time.time)
    status_code_distribution: Dict[int, int] = field(default_factory=dict)
    endpoint_metrics: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    @property
    def error_rate(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return self.failed_requests / self.total_requests

    @property
    def success_rate(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return self.successful_requests / self.total_requests

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_requests": self.total_requests,
            "successful_requests": self.successful_requests,
            "failed_requests": self.failed_requests,
            "error_rate": self.error_rate,
            "avg_response_time": self.avg_response_time,
            "requests_per_second": self.requests_per_second,
            "active_connections": self.active_connections,
            "timestamp": self.timestamp,
        }


@dataclass
class AuthToken:
    """Authentication token."""
    token_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    user_id: str = ""
    scopes: List[str] = field(default_factory=list)
    issued_at: float = field(default_factory=time.time)
    expires_at: float = 0.0
    is_revoked: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_expired(self) -> bool:
        if self.expires_at <= 0:
            return False
        return time.time() > self.expires_at

    @property
    def is_valid(self) -> bool:
        return not self.is_revoked and not self.is_expired

    def revoke(self) -> None:
        self.is_revoked = True

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes or "*" in self.scopes

    def to_dict(self) -> Dict[str, Any]:
        return {
            "token_id": self.token_id,
            "user_id": self.user_id,
            "scopes": self.scopes,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "is_valid": self.is_valid,
        }


@dataclass
class MiddlewareContext:
    """Context passed through middleware chain."""
    request: GatewayRequest
    response: Optional[GatewayResponse] = None
    route: Optional[Route] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    start_time: float = field(default_factory=time.time)
    aborted: bool = False
    abort_reason: str = ""
    middleware_data: Dict[str, Any] = field(default_factory=dict)

    def abort(self, reason: str, response: Optional[GatewayResponse] = None) -> None:
        self.aborted = True
        self.abort_reason = reason
        if response:
            self.response = response

    @property
    def elapsed_time(self) -> float:
        return time.time() - self.start_time

    def set(self, key: str, value: Any) -> None:
        self.middleware_data[key] = value

    def get(self, key: str, default: Any = None) -> Any:
        return self.middleware_data.get(key, default)


@dataclass
class SecurityConfig:
    """Security configuration for the API gateway."""
    auth_enabled: bool = True
    default_auth_method: str = "api_key"
    jwt_secret: str = "default-secret-change-me"
    jwt_algorithm: str = "HS256"
    jwt_expiration: int = 3600
    rate_limit_enabled: bool = True
    cors_enabled: bool = True
    cors_origins: List[str] = field(default_factory=lambda: ["*"])
    blocked_ips: List[str] = field(default_factory=list)
    allowed_ips: List[str] = field(default_factory=list)
    max_request_size: int = 10485760  # 10MB
    request_timeout: int = 30
    ssl_required: bool = False
    ip_reputation_enabled: bool = True
    
    def is_ip_blocked(self, ip: str) -> bool:
        """Check if an IP is blocked."""
        if ip in self.blocked_ips:
            return True
        if self.allowed_ips and ip not in self.allowed_ips:
            return True
        return False
    
    def block_ip(self, ip: str) -> None:
        """Add IP to blocklist."""
        if ip not in self.blocked_ips:
            self.blocked_ips.append(ip)
    
    def unblock_ip(self, ip: str) -> None:
        """Remove IP from blocklist."""
        if ip in self.blocked_ips:
            self.blocked_ips.remove(ip)
