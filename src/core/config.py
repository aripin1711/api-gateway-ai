"""Configuration management for the API Gateway."""

import os
import json
import copy
import re
from typing import Any, Dict, List, Optional, Tuple
from dataclasses import dataclass, field


@dataclass
class ServerConfig:
    """Server configuration."""
    host: str = "0.0.0.0"
    port: int = 8080
    workers: int = 4
    max_connections: int = 10000
    keep_alive_timeout: int = 60
    request_timeout: float = 30.0
    max_request_size: int = 10 * 1024 * 1024  # 10MB
    ssl_enabled: bool = False
    ssl_certfile: str = ""
    ssl_keyfile: str = ""
    debug: bool = False

    def validate(self) -> List[str]:
        errors = []
        if not (1 <= self.port <= 65535):
            errors.append(f"Invalid port: {self.port}")
        if self.workers < 1:
            errors.append(f"Invalid workers count: {self.workers}")
        if self.max_connections < 1:
            errors.append(f"Invalid max connections: {self.max_connections}")
        if self.request_timeout <= 0:
            errors.append(f"Invalid request timeout: {self.request_timeout}")
        if self.max_request_size < 1:
            errors.append(f"Invalid max request size: {self.max_request_size}")
        return errors

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "workers": self.workers,
            "max_connections": self.max_connections,
            "keep_alive_timeout": self.keep_alive_timeout,
            "request_timeout": self.request_timeout,
            "max_request_size": self.max_request_size,
            "ssl_enabled": self.ssl_enabled,
            "debug": self.debug,
        }


@dataclass
class LoggingConfig:
    """Logging configuration."""
    level: str = "INFO"
    format: str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    file_path: str = ""
    max_file_size: int = 10 * 1024 * 1024
    backup_count: int = 5
    enable_console: bool = True
    enable_structured: bool = False
    log_request_body: bool = False
    log_response_body: bool = False
    sensitive_headers: List[str] = field(
        default_factory=lambda: ["authorization", "x-api-key", "cookie"]
    )

    def validate(self) -> List[str]:
        errors = []
        valid_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
        if self.level.upper() not in valid_levels:
            errors.append(f"Invalid log level: {self.level}")
        return errors

    def to_dict(self) -> Dict[str, Any]:
        return {
            "level": self.level,
            "format": self.format,
            "file_path": self.file_path,
            "enable_console": self.enable_console,
            "enable_structured": self.enable_structured,
        }


@dataclass
class RateLimitConfig:
    """Rate limit global configuration."""
    enabled: bool = True
    default_limit: int = 100
    default_window: int = 60
    algorithm: str = "token_bucket"
    key_extractor: str = "client_ip"
    burst_multiplier: float = 1.5
    penalty_duration: int = 0
    cleanup_interval: int = 300
    whitelist: List[str] = field(default_factory=list)
    blacklist: List[str] = field(default_factory=list)

    def validate(self) -> List[str]:
        errors = []
        if self.default_limit < 1:
            errors.append(f"Invalid default limit: {self.default_limit}")
        if self.default_window < 1:
            errors.append(f"Invalid default window: {self.default_window}")
        valid_algorithms = ["token_bucket", "sliding_window", "fixed_window", "leaky_bucket"]
        if self.algorithm not in valid_algorithms:
            errors.append(f"Invalid rate limit algorithm: {self.algorithm}")
        return errors

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "default_limit": self.default_limit,
            "default_window": self.default_window,
            "algorithm": self.algorithm,
            "key_extractor": self.key_extractor,
            "burst_multiplier": self.burst_multiplier,
        }


@dataclass
class CacheConfig:
    """Cache configuration."""
    enabled: bool = True
    max_size: int = 1000
    default_ttl: int = 300
    eviction_policy: str = "lru"
    cacheable_methods: List[str] = field(default_factory=lambda: ["GET"])
    cacheable_status_codes: List[int] = field(default_factory=lambda: [200, 201, 204])
    vary_headers: List[str] = field(default_factory=list)
    ignore_query_params: bool = False
    compress: bool = False

    def validate(self) -> List[str]:
        errors = []
        if self.max_size < 1:
            errors.append(f"Invalid max size: {self.max_size}")
        if self.default_ttl < 0:
            errors.append(f"Invalid default TTL: {self.default_ttl}")
        valid_policies = ["lru", "lfu", "fifo", "random"]
        if self.eviction_policy not in valid_policies:
            errors.append(f"Invalid eviction policy: {self.eviction_policy}")
        return errors

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "max_size": self.max_size,
            "default_ttl": self.default_ttl,
            "eviction_policy": self.eviction_policy,
            "cacheable_methods": self.cacheable_methods,
            "cacheable_status_codes": self.cacheable_status_codes,
        }


@dataclass
class SecurityConfig:
    """Security configuration."""
    auth_enabled: bool = False
    default_auth_method: str = "api_key"
    jwt_secret: str = "change-me-in-production"
    jwt_algorithm: str = "HS256"
    jwt_expiration: int = 3600
    api_keys: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    cors_enabled: bool = True
    cors_origins: List[str] = field(default_factory=lambda: ["*"])
    cors_methods: List[str] = field(
        default_factory=lambda: ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"]
    )
    cors_headers: List[str] = field(
        default_factory=lambda: ["Content-Type", "Authorization", "X-API-Key"]
    )
    cors_max_age: int = 3600
    ip_blacklist: List[str] = field(default_factory=list)
    ip_whitelist: List[str] = field(default_factory=list)
    max_header_size: int = 8192
    rate_limit_per_ip: int = 1000

    def validate(self) -> List[str]:
        errors = []
        valid_auth = ["api_key", "jwt", "basic", "hmac", "none"]
        if self.default_auth_method not in valid_auth:
            errors.append(f"Invalid auth method: {self.default_auth_method}")
        valid_jwt = ["HS256", "HS384", "HS512", "RS256", "RS384", "RS512"]
        if self.jwt_algorithm not in valid_jwt:
            errors.append(f"Invalid JWT algorithm: {self.jwt_algorithm}")
        return errors

    def to_dict(self) -> Dict[str, Any]:
        return {
            "auth_enabled": self.auth_enabled,
            "default_auth_method": self.default_auth_method,
            "cors_enabled": self.cors_enabled,
            "cors_origins": self.cors_origins,
            "ip_blacklist_count": len(self.ip_blacklist),
            "ip_whitelist_count": len(self.ip_whitelist),
        }

    def add_api_key(self, key: str, user_id: str, scopes: List[str] = None,
                    rate_limit: int = 0, description: str = "") -> None:
        self.api_keys[key] = {
            "user_id": user_id,
            "scopes": scopes or ["*"],
            "rate_limit": rate_limit,
            "description": description,
            "enabled": True,
        }

    def remove_api_key(self, key: str) -> bool:
        if key in self.api_keys:
            del self.api_keys[key]
            return True
        return False

    def validate_api_key(self, key: str) -> Optional[Dict[str, Any]]:
        key_info = self.api_keys.get(key)
        if key_info and key_info.get("enabled", True):
            return key_info
        return None

    def is_ip_blocked(self, ip: str) -> bool:
        return ip in self.ip_blacklist

    def is_ip_allowed(self, ip: str) -> bool:
        if not self.ip_whitelist:
            return True
        return ip in self.ip_whitelist


@dataclass
class CircuitBreakerDefaults:
    """Default circuit breaker configuration."""
    enabled: bool = True
    failure_threshold: int = 5
    success_threshold: int = 3
    timeout_seconds: float = 30.0
    half_open_max_requests: int = 3
    failure_rate_threshold: float = 0.5
    minimum_requests: int = 10

    def validate(self) -> List[str]:
        errors = []
        if self.failure_threshold < 1:
            errors.append(f"Invalid failure threshold: {self.failure_threshold}")
        if self.success_threshold < 1:
            errors.append(f"Invalid success threshold: {self.success_threshold}")
        if self.timeout_seconds <= 0:
            errors.append(f"Invalid timeout: {self.timeout_seconds}")
        if not 0.0 < self.failure_rate_threshold <= 1.0:
            errors.append(f"Invalid failure rate threshold: {self.failure_rate_threshold}")
        return errors

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "failure_threshold": self.failure_threshold,
            "success_threshold": self.success_threshold,
            "timeout_seconds": self.timeout_seconds,
            "half_open_max_requests": self.half_open_max_requests,
            "failure_rate_threshold": self.failure_rate_threshold,
            "minimum_requests": self.minimum_requests,
        }


class GatewayConfig:
    """Main gateway configuration manager."""

    def __init__(self, config_path: Optional[str] = None):
        self.server = ServerConfig()
        self.logging = LoggingConfig()
        self.rate_limit = RateLimitConfig()
        self.cache = CacheConfig()
        self.security = SecurityConfig()
        self.circuit_breaker = CircuitBreakerDefaults()
        self.routes: List[Dict[str, Any]] = []
        self.backends: List[Dict[str, Any]] = []
        self._config_path = config_path
        self._watchers: List[Any] = []
        self._overrides: Dict[str, Any] = {}

        if config_path and os.path.exists(config_path):
            self.load_from_file(config_path)

    def load_from_file(self, path: str) -> None:
        with open(path, "r") as f:
            data = json.load(f)
        self.load_from_dict(data)

    def load_from_dict(self, data: Dict[str, Any]) -> None:
        if "server" in data:
            self._apply_server_config(data["server"])
        if "logging" in data:
            self._apply_logging_config(data["logging"])
        if "rate_limit" in data:
            self._apply_rate_limit_config(data["rate_limit"])
        if "cache" in data:
            self._apply_cache_config(data["cache"])
        if "security" in data:
            self._apply_security_config(data["security"])
        if "circuit_breaker" in data:
            self._apply_circuit_breaker_config(data["circuit_breaker"])
        if "routes" in data:
            self.routes = data["routes"]
        if "backends" in data:
            self.backends = data["backends"]

    def _apply_server_config(self, data: Dict[str, Any]) -> None:
        for key, value in data.items():
            if hasattr(self.server, key):
                setattr(self.server, key, value)

    def _apply_logging_config(self, data: Dict[str, Any]) -> None:
        for key, value in data.items():
            if hasattr(self.logging, key):
                setattr(self.logging, key, value)

    def _apply_rate_limit_config(self, data: Dict[str, Any]) -> None:
        for key, value in data.items():
            if hasattr(self.rate_limit, key):
                setattr(self.rate_limit, key, value)

    def _apply_cache_config(self, data: Dict[str, Any]) -> None:
        for key, value in data.items():
            if hasattr(self.cache, key):
                setattr(self.cache, key, value)

    def _apply_security_config(self, data: Dict[str, Any]) -> None:
        for key, value in data.items():
            if hasattr(self.security, key):
                setattr(self.security, key, value)

    def _apply_circuit_breaker_config(self, data: Dict[str, Any]) -> None:
        for key, value in data.items():
            if hasattr(self.circuit_breaker, key):
                setattr(self.circuit_breaker, key, value)

    def validate(self) -> Tuple[bool, List[str]]:
        all_errors = []
        all_errors.extend(self.server.validate())
        all_errors.extend(self.logging.validate())
        all_errors.extend(self.rate_limit.validate())
        all_errors.extend(self.cache.validate())
        all_errors.extend(self.security.validate())
        all_errors.extend(self.circuit_breaker.validate())
        return len(all_errors) == 0, all_errors

    def get(self, key: str, default: Any = None) -> Any:
        if key in self._overrides:
            return self._overrides[key]
        parts = key.split(".")
        obj = self
        for part in parts:
            if hasattr(obj, part):
                obj = getattr(obj, part)
            else:
                return default
        return obj

    def set(self, key: str, value: Any) -> None:
        self._overrides[key] = value

    def to_dict(self) -> Dict[str, Any]:
        return {
            "server": self.server.to_dict(),
            "logging": self.logging.to_dict(),
            "rate_limit": self.rate_limit.to_dict(),
            "cache": self.cache.to_dict(),
            "security": self.security.to_dict(),
            "circuit_breaker": self.circuit_breaker.to_dict(),
            "routes": self.routes,
            "backends": self.backends,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)

    def update(self, data: Dict[str, Any]) -> None:
        self.load_from_dict(data)

    def reset(self) -> None:
        self.server = ServerConfig()
        self.logging = LoggingConfig()
        self.rate_limit = RateLimitConfig()
        self.cache = CacheConfig()
        self.security = SecurityConfig()
        self.circuit_breaker = CircuitBreakerDefaults()
        self.routes = []
        self.backends = []
        self._overrides.clear()

    def clone(self) -> "GatewayConfig":
        new_config = GatewayConfig()
        new_config.load_from_dict(self.to_dict())
        new_config._overrides = copy.deepcopy(self._overrides)
        return new_config

    @classmethod
    def from_env(cls) -> "GatewayConfig":
        config = cls()
        if "GATEWAY_HOST" in os.environ:
            config.server.host = os.environ["GATEWAY_HOST"]
        if "GATEWAY_PORT" in os.environ:
            config.server.port = int(os.environ["GATEWAY_PORT"])
        if "GATEWAY_WORKERS" in os.environ:
            config.server.workers = int(os.environ["GATEWAY_WORKERS"])
        if "GATEWAY_DEBUG" in os.environ:
            config.server.debug = os.environ["GATEWAY_DEBUG"].lower() in ("true", "1", "yes")
        if "GATEWAY_LOG_LEVEL" in os.environ:
            config.logging.level = os.environ["GATEWAY_LOG_LEVEL"]
        if "JWT_SECRET" in os.environ:
            config.security.jwt_secret = os.environ["JWT_SECRET"]
        if "GATEWAY_RATE_LIMIT" in os.environ:
            config.rate_limit.default_limit = int(os.environ["GATEWAY_RATE_LIMIT"])
        return config
