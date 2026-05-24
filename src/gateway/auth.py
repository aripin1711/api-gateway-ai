"""Authentication handlers for the API Gateway."""

import time
import hmac
import hashlib
import base64
import json
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple
from src.core.models import (
    AuthMethod, AuthToken, GatewayRequest, SecurityConfig
)


class APIKeyAuthenticator:
    """API Key based authentication."""

    def __init__(self):
        self._keys: Dict[str, Dict[str, Any]] = {}
        self._usage_stats: Dict[str, Dict[str, int]] = {}
        self._lock = threading.Lock()

    def add_key(self, key: str, user_id: str, scopes: List[str] = None,
                rate_limit: int = 0, description: str = "",
                expires_at: float = 0) -> None:
        with self._lock:
            self._keys[key] = {
                "user_id": user_id,
                "scopes": scopes or ["*"],
                "rate_limit": rate_limit,
                "description": description,
                "enabled": True,
                "created_at": time.time(),
                "expires_at": expires_at,
            }

    def remove_key(self, key: str) -> bool:
        with self._lock:
            if key in self._keys:
                del self._keys[key]
                return True
            return False

    def enable_key(self, key: str) -> bool:
        with self._lock:
            if key in self._keys:
                self._keys[key]["enabled"] = True
                return True
            return False

    def disable_key(self, key: str) -> bool:
        with self._lock:
            if key in self._keys:
                self._keys[key]["enabled"] = False
                return True
            return False

    def validate_key(self, key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            key_info = self._keys.get(key)
            if not key_info:
                return None
            if not key_info.get("enabled", True):
                return None
            expires_at = key_info.get("expires_at", 0)
            if expires_at > 0 and time.time() > expires_at:
                return None
            return key_info

    def authenticate(self, request: GatewayRequest) -> Tuple[bool, Dict[str, Any]]:
        api_key = request.api_key
        if not api_key:
            auth_header = request.authorization
            if auth_header.startswith("ApiKey ") or auth_header.startswith("apikey "):
                api_key = auth_header.split(" ", 1)[1].strip()

        if not api_key:
            self._record_usage("__missing__", False)
            return False, {"error": "API key required", "code": "missing_key"}

        key_info = self.validate_key(api_key)
        if not key_info:
            self._record_usage(api_key, False)
            return False, {"error": "Invalid API key", "code": "invalid_key"}

        self._record_usage(api_key, True)
        return True, {
            "user_id": key_info["user_id"],
            "scopes": key_info["scopes"],
            "rate_limit": key_info.get("rate_limit", 0),
            "auth_method": "api_key",
        }

    def _record_usage(self, key: str, success: bool) -> None:
        with self._lock:
            if key not in self._usage_stats:
                self._usage_stats[key] = {"success": 0, "failure": 0}
            if success:
                self._usage_stats[key]["success"] += 1
            else:
                self._usage_stats[key]["failure"] += 1

    def get_usage_stats(self) -> Dict[str, Dict[str, int]]:
        with self._lock:
            return dict(self._usage_stats)

    def get_key_count(self) -> int:
        with self._lock:
            return len(self._keys)

    def get_all_keys_info(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [
                {
                    "user_id": info["user_id"],
                    "scopes": info["scopes"],
                    "enabled": info["enabled"],
                    "description": info["description"],
                }
                for info in self._keys.values()
            ]


class JWTAuthenticator:
    """JWT-based authentication."""

    def __init__(self, secret: str = "change-me", algorithm: str = "HS256",
                 expiration: int = 3600):
        self._secret = secret
        self._algorithm = algorithm
        self._expiration = expiration
        self._revoked_tokens: set = set()
        self._issued_tokens: Dict[str, AuthToken] = {}
        self._lock = threading.Lock()

    def generate_token(self, user_id: str, scopes: List[str] = None,
                       extra_claims: Dict[str, Any] = None) -> str:
        now = time.time()
        payload = {
            "sub": user_id,
            "iat": now,
            "exp": now + self._expiration,
            "scopes": scopes or ["*"],
            "jti": str(int(now * 1000)),
        }
        if extra_claims:
            payload.update(extra_claims)

        header = {"alg": self._algorithm, "typ": "JWT"}
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode()
        ).decode().rstrip("=")
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload).encode()
        ).decode().rstrip("=")

        message = f"{header_b64}.{payload_b64}"
        signature = hmac.new(
            self._secret.encode(),
            message.encode(),
            hashlib.sha256
        ).digest()
        sig_b64 = base64.urlsafe_b64encode(signature).decode().rstrip("=")

        token = f"{header_b64}.{payload_b64}.{sig_b64}"

        with self._lock:
            self._issued_tokens[payload["jti"]] = AuthToken(
                token_id=payload["jti"],
                user_id=user_id,
                scopes=scopes or ["*"],
                issued_at=now,
                expires_at=now + self._expiration,
            )
        return token

    def validate_token(self, token: str) -> Optional[Dict[str, Any]]:
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return None

            header_b64, payload_b64, sig_b64 = parts

            message = f"{header_b64}.{payload_b64}"
            expected_sig = hmac.new(
                self._secret.encode(),
                message.encode(),
                hashlib.sha256
            ).digest()
            expected_b64 = base64.urlsafe_b64encode(expected_sig).decode().rstrip("=")

            if not hmac.compare_digest(sig_b64, expected_b64):
                return None

            padding = 4 - len(payload_b64) % 4
            if padding != 4:
                payload_b64 += "=" * padding
            payload = json.loads(base64.urlsafe_b64decode(payload_b64))

            if payload.get("exp", 0) > 0 and time.time() > payload["exp"]:
                return None

            jti = payload.get("jti", "")
            if jti in self._revoked_tokens:
                return None

            return payload

        except (json.JSONDecodeError, Exception):
            return None

    def revoke_token(self, token: str) -> bool:
        payload = self.validate_token(token)
        if payload:
            jti = payload.get("jti", "")
            with self._lock:
                self._revoked_tokens.add(jti)
                if jti in self._issued_tokens:
                    self._issued_tokens[jti].revoke()
            return True
        return False

    def authenticate(self, request: GatewayRequest) -> Tuple[bool, Dict[str, Any]]:
        auth_header = request.authorization
        if not auth_header or not auth_header.startswith("Bearer "):
            return False, {"error": "Bearer token required", "code": "missing_token"}

        token = auth_header[7:].strip()
        if not token:
            return False, {"error": "Empty bearer token", "code": "empty_token"}

        payload = self.validate_token(token)
        if not payload:
            return False, {"error": "Invalid or expired token", "code": "invalid_token"}

        return True, {
            "user_id": payload.get("sub", ""),
            "scopes": payload.get("scopes", []),
            "auth_method": "jwt",
            "token_payload": payload,
        }

    def get_issued_token_count(self) -> int:
        with self._lock:
            return len(self._issued_tokens)

    def get_revoked_token_count(self) -> int:
        with self._lock:
            return len(self._revoked_tokens)

    def cleanup_expired(self) -> int:
        now = time.time()
        removed = 0
        with self._lock:
            expired = [
                jti for jti, token in self._issued_tokens.items()
                if token.is_expired
            ]
            for jti in expired:
                del self._issued_tokens[jti]
                removed += 1
        return removed


class HMACAuthenticator:
    """HMAC-based request authentication."""

    def __init__(self, secret: str = "hmac-secret"):
        self._secret = secret
        self._known_secrets: Dict[str, str] = {}
        self._lock = threading.Lock()

    def add_client(self, client_id: str, secret: str) -> None:
        with self._lock:
            self._known_secrets[client_id] = secret

    def remove_client(self, client_id: str) -> bool:
        with self._lock:
            if client_id in self._known_secrets:
                del self._known_secrets[client_id]
                return True
            return False

    def compute_signature(self, method: str, path: str, timestamp: str,
                         body: str = "", secret: str = "") -> str:
        signing_secret = secret or self._secret
        message = f"{method}\n{path}\n{timestamp}\n{body}"
        return hmac.new(
            signing_secret.encode(),
            message.encode(),
            hashlib.sha256
        ).hexdigest()

    def verify_signature(self, method: str, path: str, timestamp: str,
                        provided_signature: str, body: str = "",
                        secret: str = "") -> bool:
        expected = self.compute_signature(method, path, timestamp, body, secret)
        return hmac.compare_digest(expected, provided_signature)

    def authenticate(self, request: GatewayRequest) -> Tuple[bool, Dict[str, Any]]:
        client_id = request.get_header("x-client-id", "")
        timestamp = request.get_header("x-timestamp", "")
        signature = request.get_header("x-signature", "")

        if not all([client_id, timestamp, signature]):
            return False, {
                "error": "Missing HMAC headers (x-client-id, x-timestamp, x-signature)",
                "code": "missing_hmac",
            }

        try:
            req_time = float(timestamp)
            if abs(time.time() - req_time) > 300:
                return False, {"error": "Request timestamp expired", "code": "timestamp_expired"}
        except ValueError:
            return False, {"error": "Invalid timestamp", "code": "invalid_timestamp"}

        with self._lock:
            client_secret = self._known_secrets.get(client_id, self._secret)

        body_str = ""
        if request.body:
            body_str = request.body.decode("utf-8", errors="replace")

        if not self.verify_signature(
            request.method.value, request.path, timestamp, signature, body_str, client_secret
        ):
            return False, {"error": "Invalid signature", "code": "invalid_signature"}

        return True, {
            "user_id": client_id,
            "auth_method": "hmac",
            "scopes": ["*"],
        }


class AuthManager:
    """Unified authentication manager supporting multiple methods."""

    def __init__(self, config: Optional[SecurityConfig] = None):
        self._config = config or SecurityConfig()
        self._api_key_auth = APIKeyAuthenticator()
        self._jwt_auth = JWTAuthenticator(
            secret=self._config.jwt_secret,
            algorithm=self._config.jwt_algorithm,
            expiration=self._config.jwt_expiration,
        )
        self._hmac_auth = HMACAuthenticator()
        self._authenticators: Dict[AuthMethod, Any] = {
            AuthMethod.API_KEY: self._api_key_auth,
            AuthMethod.JWT: self._jwt_auth,
            AuthMethod.HMAC: self._hmac_auth,
        }
        self._default_method = AuthMethod(self._config.default_auth_method)
        self._request_stats: Dict[str, int] = {"authenticated": 0, "rejected": 0}
        self._lock = threading.Lock()

    @property
    def api_key_auth(self) -> APIKeyAuthenticator:
        return self._api_key_auth

    @property
    def jwt_auth(self) -> JWTAuthenticator:
        return self._jwt_auth

    @property
    def hmac_auth(self) -> HMACAuthenticator:
        return self._hmac_auth

    def authenticate(self, request: GatewayRequest,
                     method: Optional[AuthMethod] = None) -> Tuple[bool, Dict[str, Any]]:
        if not self._config.auth_enabled:
            return True, {"auth_method": "none", "scopes": ["*"]}

        if self._config.is_ip_blocked(request.client_ip):
            with self._lock:
                self._request_stats["rejected"] += 1
            return False, {"error": "IP blocked", "code": "ip_blocked"}

        auth_method = method or self._default_method
        authenticator = self._authenticators.get(auth_method)
        if not authenticator:
            with self._lock:
                self._request_stats["rejected"] += 1
            return False, {"error": f"Unknown auth method: {auth_method}", "code": "unknown_method"}

        success, info = authenticator.authenticate(request)
        with self._lock:
            if success:
                self._request_stats["authenticated"] += 1
            else:
                self._request_stats["rejected"] += 1
        return success, info

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "auth_enabled": self._config.auth_enabled,
                "default_method": self._default_method.value,
                "api_key_count": self._api_key_auth.get_key_count(),
                "jwt_issued_count": self._jwt_auth.get_issued_token_count(),
                "jwt_revoked_count": self._jwt_auth.get_revoked_token_count(),
                "request_stats": dict(self._request_stats),
            }

    def generate_jwt(self, user_id: str, scopes: List[str] = None) -> str:
        return self._jwt_auth.generate_token(user_id, scopes)

    def validate_jwt(self, token: str) -> Optional[Dict[str, Any]]:
        return self._jwt_auth.validate_token(token)

    def add_api_key(self, key: str, user_id: str, scopes: List[str] = None) -> None:
        self._api_key_auth.add_key(key, user_id, scopes)

    def remove_api_key(self, key: str) -> bool:
        return self._api_key_auth.remove_key(key)
