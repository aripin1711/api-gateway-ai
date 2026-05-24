"""Request routing engine for the API Gateway."""

import re
import time
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple, Pattern
from src.core.models import (
    GatewayRequest, GatewayResponse, Route, HttpMethod,
    RouteMatchType, BackendServer, LoadBalanceStrategy
)


class RoutePattern:
    """Compiled route pattern for efficient matching."""

    def __init__(self, pattern: str, match_type: RouteMatchType):
        self.original = pattern
        self.match_type = match_type
        self._compiled_regex: Optional[Pattern] = None
        self._param_names: List[str] = []
        self._segments: List[str] = []

        if match_type == RouteMatchType.REGEX:
            self._compiled_regex = re.compile(pattern)
        elif match_type == RouteMatchType.PARAMETERIZED:
            self._compile_parameterized(pattern)
        elif match_type == RouteMatchType.PREFIX:
            self._segments = pattern.strip("/").split("/")
        else:
            self._segments = pattern.strip("/").split("/")

    def _compile_parameterized(self, pattern: str) -> None:
        parts = pattern.strip("/").split("/")
        regex_parts = []
        for part in parts:
            if part.startswith("{") and part.endswith("}"):
                param_name = part[1:-1]
                self._param_names.append(param_name)
                regex_parts.append(f"(?P<{param_name}>[^/]+)")
            else:
                regex_parts.append(re.escape(part))
        regex_str = "^/" + "/".join(regex_parts) + "$"
        self._compiled_regex = re.compile(regex_str)

    def match(self, path: str) -> Optional[Dict[str, str]]:
        if self.match_type == RouteMatchType.EXACT:
            if path == self.original or path == "/" + self.original.strip("/"):
                return {}
            return None
        elif self.match_type == RouteMatchType.PREFIX:
            clean_path = path.strip("/")
            prefix = self.original.strip("/")
            if clean_path == prefix or clean_path.startswith(prefix + "/"):
                return {}
            return None
        elif self.match_type in (RouteMatchType.REGEX, RouteMatchType.PARAMETERIZED):
            if self._compiled_regex:
                m = self._compiled_regex.match(path)
                if m:
                    return m.groupdict()
            return None
        return None


class RouteMatcher:
    """Matches incoming requests to configured routes."""

    def __init__(self):
        self._routes: List[Tuple[Route, RoutePattern]] = []
        self._lock = threading.Lock()

    def add_route(self, route: Route) -> None:
        pattern = RoutePattern(route.path, route.match_type)
        with self._lock:
            self._routes.append((route, pattern))
            self._routes.sort(key=lambda r: r[0].priority, reverse=True)

    def remove_route(self, path: str) -> bool:
        with self._lock:
            for i, (route, _) in enumerate(self._routes):
                if route.path == path:
                    self._routes.pop(i)
                    return True
        return False

    def find_route(self, request: GatewayRequest) -> Optional[Tuple[Route, Dict[str, str]]]:
        with self._lock:
            for route, pattern in self._routes:
                if not route.matches_method(request.method):
                    continue
                params = pattern.match(request.path)
                if params is not None:
                    return route, params
        return None

    def get_all_routes(self) -> List[Route]:
        with self._lock:
            return [r for r, _ in self._routes]

    def clear(self) -> None:
        with self._lock:
            self._routes.clear()

    @property
    def count(self) -> int:
        return len(self._routes)

    def find_routes_by_tag(self, key: str, value: str) -> List[Route]:
        with self._lock:
            return [r for r, _ in self._routes if r.tags.get(key) == value]


class RequestRouter:
    """Main request router with middleware support."""

    def __init__(self):
        self.matcher = RouteMatcher()
        self._before_routing_hooks: List[Callable] = []
        self._after_routing_hooks: List[Callable] = []
        self._error_handlers: Dict[int, Callable] = {}
        self._default_handler: Optional[Callable] = None
        self._not_found_handler: Optional[Callable] = None
        self._request_count: int = 0
        self._route_hit_counts: Dict[str, int] = {}
        self._lock = threading.Lock()

    def add_route(self, route: Route) -> None:
        self.matcher.add_route(route)

    def remove_route(self, path: str) -> bool:
        return self.matcher.remove_route(path)

    def add_before_hook(self, hook: Callable) -> None:
        self._before_routing_hooks.append(hook)

    def add_after_hook(self, hook: Callable) -> None:
        self._after_routing_hooks.append(hook)

    def set_error_handler(self, status_code: int, handler: Callable) -> None:
        self._error_handlers[status_code] = handler

    def set_default_handler(self, handler: Callable) -> None:
        self._default_handler = handler

    def set_not_found_handler(self, handler: Callable) -> None:
        self._not_found_handler = handler

    def route(self, request: GatewayRequest) -> GatewayResponse:
        with self._lock:
            self._request_count += 1

        for hook in self._before_routing_hooks:
            result = hook(request)
            if isinstance(result, GatewayResponse):
                return result

        match_result = self.matcher.find_route(request)
        if match_result is None:
            return self._handle_not_found(request)

        route, params = match_result
        request.route_params = params

        with self._lock:
            key = route.path
            self._route_hit_counts[key] = self._route_hit_counts.get(key, 0) + 1

        response = self._process_route(request, route)

        for hook in self._after_routing_hooks:
            hook(request, response)

        return response

    def _process_route(self, request: GatewayRequest, route: Route) -> GatewayResponse:
        target = self._select_target(route)
        if target is None:
            return GatewayResponse.service_unavailable(
                "No healthy backend available",
                request.request_id
            )

        response = GatewayResponse(
            status_code=200,
            request_id=request.request_id,
            headers=dict(route.headers),
        )
        response.metadata["target"] = target.url
        response.metadata["route"] = route.path
        response.metadata["params"] = request.route_params
        return response

    def _select_target(self, route: Route) -> Optional[BackendServer]:
        healthy_targets = [t for t in route.targets if t.is_healthy]
        if not healthy_targets:
            return None

        strategy = route.load_balance_strategy
        if strategy == LoadBalanceStrategy.ROUND_ROBIN:
            return self._round_robin(healthy_targets)
        elif strategy == LoadBalanceStrategy.LEAST_CONNECTIONS:
            return self._least_connections(healthy_targets)
        elif strategy == LoadBalanceStrategy.RANDOM:
            return self._random_select(healthy_targets)
        elif strategy == LoadBalanceStrategy.WEIGHTED_ROUND_ROBIN:
            return self._weighted_round_robin(healthy_targets)
        elif strategy == LoadBalanceStrategy.IP_HASH:
            return self._ip_hash(healthy_targets, "")
        return healthy_targets[0]

    def _round_robin(self, targets: List[BackendServer]) -> BackendServer:
        if not targets:
            return None
        idx = self._request_count % len(targets)
        return targets[idx]

    def _least_connections(self, targets: List[BackendServer]) -> BackendServer:
        return min(targets, key=lambda t: t.active_connections)

    def _random_select(self, targets: List[BackendServer]) -> BackendServer:
        import random
        return random.choice(targets)

    def _weighted_round_robin(self, targets: List[BackendServer]) -> BackendServer:
        if not targets:
            return None
        total_weight = sum(t.weight for t in targets)
        if total_weight == 0:
            return targets[0]
        idx = self._request_count % total_weight
        cumulative = 0
        for t in targets:
            cumulative += t.weight
            if idx < cumulative:
                return t
        return targets[-1]

    def _ip_hash(self, targets: List[BackendServer], ip: str) -> BackendServer:
        if not targets:
            return None
        h = hash(ip) % len(targets)
        return targets[h]

    def _handle_not_found(self, request: GatewayRequest) -> GatewayResponse:
        if self._not_found_handler:
            return self._not_found_handler(request)
        return GatewayResponse.not_found(
            f"No route found for {request.method.value} {request.path}",
            request.request_id
        )

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "total_requests": self._request_count,
                "route_count": self.matcher.count,
                "route_hits": dict(self._route_hit_counts),
            }

    def get_routes(self) -> List[Dict[str, Any]]:
        return [r.to_dict() for r in self.matcher.get_all_routes()]

    def reset_stats(self) -> None:
        with self._lock:
            self._request_count = 0
            self._route_hit_counts.clear()


class PathNormalizer:
    """Normalizes request paths for consistent matching."""

    @staticmethod
    def normalize(path: str) -> str:
        if not path:
            return "/"
        path = path.strip()
        if not path.startswith("/"):
            path = "/" + path
        while "//" in path:
            path = path.replace("//", "/")
        if len(path) > 1 and path.endswith("/"):
            path = path.rstrip("/")
        return path

    @staticmethod
    def extract_segments(path: str) -> List[str]:
        normalized = PathNormalizer.normalize(path)
        segments = normalized.strip("/").split("/")
        return [s for s in segments if s]

    @staticmethod
    def join(*parts: str) -> str:
        combined = "/".join(p.strip("/") for p in parts if p)
        return PathNormalizer.normalize("/" + combined)

    @staticmethod
    def get_parent(path: str) -> str:
        normalized = PathNormalizer.normalize(path)
        parts = normalized.rstrip("/").rsplit("/", 1)
        if len(parts) == 1:
            return "/"
        return parts[0] if parts[0] else "/"
