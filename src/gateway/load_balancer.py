"""Load balancing implementations for the API Gateway."""

import random
import time
import threading
import hashlib
from typing import Any, Dict, List, Optional, Tuple
from src.core.models import (
    BackendServer, LoadBalanceStrategy, GatewayRequest
)


class RoundRobinBalancer:
    """Round-robin load balancer."""

    def __init__(self):
        self._current_index = 0
        self._lock = threading.Lock()

    def select(self, servers: List[BackendServer]) -> Optional[BackendServer]:
        if not servers:
            return None
        with self._lock:
            idx = self._current_index % len(servers)
            self._current_index = idx + 1
            return servers[idx]

    def reset(self) -> None:
        with self._lock:
            self._current_index = 0


class WeightedRoundRobinBalancer:
    """Weighted round-robin load balancer using smooth weighted round-robin."""

    def __init__(self):
        self._current_weights: Dict[str, int] = {}
        self._lock = threading.Lock()

    def select(self, servers: List[BackendServer]) -> Optional[BackendServer]:
        if not servers:
            return None

        with self._lock:
            total_weight = sum(s.weight for s in servers)
            if total_weight == 0:
                return servers[0]

            best = None
            best_key = ""
            for server in servers:
                key = f"{server.host}:{server.port}"
                current = self._current_weights.get(key, 0) + server.weight
                self._current_weights[key] = current
                if best is None or current > self._current_weights.get(best_key, 0):
                    best = server
                    best_key = key

            if best:
                key = f"{best.host}:{best.port}"
                self._current_weights[key] -= total_weight

            return best

    def reset(self) -> None:
        with self._lock:
            self._current_weights.clear()


class LeastConnectionsBalancer:
    """Least connections load balancer."""

    def __init__(self):
        self._lock = threading.Lock()

    def select(self, servers: List[BackendServer]) -> Optional[BackendServer]:
        if not servers:
            return None
        with self._lock:
            return min(servers, key=lambda s: s.active_connections)


class RandomBalancer:
    """Random load balancer."""

    def __init__(self, seed: Optional[int] = None):
        self._rng = random.Random(seed)

    def select(self, servers: List[BackendServer]) -> Optional[BackendServer]:
        if not servers:
            return None
        return self._rng.choice(servers)


class IPHashBalancer:
    """IP hash-based load balancer for session affinity."""

    def __init__(self):
        self._lock = threading.Lock()

    def select(self, servers: List[BackendServer], client_ip: str = "") -> Optional[BackendServer]:
        if not servers:
            return None
        with self._lock:
            h = int(hashlib.md5(client_ip.encode()).hexdigest(), 16)
            idx = h % len(servers)
            return servers[idx]


class LeastResponseTimeBalancer:
    """Least response time load balancer."""

    def __init__(self):
        self._lock = threading.Lock()

    def select(self, servers: List[BackendServer]) -> Optional[BackendServer]:
        if not servers:
            return None
        with self._lock:
            return min(servers, key=lambda s: s.avg_response_time if s.total_requests > 0 else 0)


class HealthChecker:
    """Health checker for backend servers."""

    def __init__(self, interval: float = 10.0, timeout: float = 5.0,
                 unhealthy_threshold: int = 3, healthy_threshold: int = 2):
        self.interval = interval
        self.timeout = timeout
        self.unhealthy_threshold = unhealthy_threshold
        self.healthy_threshold = healthy_threshold
        self._failure_counts: Dict[str, int] = {}
        self._success_counts: Dict[str, int] = {}
        self._check_results: Dict[str, List[bool]] = {}
        self._lock = threading.Lock()

    def record_result(self, server: BackendServer, success: bool) -> None:
        key = f"{server.host}:{server.port}"
        with self._lock:
            if key not in self._check_results:
                self._check_results[key] = []
            self._check_results[key].append(success)

            if success:
                self._success_counts[key] = self._success_counts.get(key, 0) + 1
                self._failure_counts[key] = 0
                if self._success_counts[key] >= self.healthy_threshold:
                    server.is_healthy = True
            else:
                self._failure_counts[key] = self._failure_counts.get(key, 0) + 1
                self._success_counts[key] = 0
                if self._failure_counts[key] >= self.unhealthy_threshold:
                    server.is_healthy = False

            server.last_health_check = time.time()

    def is_healthy(self, server: BackendServer) -> bool:
        return server.is_healthy

    def get_failure_count(self, server: BackendServer) -> int:
        key = f"{server.host}:{server.port}"
        with self._lock:
            return self._failure_counts.get(key, 0)

    def get_check_history(self, server: BackendServer) -> List[bool]:
        key = f"{server.host}:{server.port}"
        with self._lock:
            return list(self._check_results.get(key, []))

    def reset(self, server: BackendServer) -> None:
        key = f"{server.host}:{server.port}"
        with self._lock:
            self._failure_counts.pop(key, None)
            self._success_counts.pop(key, None)
            self._check_results.pop(key, None)
            server.is_healthy = True

    def reset_all(self) -> None:
        with self._lock:
            self._failure_counts.clear()
            self._success_counts.clear()
            self._check_results.clear()


class LoadBalancer:
    """Main load balancer combining multiple strategies."""

    def __init__(self, default_strategy: LoadBalanceStrategy = LoadBalanceStrategy.ROUND_ROBIN):
        self._default_strategy = default_strategy
        self._balancers: Dict[LoadBalanceStrategy, Any] = {
            LoadBalanceStrategy.ROUND_ROBIN: RoundRobinBalancer(),
            LoadBalanceStrategy.WEIGHTED_ROUND_ROBIN: WeightedRoundRobinBalancer(),
            LoadBalanceStrategy.LEAST_CONNECTIONS: LeastConnectionsBalancer(),
            LoadBalanceStrategy.RANDOM: RandomBalancer(),
            LoadBalanceStrategy.IP_HASH: IPHashBalancer(),
            LoadBalanceStrategy.LEAST_RESPONSE_TIME: LeastResponseTimeBalancer(),
        }
        self._health_checker = HealthChecker()
        self._server_groups: Dict[str, List[BackendServer]] = {}
        self._selection_counts: Dict[str, int] = defaultdict(int)
        self._lock = threading.Lock()

    def register_group(self, name: str, servers: List[BackendServer]) -> None:
        with self._lock:
            self._server_groups[name] = list(servers)

    def remove_group(self, name: str) -> bool:
        with self._lock:
            if name in self._server_groups:
                del self._server_groups[name]
                return True
            return False

    def get_healthy_servers(self, servers: List[BackendServer]) -> List[BackendServer]:
        return [s for s in servers if s.is_healthy]

    def select_server(self, servers: List[BackendServer],
                      strategy: Optional[LoadBalanceStrategy] = None,
                      client_ip: str = "") -> Optional[BackendServer]:
        healthy = self.get_healthy_servers(servers)
        if not healthy:
            return None

        strat = strategy or self._default_strategy
        balancer = self._balancers.get(strat)
        if balancer is None:
            return healthy[0]

        if strat == LoadBalanceStrategy.IP_HASH:
            return balancer.select(healthy, client_ip)
        return balancer.select(healthy)

    def select_from_group(self, group_name: str,
                          strategy: Optional[LoadBalanceStrategy] = None,
                          client_ip: str = "") -> Optional[BackendServer]:
        with self._lock:
            servers = self._server_groups.get(group_name, [])
        return self.select_server(servers, strategy, client_ip)

    def mark_server_down(self, server: BackendServer) -> None:
        server.is_healthy = False

    def mark_server_up(self, server: BackendServer) -> None:
        server.is_healthy = True

    def check_health(self, server: BackendServer, success: bool) -> None:
        self._health_checker.record_result(server, success)

    @property
    def health_checker(self) -> HealthChecker:
        return self._health_checker

    def get_group_stats(self, name: str) -> Dict[str, Any]:
        with self._lock:
            servers = self._server_groups.get(name, [])
        healthy = [s for s in servers if s.is_healthy]
        return {
            "group_name": name,
            "total_servers": len(servers),
            "healthy_servers": len(healthy),
            "unhealthy_servers": len(servers) - len(healthy),
            "servers": [s.to_dict() for s in servers],
        }

    def get_all_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                name: self.get_group_stats(name)
                for name in self._server_groups
            }

    def set_default_strategy(self, strategy: LoadBalanceStrategy) -> None:
        self._default_strategy = strategy

    def reset_balancers(self) -> None:
        for balancer in self._balancers.values():
            if hasattr(balancer, "reset"):
                balancer.reset()

    def reset_all(self) -> None:
        self.reset_balancers()
        self._health_checker.reset_all()
        with self._lock:
            self._selection_counts.clear()


from collections import defaultdict
