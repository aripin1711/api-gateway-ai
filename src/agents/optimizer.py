"""AI-powered performance optimization agent."""

import time
import math
import threading
from collections import defaultdict, deque
from typing import Any, Dict, List, Optional, Tuple
from src.core.models import (
    BackendServer, Route, TrafficMetrics, LoadBalanceStrategy
)


class OptimizationRecommendation:
    """Represents an optimization recommendation."""

    def __init__(self, category: str, priority: str, title: str,
                 description: str, impact: str = "medium",
                 estimated_improvement: float = 0, metadata: Dict[str, Any] = None):
        self.category = category
        self.priority = priority
        self.title = title
        self.description = description
        self.impact = impact
        self.estimated_improvement = estimated_improvement
        self.metadata = metadata or {}
        self.created_at = time.time()
        self.applied = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "category": self.category,
            "priority": self.priority,
            "title": self.title,
            "description": self.description,
            "impact": self.impact,
            "estimated_improvement": self.estimated_improvement,
            "applied": self.applied,
            "created_at": self.created_at,
            "metadata": self.metadata,
        }


class PerformanceWindow:
    """Sliding window for performance metrics tracking."""

    def __init__(self, window_size: int = 100):
        self.window_size = window_size
        self._values: deque = deque(maxlen=window_size)
        self._timestamps: deque = deque(maxlen=window_size)
        self._lock = threading.Lock()

    def add(self, value: float, timestamp: float = 0) -> None:
        ts = timestamp or time.time()
        with self._lock:
            self._values.append(value)
            self._timestamps.append(ts)

    @property
    def count(self) -> int:
        return len(self._values)

    def mean(self) -> float:
        with self._lock:
            return sum(self._values) / len(self._values) if self._values else 0.0

    def percentile(self, p: float) -> float:
        with self._lock:
            sorted_vals = sorted(self._values)
            if not sorted_vals:
                return 0.0
            idx = int(len(sorted_vals) * p / 100)
            return sorted_vals[min(idx, len(sorted_vals) - 1)]

    def std_dev(self) -> float:
        with self._lock:
            if len(self._values) < 2:
                return 0.0
            m = sum(self._values) / len(self._values)
            variance = sum((x - m) ** 2 for x in self._values) / (len(self._values) - 1)
            return math.sqrt(variance)

    def coefficient_of_variation(self) -> float:
        m = self.mean()
        if m == 0:
            return 0.0
        return self.std_dev() / m

    def clear(self) -> None:
        with self._lock:
            self._values.clear()
            self._timestamps.clear()


class CacheOptimizer:
    """Analyzes and optimizes caching strategies."""

    def __init__(self):
        self._endpoint_access_patterns: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=1000)
        )
        self._cache_hit_rates: Dict[str, PerformanceWindow] = defaultdict(
            lambda: PerformanceWindow(100)
        )
        self._lock = threading.Lock()

    def record_access(self, endpoint: str, cache_hit: bool,
                     response_time: float) -> None:
        with self._lock:
            self._endpoint_access_patterns[endpoint].append(time.time())
            self._cache_hit_rates[endpoint].add(1.0 if cache_hit else 0.0)

    def analyze(self) -> List[Dict[str, Any]]:
        recommendations = []
        with self._lock:
            for endpoint, pattern in self._endpoint_access_patterns.items():
                if len(pattern) < 10:
                    continue
                access_count = len(pattern)
                hit_rate = self._cache_hit_rates[endpoint].mean()

                if access_count > 100 and hit_rate < 0.3:
                    recommendations.append({
                        "endpoint": endpoint,
                        "issue": "low_cache_hit_rate",
                        "hit_rate": hit_rate,
                        "access_count": access_count,
                        "suggestion": "Consider increasing cache TTL or reviewing cache key strategy",
                    })
                elif access_count > 50:
                    times = list(pattern)
                    if len(times) >= 2:
                        intervals = [times[i+1] - times[i] for i in range(len(times)-1)]
                        avg_interval = sum(intervals) / len(intervals)
                        if avg_interval < 1.0 and hit_rate < 0.5:
                            recommendations.append({
                                "endpoint": endpoint,
                                "issue": "high_frequency_low_cache",
                                "avg_interval": avg_interval,
                                "hit_rate": hit_rate,
                                "suggestion": "Endpoint accessed very frequently with low cache hit rate",
                            })
        return recommendations


class LoadBalancerOptimizer:
    """Analyzes and optimizes load balancing strategies."""

    def __init__(self):
        self._server_metrics: Dict[str, Dict[str, PerformanceWindow]] = defaultdict(
            lambda: {
                "response_time": PerformanceWindow(100),
                "error_rate": PerformanceWindow(100),
                "connections": PerformanceWindow(100),
            }
        )
        self._lock = threading.Lock()

    def record_server_metric(self, server_key: str, response_time: float,
                            error: bool, active_connections: int) -> None:
        with self._lock:
            metrics = self._server_metrics[server_key]
            metrics["response_time"].add(response_time)
            metrics["error_rate"].add(1.0 if error else 0.0)
            metrics["connections"].add(float(active_connections))

    def analyze(self, servers: List[BackendServer]) -> List[Dict[str, Any]]:
        recommendations = []
        if len(servers) < 2:
            return recommendations

        with self._lock:
            server_perf = {}
            for server in servers:
                key = f"{server.host}:{server.port}"
                metrics = self._server_metrics.get(key)
                if metrics and metrics["response_time"].count > 10:
                    server_perf[key] = {
                        "avg_response_time": metrics["response_time"].mean(),
                        "error_rate": metrics["error_rate"].mean(),
                        "p95_response_time": metrics["response_time"].percentile(95),
                        "cv": metrics["response_time"].coefficient_of_variation(),
                    }

            if len(server_perf) >= 2:
                avg_times = [v["avg_response_time"] for v in server_perf.values()]
                max_avg = max(avg_times)
                min_avg = min(avg_times)

                if min_avg > 0 and max_avg / min_avg > 3:
                    slowest = max(server_perf, key=lambda k: server_perf[k]["avg_response_time"])
                    recommendations.append({
                        "type": "unbalanced_server",
                        "server": slowest,
                        "issue": "Server is significantly slower than others",
                        "avg_response_time": server_perf[slowest]["avg_response_time"],
                        "suggestion": "Consider reducing weight or removing from pool",
                    })

                for key, perf in server_perf.items():
                    if perf["error_rate"] > 0.1:
                        recommendations.append({
                            "type": "high_error_server",
                            "server": key,
                            "error_rate": perf["error_rate"],
                            "suggestion": "Server has high error rate, consider health check review",
                        })

        return recommendations

    def suggest_strategy(self, servers: List[BackendServer]) -> LoadBalanceStrategy:
        if not servers:
            return LoadBalanceStrategy.ROUND_ROBIN

        has_varied_weights = len(set(s.weight for s in servers)) > 1
        if has_varied_weights:
            return LoadBalanceStrategy.WEIGHTED_ROUND_ROBIN

        with self._lock:
            has_metrics = all(
                f"{s.host}:{s.port}" in self._server_metrics
                for s in servers
            )
            if has_metrics:
                cv_sum = 0
                for s in servers:
                    key = f"{s.host}:{s.port}"
                    metrics = self._server_metrics[key]
                    if metrics["response_time"].count > 10:
                        cv_sum += metrics["response_time"].coefficient_of_variation()
                if cv_sum / len(servers) > 0.5:
                    return LoadBalanceStrategy.LEAST_RESPONSE_TIME

        return LoadBalanceStrategy.ROUND_ROBIN


class RateLimitOptimizer:
    """Analyzes and optimizes rate limiting."""

    def __init__(self):
        self._client_patterns: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=1000)
        )
        self._blocked_events: deque = deque(maxlen=1000)
        self._lock = threading.Lock()

    def record_request(self, client_ip: str, rate_limited: bool) -> None:
        with self._lock:
            self._client_patterns[client_ip].append(time.time())
            if rate_limited:
                self._blocked_events.append({
                    "client_ip": client_ip,
                    "timestamp": time.time(),
                })

    def analyze(self) -> Dict[str, Any]:
        with self._lock:
            total_blocked = len(self._blocked_events)
            blocked_ips = defaultdict(int)
            for event in self._blocked_events:
                blocked_ips[event["client_ip"]] += 1

            top_blocked = sorted(blocked_ips.items(), key=lambda x: x[1], reverse=True)[:10]

            high_rate_clients = []
            for ip, timestamps in self._client_patterns.items():
                if len(timestamps) < 10:
                    continue
                recent = [t for t in timestamps if t > time.time() - 60]
                if len(recent) > 100:
                    high_rate_clients.append((ip, len(recent)))

            high_rate_clients.sort(key=lambda x: x[1], reverse=True)

            return {
                "total_blocked": total_blocked,
                "top_blocked_ips": top_blocked[:10],
                "high_rate_clients": high_rate_clients[:10],
                "recommendations": self._generate_recommendations(
                    total_blocked, top_blocked, high_rate_clients
                ),
            }

    def _generate_recommendations(self, total_blocked: int,
                                  top_blocked: list,
                                  high_rate: list) -> List[str]:
        recommendations = []
        if total_blocked > 100:
            recommendations.append(
                f"High number of rate-limited requests ({total_blocked}). "
                "Consider adjusting rate limits or implementing progressive penalties."
            )
        if top_blocked and top_blocked[0][1] > 50:
            recommendations.append(
                f"Client {top_blocked[0][0]} has been blocked {top_blocked[0][1]} times. "
                "Consider permanent blacklisting."
            )
        if len(high_rate) > 5:
            recommendations.append(
                f"{len(high_rate)} clients are generating high traffic. "
                "Consider per-client rate limits."
            )
        return recommendations


class Optimizer:
    """Main performance optimization agent."""

    def __init__(self):
        self._cache_optimizer = CacheOptimizer()
        self._lb_optimizer = LoadBalancerOptimizer()
        self._rl_optimizer = RateLimitOptimizer()
        self._recommendations: List[OptimizationRecommendation] = []
        self._applied_optimizations: List[Dict[str, Any]] = []
        self._total_analyses = 0
        self._last_analysis_time = 0
        self._performance_history: deque = deque(maxlen=1000)
        self._lock = threading.Lock()

    @property
    def cache_optimizer(self) -> CacheOptimizer:
        return self._cache_optimizer

    @property
    def lb_optimizer(self) -> LoadBalancerOptimizer:
        return self._lb_optimizer

    @property
    def rl_optimizer(self) -> RateLimitOptimizer:
        return self._rl_optimizer

    def record_cache_access(self, endpoint: str, hit: bool, response_time: float) -> None:
        self._cache_optimizer.record_access(endpoint, hit, response_time)

    def record_server_metric(self, server_key: str, response_time: float,
                            error: bool, connections: int) -> None:
        self._lb_optimizer.record_server_metric(server_key, response_time, error, connections)

    def record_rate_limit_event(self, client_ip: str, limited: bool) -> None:
        self._rl_optimizer.record_request(client_ip, limited)

    def analyze(self, servers: List[BackendServer] = None,
                metrics: TrafficMetrics = None) -> Dict[str, Any]:
        with self._lock:
            self._total_analyses += 1
            self._last_analysis_time = time.time()

        recommendations = []
        cache_recs = self._cache_optimizer.analyze()
        if cache_recs:
            recommendations.append(OptimizationRecommendation(
                category="cache",
                priority="medium",
                title="Cache optimization opportunities",
                description=f"Found {len(cache_recs)} endpoints with suboptimal caching",
                impact="medium",
                estimated_improvement=len(cache_recs) * 5,
                metadata={"endpoints": cache_recs},
            ))

        lb_recs = []
        if servers:
            lb_recs = self._lb_optimizer.analyze(servers)
            if lb_recs:
                recommendations.append(OptimizationRecommendation(
                    category="load_balancing",
                    priority="high",
                    title="Load balancing optimization",
                    description=f"Found {len(lb_recs)} load balancing issues",
                    impact="high",
                    metadata={"issues": lb_recs},
                ))

        rl_analysis = self._rl_optimizer.analyze()
        if rl_analysis.get("recommendations"):
            recommendations.append(OptimizationRecommendation(
                category="rate_limiting",
                priority="medium",
                title="Rate limiting optimization",
                description=f"Found {len(rl_analysis['recommendations'])} rate limiting issues",
                impact="medium",
                metadata={"analysis": rl_analysis},
            ))

        with self._lock:
            self._recommendations = recommendations

        if metrics:
            self._performance_history.append({
                "timestamp": time.time(),
                "metrics": metrics.to_dict(),
            })

        return {
            "timestamp": time.time(),
            "recommendations": [r.to_dict() for r in recommendations],
            "cache_analysis": cache_recs,
            "lb_analysis": lb_recs if servers else [],
            "rate_limit_analysis": rl_analysis,
            "suggested_lb_strategy": (
                self._lb_optimizer.suggest_strategy(servers).value
                if servers else "round_robin"
            ),
        }

    def get_recommendations(self, category: str = "") -> List[Dict[str, Any]]:
        with self._lock:
            if category:
                return [r.to_dict() for r in self._recommendations
                       if r.category == category]
            return [r.to_dict() for r in self._recommendations]

    def mark_recommendation_applied(self, index: int) -> bool:
        with self._lock:
            if 0 <= index < len(self._recommendations):
                self._recommendations[index].applied = True
                self._applied_optimizations.append({
                    "recommendation": self._recommendations[index].to_dict(),
                    "applied_at": time.time(),
                })
                return True
            return False

    def get_optimization_history(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._applied_optimizations)

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "total_analyses": self._total_analyses,
                "last_analysis": self._last_analysis_time,
                "active_recommendations": len(self._recommendations),
                "applied_optimizations": len(self._applied_optimizations),
                "performance_data_points": len(self._performance_history),
            }

    def reset(self) -> None:
        with self._lock:
            self._recommendations.clear()
            self._applied_optimizations.clear()
            self._performance_history.clear()
            self._total_analyses = 0
