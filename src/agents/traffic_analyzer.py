"""AI-powered traffic analysis agent."""

import time
import math
import threading
from collections import defaultdict, deque
from typing import Any, Dict, List, Optional, Tuple
from src.core.models import TrafficMetrics, GatewayRequest


class TrafficPattern:
    """Represents a detected traffic pattern."""

    def __init__(self, pattern_type: str, description: str, confidence: float,
                 start_time: float = 0, metadata: Dict[str, Any] = None):
        self.pattern_type = pattern_type
        self.description = description
        self.confidence = confidence
        self.start_time = start_time or time.time()
        self.metadata = metadata or {}
        self.detected_at = time.time()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pattern_type": self.pattern_type,
            "description": self.description,
            "confidence": self.confidence,
            "start_time": self.start_time,
            "detected_at": self.detected_at,
            "metadata": self.metadata,
        }


class TimeSeriesBuffer:
    """Time series data buffer for traffic analysis."""

    def __init__(self, max_points: int = 1000, window_seconds: int = 300):
        self.max_points = max_points
        self.window_seconds = window_seconds
        self._timestamps: deque = deque(maxlen=max_points)
        self._values: deque = deque(maxlen=max_points)
        self._lock = threading.Lock()

    def add(self, value: float, timestamp: float = 0) -> None:
        ts = timestamp or time.time()
        with self._lock:
            self._timestamps.append(ts)
            self._values.append(value)
            self._cleanup()

    def _cleanup(self) -> None:
        cutoff = time.time() - self.window_seconds
        while self._timestamps and self._timestamps[0] < cutoff:
            self._timestamps.popleft()
            self._values.popleft()

    def get_values(self, window: float = 0) -> List[float]:
        with self._lock:
            if window <= 0:
                return list(self._values)
            cutoff = time.time() - window
            return [v for t, v in zip(self._timestamps, self._values) if t >= cutoff]

    @property
    def count(self) -> int:
        return len(self._values)

    def mean(self, window: float = 0) -> float:
        values = self.get_values(window)
        return sum(values) / len(values) if values else 0.0

    def std_dev(self, window: float = 0) -> float:
        values = self.get_values(window)
        if len(values) < 2:
            return 0.0
        m = sum(values) / len(values)
        variance = sum((x - m) ** 2 for x in values) / (len(values) - 1)
        return math.sqrt(variance)

    def min_value(self, window: float = 0) -> float:
        values = self.get_values(window)
        return min(values) if values else 0.0

    def max_value(self, window: float = 0) -> float:
        values = self.get_values(window)
        return max(values) if values else 0.0

    def percentile(self, p: float, window: float = 0) -> float:
        values = sorted(self.get_values(window))
        if not values:
            return 0.0
        idx = int(len(values) * p / 100)
        idx = min(idx, len(values) - 1)
        return values[idx]

    def trend(self, window: float = 0) -> str:
        values = self.get_values(window)
        if len(values) < 10:
            return "insufficient_data"
        first_half = sum(values[:len(values)//2]) / (len(values)//2)
        second_half = sum(values[len(values)//2:]) / (len(values) - len(values)//2)
        diff_pct = (second_half - first_half) / first_half * 100 if first_half > 0 else 0
        if diff_pct > 10:
            return "increasing"
        elif diff_pct < -10:
            return "decreasing"
        return "stable"

    def clear(self) -> None:
        with self._lock:
            self._timestamps.clear()
            self._values.clear()


class TrafficAnalyzer:
    """AI-powered traffic analysis agent."""

    def __init__(self, window_seconds: int = 300, analysis_interval: float = 10.0):
        self.window_seconds = window_seconds
        self.analysis_interval = analysis_interval

        # Time series buffers
        self.request_rate = TimeSeriesBuffer(max_points=5000, window_seconds=window_seconds)
        self.response_times = TimeSeriesBuffer(max_points=5000, window_seconds=window_seconds)
        self.error_rate = TimeSeriesBuffer(max_points=5000, window_seconds=window_seconds)
        self.active_connections = TimeSeriesBuffer(max_points=5000, window_seconds=window_seconds)

        # Per-endpoint tracking
        self._endpoint_counts: Dict[str, TimeSeriesBuffer] = defaultdict(
            lambda: TimeSeriesBuffer(1000, window_seconds)
        )
        self._endpoint_errors: Dict[str, TimeSeriesBuffer] = defaultdict(
            lambda: TimeSeriesBuffer(1000, window_seconds)
        )
        self._endpoint_response_times: Dict[str, TimeSeriesBuffer] = defaultdict(
            lambda: TimeSeriesBuffer(1000, window_seconds)
        )

        # Client tracking
        self._client_requests: Dict[str, TimeSeriesBuffer] = defaultdict(
            lambda: TimeSeriesBuffer(1000, window_seconds)
        )

        # Pattern detection
        self._detected_patterns: List[TrafficPattern] = []
        self._max_patterns = 1000

        # Stats
        self._total_analyzed = 0
        self._last_analysis_time = 0
        self._lock = threading.Lock()

    def record_request(self, request: GatewayRequest,
                       response_time: float = 0, status_code: int = 200) -> None:
        now = time.time()
        self.request_rate.add(1, now)
        if response_time > 0:
            self.response_times.add(response_time, now)
        is_error = 1 if status_code >= 400 else 0
        self.error_rate.add(is_error, now)

        endpoint = f"{request.method.value}:{request.path}"
        self._endpoint_counts[endpoint].add(1, now)
        self._endpoint_response_times[endpoint].add(response_time, now)
        if is_error:
            self._endpoint_errors[endpoint].add(1, now)

        self._client_requests[request.client_ip].add(1, now)

    def analyze_traffic(self) -> Dict[str, Any]:
        with self._lock:
            self._total_analyzed += 1
            self._last_analysis_time = time.time()

        patterns = self._detect_patterns()
        health_score = self._calculate_health_score()
        bottlenecks = self._detect_bottlenecks()
        top_endpoints = self._get_top_endpoints(10)
        top_clients = self._get_top_clients(10)
        recommendations = self._generate_recommendations()

        return {
            "timestamp": time.time(),
            "health_score": health_score,
            "request_rate": {
                "current": self._get_current_rate(),
                "mean": self.request_rate.mean(60),
                "max": self.request_rate.max_value(60),
                "trend": self.request_rate.trend(60),
            },
            "response_time": {
                "mean": self.response_times.mean(60),
                "p50": self.response_times.percentile(50, 60),
                "p95": self.response_times.percentile(95, 60),
                "p99": self.response_times.percentile(99, 60),
            },
            "error_rate": {
                "current": self.error_rate.mean(60),
                "trend": self.error_rate.trend(60),
            },
            "patterns": [p.to_dict() for p in patterns],
            "bottlenecks": bottlenecks,
            "top_endpoints": top_endpoints,
            "top_clients": top_clients,
            "recommendations": recommendations,
        }

    def _get_current_rate(self) -> float:
        values = self.request_rate.get_values(10)
        if not values:
            return 0.0
        return sum(values) / 10.0

    def _calculate_health_score(self) -> float:
        score = 100.0
        err_rate = self.error_rate.mean(60)
        if err_rate > 0.1:
            score -= min(30, err_rate * 100)
        p95 = self.response_times.percentile(95, 60)
        if p95 > 1.0:
            score -= min(30, p95 * 10)
        rate_trend = self.request_rate.trend(60)
        if rate_trend == "increasing":
            current_rate = self._get_current_rate()
            mean_rate = self.request_rate.mean(300)
            if mean_rate > 0 and current_rate > mean_rate * 2:
                score -= 15
        return max(0, min(100, score))

    def _detect_patterns(self) -> List[TrafficPattern]:
        patterns = []
        rate_trend = self.request_rate.trend(60)
        if rate_trend == "increasing":
            current = self._get_current_rate()
            mean = self.request_rate.mean(300)
            if mean > 0 and current > mean * 2:
                patterns.append(TrafficPattern(
                    "traffic_spike",
                    f"Traffic spike detected: {current:.1f} req/s vs avg {mean:.1f} req/s",
                    confidence=min(0.95, (current / mean) * 0.3),
                    metadata={"current_rate": current, "average_rate": mean},
                ))

        err_rate = self.error_rate.mean(60)
        if err_rate > 0.1:
            patterns.append(TrafficPattern(
                "high_error_rate",
                f"High error rate detected: {err_rate*100:.1f}%",
                confidence=min(0.95, err_rate * 2),
                metadata={"error_rate": err_rate},
            ))

        p99 = self.response_times.percentile(99, 60)
        p50 = self.response_times.percentile(50, 60)
        if p50 > 0 and p99 > p50 * 10:
            patterns.append(TrafficPattern(
                "latency_spike",
                f"Latency spike: p99={p99:.3f}s vs p50={p50:.3f}s",
                confidence=min(0.9, p99 / (p50 * 10)),
                metadata={"p99": p99, "p50": p50},
            ))

        client_patterns = self._detect_client_patterns()
        patterns.extend(client_patterns)

        with self._lock:
            self._detected_patterns.extend(patterns)
            if len(self._detected_patterns) > self._max_patterns:
                self._detected_patterns = self._detected_patterns[-self._max_patterns:]
        return patterns

    def _detect_client_patterns(self) -> List[TrafficPattern]:
        patterns = []
        for ip, buffer in self._client_requests.items():
            rate = buffer.mean(60)
            if rate > 50:
                patterns.append(TrafficPattern(
                    "high_client_rate",
                    f"High request rate from client {ip}: {rate:.1f} req/s",
                    confidence=min(0.9, rate / 100),
                    metadata={"client_ip": ip, "rate": rate},
                ))
        return patterns

    def _detect_bottlenecks(self) -> List[Dict[str, Any]]:
        bottlenecks = []
        for endpoint, rt_buffer in self._endpoint_response_times.items():
            p95 = rt_buffer.percentile(95, 60)
            if p95 > 2.0:
                bottlenecks.append({
                    "endpoint": endpoint,
                    "type": "high_latency",
                    "p95_response_time": p95,
                    "severity": "high" if p95 > 5.0 else "medium",
                })

        for endpoint, err_buffer in self._endpoint_errors.items():
            err_rate = err_buffer.mean(60)
            if err_rate > 0.05:
                bottlenecks.append({
                    "endpoint": endpoint,
                    "type": "high_error_rate",
                    "error_rate": err_rate,
                    "severity": "high" if err_rate > 0.2 else "medium",
                })
        return bottlenecks

    def _get_top_endpoints(self, limit: int) -> List[Dict[str, Any]]:
        endpoint_stats = []
        for endpoint, count_buffer in self._endpoint_counts.items():
            rate = count_buffer.mean(60)
            rt_buffer = self._endpoint_response_times.get(endpoint)
            err_buffer = self._endpoint_errors.get(endpoint)
            avg_rt = rt_buffer.mean(60) if rt_buffer else 0
            err_rate = err_buffer.mean(60) if err_buffer else 0
            endpoint_stats.append({
                "endpoint": endpoint,
                "request_rate": rate,
                "avg_response_time": avg_rt,
                "error_rate": err_rate,
            })
        endpoint_stats.sort(key=lambda x: x["request_rate"], reverse=True)
        return endpoint_stats[:limit]

    def _get_top_clients(self, limit: int) -> List[Dict[str, Any]]:
        client_stats = []
        for ip, buffer in self._client_requests.items():
            rate = buffer.mean(60)
            total = buffer.count
            client_stats.append({
                "client_ip": ip,
                "request_rate": rate,
                "total_requests": total,
            })
        client_stats.sort(key=lambda x: x["request_rate"], reverse=True)
        return client_stats[:limit]

    def _generate_recommendations(self) -> List[str]:
        recommendations = []
        err_rate = self.error_rate.mean(60)
        if err_rate > 0.05:
            recommendations.append(
                f"Error rate is elevated ({err_rate*100:.1f}%). "
                "Consider investigating backend health and circuit breaker settings."
            )
        p95 = self.response_times.percentile(95, 60)
        if p95 > 1.0:
            recommendations.append(
                f"P95 response time is {p95:.2f}s. "
                "Consider enabling caching or adding more backend servers."
            )
        rate_trend = self.request_rate.trend(60)
        if rate_trend == "increasing":
            recommendations.append(
                "Traffic is increasing. Monitor for potential capacity issues."
            )
        return recommendations

    def get_detected_patterns(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return [p.to_dict() for p in self._detected_patterns[-limit:]]

    def get_stats(self) -> Dict[str, Any]:
        return {
            "total_analyses": self._total_analyzed,
            "last_analysis": self._last_analysis_time,
            "data_points": {
                "request_rate": self.request_rate.count,
                "response_times": self.response_times.count,
                "error_rate": self.error_rate.count,
            },
            "unique_endpoints": len(self._endpoint_counts),
            "unique_clients": len(self._client_requests),
            "detected_patterns": len(self._detected_patterns),
        }

    def reset(self) -> None:
        self.request_rate.clear()
        self.response_times.clear()
        self.error_rate.clear()
        self.active_connections.clear()
        self._endpoint_counts.clear()
        self._endpoint_errors.clear()
        self._endpoint_response_times.clear()
        self._client_requests.clear()
        with self._lock:
            self._detected_patterns.clear()
            self._total_analyzed = 0
