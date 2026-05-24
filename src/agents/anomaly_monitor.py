"""AI-powered anomaly monitoring agent."""

import time
import math
import threading
from collections import defaultdict, deque
from typing import Any, Dict, List, Optional, Tuple


class AnomalyType:
    """Types of anomalies that can be detected."""
    SPIKE = "spike"
    DROP = "drop"
    TREND_CHANGE = "trend_change"
    PATTERN_BREAK = "pattern_break"
    OUTLIER = "outlier"
    THRESHOLD_BREACH = "threshold_breach"
    CORRELATION_BREAK = "correlation_break"


class Anomaly:
    """Represents a detected anomaly."""

    def __init__(self, anomaly_type: str, metric_name: str, severity: str,
                 description: str, value: float = 0, expected: float = 0,
                 deviation: float = 0, metadata: Dict[str, Any] = None):
        self.anomaly_type = anomaly_type
        self.metric_name = metric_name
        self.severity = severity
        self.description = description
        self.value = value
        self.expected = expected
        self.deviation = deviation
        self.metadata = metadata or {}
        self.detected_at = time.time()
        self.acknowledged = False
        self.resolved = False

    def acknowledge(self) -> None:
        self.acknowledged = True

    def resolve(self) -> None:
        self.resolved = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "anomaly_type": self.anomaly_type,
            "metric_name": self.metric_name,
            "severity": self.severity,
            "description": self.description,
            "value": self.value,
            "expected": self.expected,
            "deviation": self.deviation,
            "detected_at": self.detected_at,
            "acknowledged": self.acknowledged,
            "resolved": self.resolved,
            "metadata": self.metadata,
        }


class MetricTracker:
    """Tracks a single metric with statistical analysis."""

    def __init__(self, name: str, window_size: int = 1000,
                 alert_threshold: float = 3.0):
        self.name = name
        self.window_size = window_size
        self.alert_threshold = alert_threshold
        self._values: deque = deque(maxlen=window_size)
        self._timestamps: deque = deque(maxlen=window_size)
        self._baseline_mean: float = 0
        self._baseline_std: float = 0
        self._has_baseline: bool = False
        self._lock = threading.Lock()

    def add(self, value: float, timestamp: float = 0) -> None:
        ts = timestamp or time.time()
        with self._lock:
            self._values.append(value)
            self._timestamps.append(ts)
            if not self._has_baseline and len(self._values) >= 30:
                self._update_baseline()

    def _update_baseline(self) -> None:
        values = list(self._values)
        self._baseline_mean = sum(values) / len(values)
        variance = sum((x - self._baseline_mean) ** 2 for x in values) / len(values)
        self._baseline_std = math.sqrt(variance)
        self._has_baseline = True

    def check_anomaly(self, value: float) -> Optional[Dict[str, Any]]:
        with self._lock:
            if not self._has_baseline:
                return None
            if self._baseline_std == 0:
                deviation = abs(value - self._baseline_mean)
                if deviation > 0:
                    return {
                        "detected": True,
                        "z_score": float('inf') if deviation > 0 else 0,
                        "deviation": deviation,
                        "expected": self._baseline_mean,
                    }
                return None
            z_score = abs(value - self._baseline_mean) / self._baseline_std
            if z_score > self.alert_threshold:
                return {
                    "detected": True,
                    "z_score": z_score,
                    "deviation": value - self._baseline_mean,
                    "expected": self._baseline_mean,
                }
            return None

    @property
    def mean(self) -> float:
        with self._lock:
            if not self._values:
                return 0.0
            return sum(self._values) / len(self._values)

    @property
    def std_dev(self) -> float:
        with self._lock:
            if len(self._values) < 2:
                return 0.0
            m = self.mean
            variance = sum((x - m) ** 2 for x in self._values) / (len(self._values) - 1)
            return math.sqrt(variance)

    @property
    def count(self) -> int:
        return len(self._values)

    def get_recent(self, n: int = 10) -> List[float]:
        with self._lock:
            return list(self._values)[-n:]

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            values = list(self._values)
            if not values:
                return {"name": self.name, "count": 0}
            sorted_vals = sorted(values)
            return {
                "name": self.name,
                "count": len(values),
                "mean": sum(values) / len(values),
                "min": min(values),
                "max": max(values),
                "std_dev": self.std_dev,
                "p50": sorted_vals[len(sorted_vals) // 2],
                "p95": sorted_vals[int(len(sorted_vals) * 0.95)],
                "p99": sorted_vals[int(len(sorted_vals) * 0.99)],
                "has_baseline": self._has_baseline,
                "baseline_mean": self._baseline_mean,
                "baseline_std": self._baseline_std,
            }

    def reset_baseline(self) -> None:
        with self._lock:
            self._has_baseline = False
            self._baseline_mean = 0
            self._baseline_std = 0
            if len(self._values) >= 30:
                self._update_baseline()

    def clear(self) -> None:
        with self._lock:
            self._values.clear()
            self._timestamps.clear()
            self._has_baseline = False
            self._baseline_mean = 0
            self._baseline_std = 0


class CorrelationMonitor:
    """Monitors correlations between metrics."""

    def __init__(self):
        self._metric_pairs: Dict[str, Dict[str, deque]] = defaultdict(
            lambda: defaultdict(lambda: deque(maxlen=500))
        )
        self._correlations: Dict[str, float] = {}
        self._lock = threading.Lock()

    def record(self, metric1: str, value1: float,
               metric2: str, value2: float) -> None:
        with self._lock:
            key = f"{metric1}:{metric2}"
            self._metric_pairs[key][metric1].append(value1)
            self._metric_pairs[key][metric2].append(value2)

    def compute_correlation(self, metric1: str, metric2: str) -> Optional[float]:
        key = f"{metric1}:{metric2}"
        with self._lock:
            pair = self._metric_pairs.get(key)
            if not pair:
                return None
            vals1 = list(pair.get(metric1, []))
            vals2 = list(pair.get(metric2, []))
        if len(vals1) < 10 or len(vals1) != len(vals2):
            return None
        n = len(vals1)
        mean1 = sum(vals1) / n
        mean2 = sum(vals2) / n
        cov = sum((a - mean1) * (b - mean2) for a, b in zip(vals1, vals2)) / n
        std1 = math.sqrt(sum((a - mean1) ** 2 for a in vals1) / n)
        std2 = math.sqrt(sum((b - mean2) ** 2 for b in vals2) / n)
        if std1 == 0 or std2 == 0:
            return 0.0
        correlation = cov / (std1 * std2)
        with self._lock:
            self._correlations[key] = correlation
        return correlation

    def check_correlation_break(self, metric1: str, metric2: str,
                                current1: float, current2: float) -> Optional[Dict[str, Any]]:
        key = f"{metric1}:{metric2}"
        expected_corr = self._correlations.get(key)
        if expected_corr is None:
            return None
        with self._lock:
            vals1 = list(self._metric_pairs[key].get(metric1, []))
            vals2 = list(self._metric_pairs[key].get(metric2, []))
        if len(vals1) < 20:
            return None
        recent_n = min(10, len(vals1))
        recent1 = vals1[-recent_n:]
        recent2 = vals2[-recent_n:]
        recent_corr = self._compute_simple_correlation(recent1, recent2)
        if abs(expected_corr - recent_corr) > 0.5:
            return {
                "expected_correlation": expected_corr,
                "recent_correlation": recent_corr,
                "deviation": abs(expected_corr - recent_corr),
            }
        return None

    def _compute_simple_correlation(self, vals1: List[float], vals2: List[float]) -> float:
        n = len(vals1)
        if n < 2:
            return 0.0
        mean1 = sum(vals1) / n
        mean2 = sum(vals2) / n
        cov = sum((a - mean1) * (b - mean2) for a, b in zip(vals1, vals2)) / n
        std1 = math.sqrt(sum((a - mean1) ** 2 for a in vals1) / n)
        std2 = math.sqrt(sum((b - mean2) ** 2 for b in vals2) / n)
        if std1 == 0 or std2 == 0:
            return 0.0
        return cov / (std1 * std2)

    def get_all_correlations(self) -> Dict[str, float]:
        with self._lock:
            return dict(self._correlations)


class AnomalyMonitor:
    """Main anomaly monitoring agent."""

    def __init__(self, sensitivity: float = 3.0, max_anomalies: int = 10000):
        self.sensitivity = sensitivity
        self._trackers: Dict[str, MetricTracker] = {}
        self._correlation_monitor = CorrelationMonitor()
        self._anomalies: deque = deque(maxlen=max_anomalies)
        self._anomaly_counts: Dict[str, int] = defaultdict(int)
        self._thresholds: Dict[str, Dict[str, float]] = {}
        self._total_checks = 0
        self._total_anomalies = 0
        self._last_check_time = 0
        self._lock = threading.Lock()

    def register_metric(self, name: str, window_size: int = 1000,
                       alert_threshold: float = 0) -> None:
        threshold = alert_threshold or self.sensitivity
        with self._lock:
            self._trackers[name] = MetricTracker(
                name, window_size, threshold
            )

    def unregister_metric(self, name: str) -> bool:
        with self._lock:
            if name in self._trackers:
                del self._trackers[name]
                return True
            return False

    def set_threshold(self, metric_name: str, min_val: float = 0,
                     max_val: float = float('inf')) -> None:
        with self._lock:
            self._thresholds[metric_name] = {"min": min_val, "max": max_val}

    def record(self, metric_name: str, value: float,
               timestamp: float = 0) -> Optional[Anomaly]:
        ts = timestamp or time.time()

        with self._lock:
            self._total_checks += 1
            self._last_check_time = ts

        tracker = self._trackers.get(metric_name)
        if not tracker:
            self.register_metric(metric_name)
            tracker = self._trackers[metric_name]

        anomaly = self._check_threshold(metric_name, value)
        if anomaly:
            self._record_anomaly(anomaly)
            tracker.add(value, ts)
            return anomaly

        result = tracker.check_anomaly(value)
        tracker.add(value, ts)

        if result and result.get("detected"):
            z_score = result["z_score"]
            if z_score > 5:
                severity = "critical"
            elif z_score > 4:
                severity = "high"
            elif z_score > 3:
                severity = "medium"
            else:
                severity = "low"

            anomaly_type = AnomalyType.SPIKE if result["deviation"] > 0 else AnomalyType.DROP
            anomaly = Anomaly(
                anomaly_type=anomaly_type,
                metric_name=metric_name,
                severity=severity,
                description=(
                    f"Anomaly in {metric_name}: value={value:.2f}, "
                    f"expected={result['expected']:.2f}, z_score={z_score:.2f}"
                ),
                value=value,
                expected=result["expected"],
                deviation=result["deviation"],
                metadata={"z_score": z_score},
            )
            self._record_anomaly(anomaly)
            return anomaly

        return None

    def _check_threshold(self, metric_name: str, value: float) -> Optional[Anomaly]:
        with self._lock:
            threshold = self._thresholds.get(metric_name)
        if not threshold:
            return None
        min_val = threshold.get("min", float('-inf'))
        max_val = threshold.get("max", float('inf'))
        if value < min_val:
            return Anomaly(
                anomaly_type=AnomalyType.THRESHOLD_BREACH,
                metric_name=metric_name,
                severity="high",
                description=f"{metric_name} below minimum threshold: {value} < {min_val}",
                value=value,
                expected=min_val,
                deviation=value - min_val,
            )
        if value > max_val:
            return Anomaly(
                anomaly_type=AnomalyType.THRESHOLD_BREACH,
                metric_name=metric_name,
                severity="high",
                description=f"{metric_name} above maximum threshold: {value} > {max_val}",
                value=value,
                expected=max_val,
                deviation=value - max_val,
            )
        return None

    def _record_anomaly(self, anomaly: Anomaly) -> None:
        with self._lock:
            self._anomalies.append(anomaly)
            self._anomaly_counts[anomaly.anomaly_type] += 1
            self._total_anomalies += 1

    def get_anomalies(self, limit: int = 100, severity: str = "",
                      unresolved_only: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            anomalies = list(self._anomalies)
        if severity:
            anomalies = [a for a in anomalies if a.severity == severity]
        if unresolved_only:
            anomalies = [a for a in anomalies if not a.resolved]
        return [a.to_dict() for a in anomalies[-limit:]]

    def get_anomaly_count(self, severity: str = "") -> int:
        with self._lock:
            if severity:
                return sum(1 for a in self._anomalies if a.severity == severity)
            return len(self._anomalies)

    def get_metric_stats(self, metric_name: str) -> Optional[Dict[str, Any]]:
        tracker = self._trackers.get(metric_name)
        if not tracker:
            return None
        return tracker.get_stats()

    def get_all_metric_stats(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {name: t.get_stats() for name, t in self._trackers.items()}

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "total_checks": self._total_checks,
                "total_anomalies": self._total_anomalies,
                "last_check": self._last_check_time,
                "registered_metrics": len(self._trackers),
                "anomaly_counts": dict(self._anomaly_counts),
                "sensitivity": self.sensitivity,
                "correlations_tracked": len(
                    self._correlation_monitor.get_all_correlations()
                ),
            }

    def acknowledge_anomaly(self, index: int) -> bool:
        with self._lock:
            anomalies = list(self._anomalies)
            if 0 <= index < len(anomalies):
                anomalies[index].acknowledge()
                return True
            return False

    def resolve_anomaly(self, index: int) -> bool:
        with self._lock:
            anomalies = list(self._anomalies)
            if 0 <= index < len(anomalies):
                anomalies[index].resolve()
                return True
            return False

    def reset_baselines(self, metric_name: str = "") -> None:
        with self._lock:
            if metric_name:
                tracker = self._trackers.get(metric_name)
                if tracker:
                    tracker.reset_baseline()
            else:
                for tracker in self._trackers.values():
                    tracker.reset_baseline()

    def clear(self) -> None:
        with self._lock:
            for tracker in self._trackers.values():
                tracker.clear()
            self._trackers.clear()
            self._anomalies.clear()
            self._anomaly_counts.clear()
            self._total_checks = 0
            self._total_anomalies = 0
