"""Circuit breaker pattern implementation for the API Gateway."""

import time
import threading
from collections import deque
from typing import Any, Callable, Dict, List, Optional, Tuple
from src.core.models import CircuitState, CircuitBreakerConfig, GatewayRequest, GatewayResponse


class CircuitBreakerError(Exception):
    """Exception raised when circuit breaker is open."""

    def __init__(self, message: str, retry_after: float = 0):
        super().__init__(message)
        self.retry_after = retry_after


class CircuitBreaker:
    """Circuit breaker implementation with state management."""

    def __init__(self, name: str, config: Optional[CircuitBreakerConfig] = None):
        self.name = name
        self.config = config or CircuitBreakerConfig()
        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._success_count = 0
        self._half_open_requests = 0
        self._last_failure_time: float = 0
        self._last_state_change: float = time.time()
        self._total_requests = 0
        self._total_failures = 0
        self._total_successes = 0
        self._recent_results: deque = deque(maxlen=self.config.minimum_requests * 2)
        self._on_state_change_callbacks: List[Callable] = []
        self._lock = threading.Lock()

    @property
    def state(self) -> CircuitState:
        with self._lock:
            if self._state == CircuitState.OPEN:
                elapsed = time.time() - self._last_failure_time
                if elapsed >= self.config.timeout_seconds:
                    self._transition_to(CircuitState.HALF_OPEN)
            return self._state

    @state.setter
    def state(self, new_state: CircuitState) -> None:
        with self._lock:
            self._transition_to(new_state)

    def _transition_to(self, new_state: CircuitState) -> None:
        old_state = self._state
        if old_state == new_state:
            return
        self._state = new_state
        self._last_state_change = time.time()
        if new_state == CircuitState.HALF_OPEN:
            self._half_open_requests = 0
            self._success_count = 0
        elif new_state == CircuitState.CLOSED:
            self._failure_count = 0
            self._success_count = 0
            self._recent_results.clear()
        elif new_state == CircuitState.OPEN:
            self._success_count = 0

        for callback in self._on_state_change_callbacks:
            try:
                callback(self.name, old_state, new_state)
            except Exception:
                pass

    def on_state_change(self, callback: Callable) -> None:
        self._on_state_change_callbacks.append(callback)

    def can_execute(self) -> bool:
        current_state = self.state
        if current_state == CircuitState.CLOSED:
            return True
        elif current_state == CircuitState.OPEN:
            return False
        elif current_state == CircuitState.HALF_OPEN:
            with self._lock:
                return self._half_open_requests < self.config.half_open_max_requests
        return False

    def record_success(self) -> None:
        with self._lock:
            self._total_requests += 1
            self._total_successes += 1
            self._recent_results.append(True)

            current_state = self._state
            if current_state == CircuitState.HALF_OPEN:
                self._success_count += 1
                self._half_open_requests += 1
                if self._success_count >= self.config.success_threshold:
                    self._transition_to(CircuitState.CLOSED)
            elif current_state == CircuitState.CLOSED:
                self._failure_count = 0

    def record_failure(self) -> None:
        with self._lock:
            self._total_requests += 1
            self._total_failures += 1
            self._failure_count += 1
            self._last_failure_time = time.time()
            self._recent_results.append(False)

            current_state = self._state
            if current_state == CircuitState.HALF_OPEN:
                self._transition_to(CircuitState.OPEN)
            elif current_state == CircuitState.CLOSED:
                if self._should_trip():
                    self._transition_to(CircuitState.OPEN)

    def _should_trip(self) -> bool:
        if self._failure_count >= self.config.failure_threshold:
            return True
        if len(self._recent_results) >= self.config.minimum_requests:
            failures = sum(1 for r in self._recent_results if not r)
            total = len(self._recent_results)
            failure_rate = failures / total if total > 0 else 0
            return failure_rate >= self.config.failure_rate_threshold
        return False

    def execute(self, func: Callable, *args, **kwargs) -> Any:
        if not self.can_execute():
            retry_after = max(0, self.config.timeout_seconds -
                            (time.time() - self._last_failure_time))
            raise CircuitBreakerError(
                f"Circuit breaker '{self.name}' is open",
                retry_after=retry_after
            )

        try:
            result = func(*args, **kwargs)
            self.record_success()
            return result
        except Exception as e:
            exception_name = type(e).__name__
            if exception_name in self.config.excluded_exceptions:
                self.record_success()
            else:
                self.record_failure()
            raise

    def handle_request(self, request: GatewayRequest) -> Optional[GatewayResponse]:
        if not self.can_execute():
            retry_after = max(0, self.config.timeout_seconds -
                            (time.time() - self._last_failure_time))
            response = GatewayResponse.service_unavailable(
                f"Circuit breaker '{self.name}' is open",
                request.request_id
            )
            response.set_header("Retry-After", str(int(retry_after)))
            return response
        return None

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            failure_rate = 0.0
            if self._recent_results:
                failures = sum(1 for r in self._recent_results if not r)
                failure_rate = failures / len(self._recent_results)
            return {
                "name": self.name,
                "state": self._state.value,
                "failure_count": self._failure_count,
                "success_count": self._success_count,
                "total_requests": self._total_requests,
                "total_failures": self._total_failures,
                "total_successes": self._total_successes,
                "failure_rate": failure_rate,
                "last_failure_time": self._last_failure_time,
                "last_state_change": self._last_state_change,
                "time_in_state": time.time() - self._last_state_change,
            }

    def reset(self) -> None:
        with self._lock:
            self._transition_to(CircuitState.CLOSED)
            self._failure_count = 0
            self._success_count = 0
            self._half_open_requests = 0
            self._last_failure_time = 0
            self._total_requests = 0
            self._total_failures = 0
            self._total_successes = 0
            self._recent_results.clear()

    def force_open(self) -> None:
        with self._lock:
            self._last_failure_time = time.time()
            self._transition_to(CircuitState.OPEN)

    def force_close(self) -> None:
        with self._lock:
            self._transition_to(CircuitState.CLOSED)

    @property
    def is_closed(self) -> bool:
        return self.state == CircuitState.CLOSED

    @property
    def is_open(self) -> bool:
        return self.state == CircuitState.OPEN

    @property
    def is_half_open(self) -> bool:
        return self.state == CircuitState.HALF_OPEN


class CircuitBreakerManager:
    """Manages multiple circuit breaker instances."""

    def __init__(self, default_config: Optional[CircuitBreakerConfig] = None):
        self._breakers: Dict[str, CircuitBreaker] = {}
        self._default_config = default_config or CircuitBreakerConfig()
        self._lock = threading.Lock()

    def get_or_create(self, name: str, config: Optional[CircuitBreakerConfig] = None) -> CircuitBreaker:
        with self._lock:
            if name not in self._breakers:
                self._breakers[name] = CircuitBreaker(name, config or self._default_config)
            return self._breakers[name]

    def get(self, name: str) -> Optional[CircuitBreaker]:
        with self._lock:
            return self._breakers.get(name)

    def remove(self, name: str) -> bool:
        with self._lock:
            if name in self._breakers:
                del self._breakers[name]
                return True
            return False

    def get_all_states(self) -> Dict[str, str]:
        with self._lock:
            return {name: cb.state.value for name, cb in self._breakers.items()}

    def get_all_stats(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {name: cb.get_stats() for name, cb in self._breakers.items()}

    def reset_all(self) -> None:
        with self._lock:
            for cb in self._breakers.values():
                cb.reset()

    def get_open_circuits(self) -> List[str]:
        with self._lock:
            return [name for name, cb in self._breakers.items() if cb.is_open]

    def get_closed_circuits(self) -> List[str]:
        with self._lock:
            return [name for name, cb in self._breakers.items() if cb.is_closed]

    def get_half_open_circuits(self) -> List[str]:
        with self._lock:
            return [name for name, cb in self._breakers.items() if cb.is_half_open]

    @property
    def count(self) -> int:
        return len(self._breakers)

    def execute_with_breaker(self, name: str, func: Callable,
                             *args, **kwargs) -> Any:
        breaker = self.get_or_create(name)
        return breaker.execute(func, *args, **kwargs)

    def handle_request(self, name: str,
                       request: GatewayRequest) -> Optional[GatewayResponse]:
        breaker = self.get_or_create(name)
        return breaker.handle_request(request)
