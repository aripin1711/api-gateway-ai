"""Structured logging for the API Gateway."""

import os
import json
import time
import logging
import threading
from typing import Any, Dict, List, Optional
from collections import deque


class LogLevel:
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class LogEntry:
    """Structured log entry."""

    def __init__(self, level: str, message: str, logger_name: str = "",
                 timestamp: float = 0, **kwargs):
        self.level = level
        self.message = message
        self.logger_name = logger_name
        self.timestamp = timestamp or time.time()
        self.metadata = kwargs

    def to_dict(self) -> Dict[str, Any]:
        result = {
            "level": self.level,
            "message": self.message,
            "logger": self.logger_name,
            "timestamp": self.timestamp,
            "time_formatted": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp)),
        }
        result.update(self.metadata)
        return result

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=str)

    def __str__(self) -> str:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp))
        return f"[{ts}] [{self.level}] [{self.logger_name}] {self.message}"


class LogFilter:
    """Filter for log entries."""

    def __init__(self, min_level: str = "DEBUG",
                 name_pattern: str = "",
                 metadata_filters: Dict[str, Any] = None):
        self.min_level = min_level
        self.name_pattern = name_pattern
        self.metadata_filters = metadata_filters or {}
        self._level_order = {
            "DEBUG": 0, "INFO": 1, "WARNING": 2, "ERROR": 3, "CRITICAL": 4
        }

    def should_log(self, entry: LogEntry) -> bool:
        entry_level = self._level_order.get(entry.level, 0)
        min_level = self._level_order.get(self.min_level, 0)
        if entry_level < min_level:
            return False
        if self.name_pattern and self.name_pattern not in entry.logger_name:
            return False
        for key, value in self.metadata_filters.items():
            if entry.metadata.get(key) != value:
                return False
        return True


class LogHandler:
    """Base log handler."""

    def __init__(self, name: str = ""):
        self.name = name
        self.enabled = True
        self._filter: Optional[LogFilter] = None
        self._entry_count = 0

    def set_filter(self, log_filter: LogFilter) -> None:
        self._filter = log_filter

    def handle(self, entry: LogEntry) -> None:
        if not self.enabled:
            return
        if self._filter and not self._filter.should_log(entry):
            return
        self._entry_count += 1
        self._emit(entry)

    def _emit(self, entry: LogEntry) -> None:
        raise NotImplementedError

    def get_stats(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "enabled": self.enabled,
            "entry_count": self._entry_count,
        }


class ConsoleLogHandler(LogHandler):
    """Console log handler."""

    def __init__(self, name: str = "console", structured: bool = False):
        super().__init__(name)
        self.structured = structured
        self._output: List[str] = []

    def _emit(self, entry: LogEntry) -> None:
        if self.formatted:
            output = entry.to_json()
        else:
            output = str(entry)
        self._output.append(output)

    @property
    def formatted(self) -> bool:
        return self.structured

    def get_output(self) -> List[str]:
        return list(self._output)

    def clear_output(self) -> None:
        self._output.clear()


class BufferLogHandler(LogHandler):
    """Buffer-based log handler for in-memory log storage."""

    def __init__(self, name: str = "buffer", max_size: int = 10000):
        super().__init__(name)
        self.max_size = max_size
        self._buffer: deque = deque(maxlen=max_size)
        self._lock = threading.Lock()

    def _emit(self, entry: LogEntry) -> None:
        with self._lock:
            self._buffer.append(entry)

    def get_entries(self, limit: int = 100, level: str = "") -> List[LogEntry]:
        with self._lock:
            entries = list(self._buffer)
        if level:
            entries = [e for e in entries if e.level == level]
        return entries[-limit:]

    def get_all_entries(self) -> List[LogEntry]:
        with self._lock:
            return list(self._buffer)

    def clear(self) -> None:
        with self._lock:
            self._buffer.clear()

    @property
    def count(self) -> int:
        return len(self._buffer)

    def get_stats(self) -> Dict[str, Any]:
        stats = super().get_stats()
        stats["buffer_size"] = len(self._buffer)
        stats["max_size"] = self.max_size
        return stats


class MetricsLogHandler(LogHandler):
    """Metrics collector from log entries."""

    def __init__(self, name: str = "metrics"):
        super().__init__(name)
        self._level_counts: Dict[str, int] = {}
        self._logger_counts: Dict[str, int] = {}
        self._error_messages: deque = deque(maxlen=100)
        self._lock = threading.Lock()

    def _emit(self, entry: LogEntry) -> None:
        with self._lock:
            self._level_counts[entry.level] = self._level_counts.get(entry.level, 0) + 1
            self._logger_counts[entry.logger_name] = (
                self._logger_counts.get(entry.logger_name, 0) + 1
            )
            if entry.level in ("ERROR", "CRITICAL"):
                self._error_messages.append({
                    "message": entry.message,
                    "timestamp": entry.timestamp,
                    "logger": entry.logger_name,
                })

    def get_metrics(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "level_counts": dict(self._level_counts),
                "logger_counts": dict(self._logger_counts),
                "recent_errors": list(self._error_messages),
                "total_entries": self._entry_count,
            }

    def get_error_count(self) -> int:
        with self._lock:
            return self._level_counts.get("ERROR", 0) + self._level_counts.get("CRITICAL", 0)

    def reset(self) -> None:
        with self._lock:
            self._level_counts.clear()
            self._logger_counts.clear()
            self._error_messages.clear()
            self._entry_count = 0


class GatewayLogger:
    """Main gateway logger with multiple handlers."""

    def __init__(self, name: str = "gateway", level: str = "INFO"):
        self.name = name
        self._level = level
        self._handlers: List[LogHandler] = []
        self._buffer_handler = BufferLogHandler("default_buffer")
        self._handlers.append(self._buffer_handler)
        self._lock = threading.Lock()
        self._level_order = {
            "DEBUG": 0, "INFO": 1, "WARNING": 2, "ERROR": 3, "CRITICAL": 4
        }
        self._sensitive_fields = {"authorization", "x-api-key", "cookie", "password", "secret"}

    def add_handler(self, handler: LogHandler) -> None:
        with self._lock:
            self._handlers.append(handler)

    def remove_handler(self, name: str) -> bool:
        with self._lock:
            for i, h in enumerate(self._handlers):
                if h.name == name:
                    self._handlers.pop(i)
                    return True
        return False

    def set_level(self, level: str) -> None:
        self._level = level.upper()

    def _should_log(self, level: str) -> bool:
        return self._level_order.get(level, 0) >= self._level_order.get(self._level, 0)

    def _log(self, level: str, message: str, **kwargs) -> None:
        if not self._should_log(level):
            return
        entry = LogEntry(
            level=level,
            message=message,
            logger_name=self.name,
            **kwargs
        )
        with self._lock:
            for handler in self._handlers:
                handler.handle(entry)

    def debug(self, message: str, **kwargs) -> None:
        self._log("DEBUG", message, **kwargs)

    def info(self, message: str, **kwargs) -> None:
        self._log("INFO", message, **kwargs)

    def warning(self, message: str, **kwargs) -> None:
        self._log("WARNING", message, **kwargs)

    def error(self, message: str, **kwargs) -> None:
        self._log("ERROR", message, **kwargs)

    def critical(self, message: str, **kwargs) -> None:
        self._log("CRITICAL", message, **kwargs)

    def log_request(self, method: str, path: str, status_code: int,
                    response_time: float, client_ip: str = "",
                    request_id: str = "", **kwargs) -> None:
        level = "ERROR" if status_code >= 500 else "WARNING" if status_code >= 400 else "INFO"
        self._log(level, f"{method} {path} -> {status_code} ({response_time:.3f}s)",
                  status_code=status_code, response_time=response_time,
                  client_ip=client_ip, request_id=request_id,
                  method=method, path=path, **kwargs)

    def log_rate_limit(self, key: str, allowed: bool, limit: int,
                       remaining: int, **kwargs) -> None:
        if not allowed:
            self.warning(f"Rate limit exceeded for {key}",
                        rate_limit_key=key, limit=limit, remaining=remaining, **kwargs)

    def log_circuit_breaker(self, name: str, old_state: str, new_state: str,
                           **kwargs) -> None:
        self.warning(f"Circuit breaker '{name}': {old_state} -> {new_state}",
                    circuit_name=name, old_state=old_state, new_state=new_state, **kwargs)

    def log_auth(self, user_id: str, method: str, success: bool,
                reason: str = "", **kwargs) -> None:
        level = "INFO" if success else "WARNING"
        msg = f"Auth {'success' if success else 'failure'} for {user_id} ({method})"
        if reason:
            msg += f": {reason}"
        self._log(level, msg, user_id=user_id, auth_method=method,
                  auth_success=success, reason=reason, **kwargs)

    def log_error(self, error: Exception, context: str = "", **kwargs) -> None:
        self.error(f"{context}: {str(error)}" if context else str(error),
                  error_type=type(error).__name__, error_message=str(error), **kwargs)

    def sanitize_data(self, data: Dict[str, Any]) -> Dict[str, Any]:
        sanitized = {}
        for key, value in data.items():
            if key.lower() in self._sensitive_fields:
                sanitized[key] = "***REDACTED***"
            else:
                sanitized[key] = value
        return sanitized

    def get_recent_logs(self, limit: int = 100, level: str = "") -> List[LogEntry]:
        return self._buffer_handler.get_entries(limit, level)

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "name": self.name,
                "level": self._level,
                "handler_count": len(self._handlers),
                "handlers": [h.get_stats() for h in self._handlers],
                "buffer_count": self._buffer_handler.count,
            }

    def clear(self) -> None:
        self._buffer_handler.clear()

    def create_child_logger(self, name: str) -> "GatewayLogger":
        child = GatewayLogger(f"{self.name}.{name}", self._level)
        for handler in self._handlers:
            child.add_handler(handler)
        return child
