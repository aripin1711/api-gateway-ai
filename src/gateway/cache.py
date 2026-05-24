"""Caching implementations for the API Gateway."""

import time
import hashlib
import threading
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional, Tuple
from src.core.models import CacheEntry, GatewayResponse


class LRUCache:
    """Least Recently Used cache implementation."""

    def __init__(self, max_size: int = 1000):
        self.max_size = max_size
        self._cache: OrderedDict[str, CacheEntry] = OrderedDict()
        self._lock = threading.Lock()
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    def get(self, key: str) -> Optional[Any]:
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                self._misses += 1
                return None
            if entry.is_expired:
                del self._cache[key]
                self._misses += 1
                return None
            self._cache.move_to_end(key)
            self._hits += 1
            return entry.access()

    def set(self, key: str, value: Any, ttl: float = 300.0) -> None:
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                self._cache[key] = CacheEntry(
                    key=key, value=value, ttl=ttl,
                    size_bytes=self._estimate_size(value)
                )
            else:
                if len(self._cache) >= self.max_size:
                    self._cache.popitem(last=False)
                    self._evictions += 1
                self._cache[key] = CacheEntry(
                    key=key, value=value, ttl=ttl,
                    size_bytes=self._estimate_size(value)
                )

    def delete(self, key: str) -> bool:
        with self._lock:
            if key in self._cache:
                del self._cache[key]
                return True
            return False

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()

    def has(self, key: str) -> bool:
        with self._lock:
            entry = self._cache.get(key)
            if entry and not entry.is_expired:
                return True
            return False

    @property
    def size(self) -> int:
        return len(self._cache)

    @property
    def hit_rate(self) -> float:
        total = self._hits + self._misses
        return self._hits / total if total > 0 else 0.0

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "type": "lru",
                "size": len(self._cache),
                "max_size": self.max_size,
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate": self.hit_rate,
                "evictions": self._evictions,
            }

    def get_keys(self) -> List[str]:
        with self._lock:
            return list(self._cache.keys())

    def _estimate_size(self, value: Any) -> int:
        if isinstance(value, (str, bytes)):
            return len(value)
        elif isinstance(value, dict):
            return len(str(value))
        return 0

    def cleanup_expired(self) -> int:
        removed = 0
        with self._lock:
            expired_keys = [
                k for k, v in self._cache.items() if v.is_expired
            ]
            for key in expired_keys:
                del self._cache[key]
                removed += 1
        return removed


class LFUCache:
    """Least Frequently Used cache implementation."""

    def __init__(self, max_size: int = 1000):
        self.max_size = max_size
        self._cache: Dict[str, CacheEntry] = {}
        self._frequencies: Dict[str, int] = {}
        self._lock = threading.Lock()
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    def get(self, key: str) -> Optional[Any]:
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                self._misses += 1
                return None
            if entry.is_expired:
                del self._cache[key]
                self._frequencies.pop(key, None)
                self._misses += 1
                return None
            self._frequencies[key] = self._frequencies.get(key, 0) + 1
            self._hits += 1
            return entry.access()

    def set(self, key: str, value: Any, ttl: float = 300.0) -> None:
        with self._lock:
            if key in self._cache:
                self._cache[key] = CacheEntry(
                    key=key, value=value, ttl=ttl,
                    size_bytes=self._estimate_size(value)
                )
                self._frequencies[key] = self._frequencies.get(key, 0) + 1
            else:
                if len(self._cache) >= self.max_size:
                    self._evict_lfu()
                self._cache[key] = CacheEntry(
                    key=key, value=value, ttl=ttl,
                    size_bytes=self._estimate_size(value)
                )
                self._frequencies[key] = 1

    def _evict_lfu(self) -> None:
        if not self._frequencies:
            return
        min_freq_key = min(self._frequencies, key=self._frequencies.get)
        del self._cache[min_freq_key]
        del self._frequencies[min_freq_key]
        self._evictions += 1

    def delete(self, key: str) -> bool:
        with self._lock:
            if key in self._cache:
                del self._cache[key]
                self._frequencies.pop(key, None)
                return True
            return False

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()
            self._frequencies.clear()

    def has(self, key: str) -> bool:
        with self._lock:
            entry = self._cache.get(key)
            return entry is not None and not entry.is_expired

    @property
    def size(self) -> int:
        return len(self._cache)

    @property
    def hit_rate(self) -> float:
        total = self._hits + self._misses
        return self._hits / total if total > 0 else 0.0

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "type": "lfu",
                "size": len(self._cache),
                "max_size": self.max_size,
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate": self.hit_rate,
                "evictions": self._evictions,
            }

    def _estimate_size(self, value: Any) -> int:
        if isinstance(value, (str, bytes)):
            return len(value)
        elif isinstance(value, dict):
            return len(str(value))
        return 0


class FIFOCache:
    """First In First Out cache implementation."""

    def __init__(self, max_size: int = 1000):
        self.max_size = max_size
        self._cache: OrderedDict[str, CacheEntry] = OrderedDict()
        self._lock = threading.Lock()
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    def get(self, key: str) -> Optional[Any]:
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                self._misses += 1
                return None
            if entry.is_expired:
                del self._cache[key]
                self._misses += 1
                return None
            self._hits += 1
            return entry.access()

    def set(self, key: str, value: Any, ttl: float = 300.0) -> None:
        with self._lock:
            if key in self._cache:
                self._cache[key] = CacheEntry(key=key, value=value, ttl=ttl)
            else:
                if len(self._cache) >= self.max_size:
                    self._cache.popitem(last=False)
                    self._evictions += 1
                self._cache[key] = CacheEntry(key=key, value=value, ttl=ttl)

    def delete(self, key: str) -> bool:
        with self._lock:
            if key in self._cache:
                del self._cache[key]
                return True
            return False

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()

    @property
    def size(self) -> int:
        return len(self._cache)

    @property
    def hit_rate(self) -> float:
        total = self._hits + self._misses
        return self._hits / total if total > 0 else 0.0

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "type": "fifo",
                "size": len(self._cache),
                "max_size": self.max_size,
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate": self.hit_rate,
                "evictions": self._evictions,
            }


class ResponseCache:
    """Cache specifically designed for gateway responses."""

    def __init__(self, max_size: int = 1000, default_ttl: float = 300.0,
                 eviction_policy: str = "lru"):
        self.max_size = max_size
        self.default_ttl = default_ttl
        self._eviction_policy = eviction_policy

        if eviction_policy == "lru":
            self._cache = LRUCache(max_size)
        elif eviction_policy == "lfu":
            self._cache = LFUCache(max_size)
        elif eviction_policy == "fifo":
            self._cache = FIFOCache(max_size)
        else:
            self._cache = LRUCache(max_size)

        self._cacheable_methods = {"GET"}
        self._cacheable_status_codes = {200, 201, 204}
        self._vary_headers: List[str] = []
        self._tag_index: Dict[str, set] = {}

    def get(self, key: str) -> Optional[GatewayResponse]:
        return self._cache.get(key)

    def set(self, key: str, response: GatewayResponse,
            ttl: Optional[float] = None, tags: List[str] = None) -> None:
        effective_ttl = ttl if ttl is not None else self.default_ttl
        self._cache.set(key, response, effective_ttl)
        if tags:
            for tag in tags:
                if tag not in self._tag_index:
                    self._tag_index[tag] = set()
                self._tag_index[tag].add(key)

    def delete(self, key: str) -> bool:
        return self._cache.delete(key)

    def clear(self) -> None:
        self._cache.clear()
        self._tag_index.clear()

    def invalidate_by_tag(self, tag: str) -> int:
        keys = self._tag_index.get(tag, set())
        count = 0
        for key in list(keys):
            if self._cache.delete(key):
                count += 1
        self._tag_index.pop(tag, None)
        return count

    def is_cacheable(self, response: GatewayResponse) -> bool:
        return response.status_code in self._cacheable_status_codes

    def generate_key(self, method: str, path: str, query_params: Dict[str, str] = None,
                     vary_values: Dict[str, str] = None) -> str:
        parts = [method, path]
        if query_params:
            sorted_params = "&".join(f"{k}={v}" for k, v in sorted(query_params.items()))
            parts.append(sorted_params)
        if vary_values:
            sorted_vary = "&".join(f"{k}={v}" for k, v in sorted(vary_values.items()))
            parts.append(sorted_vary)
        raw = ":".join(parts)
        return hashlib.md5(raw.encode()).hexdigest()

    def set_cacheable_methods(self, methods: List[str]) -> None:
        self._cacheable_methods = set(m.upper() for m in methods)

    def set_cacheable_status_codes(self, codes: List[int]) -> None:
        self._cacheable_status_codes = set(codes)

    def set_vary_headers(self, headers: List[str]) -> None:
        self._vary_headers = [h.lower() for h in headers]

    @property
    def size(self) -> int:
        return self._cache.size

    @property
    def hit_rate(self) -> float:
        return self._cache.hit_rate

    def get_stats(self) -> Dict[str, Any]:
        stats = self._cache.get_stats()
        stats["tag_count"] = len(self._tag_index)
        stats["cacheable_methods"] = list(self._cacheable_methods)
        stats["cacheable_status_codes"] = list(self._cacheable_status_codes)
        return stats

    def cleanup_expired(self) -> int:
        if hasattr(self._cache, "cleanup_expired"):
            return self._cache.cleanup_expired()
        return 0
