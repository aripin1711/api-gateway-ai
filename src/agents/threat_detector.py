"""AI-powered threat detection agent."""

import re
import time
import hashlib
import threading
from collections import defaultdict, deque
from typing import Any, Dict, List, Optional, Set, Tuple
from src.core.models import GatewayRequest, ThreatEvent, ThreatLevel


class ThreatSignature:
    """Signature for threat detection."""

    def __init__(self, name: str, pattern: str, level: ThreatLevel,
                 description: str, category: str = "general"):
        self.name = name
        self.pattern = re.compile(pattern, re.IGNORECASE)
        self.level = level
        self.description = description
        self.category = category

    def match(self, text: str) -> bool:
        return bool(self.pattern.search(text))


class IPReputation:
    """IP reputation tracking."""

    def __init__(self):
        self._scores: Dict[str, float] = defaultdict(lambda: 100.0)
        self._violations: Dict[str, List[float]] = defaultdict(list)
        self._blocked_until: Dict[str, float] = {}
        self._lock = threading.Lock()

    def record_violation(self, ip: str, severity: float = 10.0,
                        block_duration: float = 0) -> None:
        with self._lock:
            self._scores[ip] = max(0, self._scores[ip] - severity)
            self._violations[ip].append(time.time())
            if block_duration > 0:
                self._blocked_until[ip] = time.time() + block_duration

    def get_score(self, ip: str) -> float:
        with self._lock:
            return self._scores.get(ip, 100.0)

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            blocked_until = self._blocked_until.get(ip, 0)
            return time.time() < blocked_until

    def get_violation_count(self, ip: str, window: float = 3600) -> int:
        with self._lock:
            cutoff = time.time() - window
            return sum(1 for t in self._violations.get(ip, []) if t >= cutoff)

    def reset_ip(self, ip: str) -> None:
        with self._lock:
            self._scores[ip] = 100.0
            self._violations.pop(ip, None)
            self._blocked_until.pop(ip, None)

    def get_blocked_ips(self) -> List[str]:
        with self._lock:
            now = time.time()
            return [ip for ip, until in self._blocked_until.items() if now < until]

    def cleanup_expired(self) -> int:
        with self._lock:
            now = time.time()
            expired = [ip for ip, until in self._blocked_until.items() if now >= until]
            for ip in expired:
                del self._blocked_until[ip]
            return len(expired)


class RequestAnalyzer:
    """Analyzes individual requests for threats."""

    def __init__(self):
        self._signatures = self._load_default_signatures()
        self._max_body_scan_size = 1024 * 1024  # 1MB

    def _load_default_signatures(self) -> List[ThreatSignature]:
        return [
            ThreatSignature("sql_injection_union",
                          r"union\s+(all\s+)?select", ThreatLevel.HIGH,
                          "SQL injection via UNION SELECT", "injection"),
            ThreatSignature("sql_injection_or",
                          r"'\s*or\s+'?1'?=?'1|'\s*or\s+1\s*=\s*1", ThreatLevel.HIGH,
                          "SQL injection via OR 1=1", "injection"),
            ThreatSignature("sql_injection_comment",
                          r";\s*--|;\s*/\*", ThreatLevel.MEDIUM,
                          "SQL injection via comments", "injection"),
            ThreatSignature("xss_script",
                          r"<\s*script[\s>]", ThreatLevel.HIGH,
                          "XSS via script tag", "xss"),
            ThreatSignature("xss_event_handler",
                          r"on(load|error|click|mouse)\s*=", ThreatLevel.MEDIUM,
                          "XSS via event handler", "xss"),
            ThreatSignature("path_traversal",
                          r"\.\./|\.\.\\", ThreatLevel.HIGH,
                          "Path traversal attempt", "traversal"),
            ThreatSignature("command_injection",
                          r";\s*(ls|cat|rm|wget|curl|bash|sh)\b", ThreatLevel.CRITICAL,
                          "Command injection attempt", "injection"),
            ThreatSignature("xxe_attack",
                          r"<!DOCTYPE\s+\w+\s+\[.*ENTITY", ThreatLevel.HIGH,
                          "XML External Entity attack", "xxe"),
            ThreatSignature("ssrf_localhost",
                          r"(http|https)://(127\.0\.0\.1|localhost|0\.0\.0\.0)", ThreatLevel.HIGH,
                          "SSRF targeting localhost", "ssrf"),
            ThreatSignature("ssrf_metadata",
                          r"(http|https)://169\.254\.169\.254", ThreatLevel.CRITICAL,
                          "SSRF targeting cloud metadata", "ssrf"),
            ThreatSignature("ldap_injection",
                          r"\(\|\(|\)\(|\*\)|\(\&", ThreatLevel.HIGH,
                          "LDAP injection attempt", "injection"),
            ThreatSignature("nosql_injection",
                          r"\$gt|\$lt|\$ne|\$regex|\$where", ThreatLevel.HIGH,
                          "NoSQL injection attempt", "injection"),
        ]

    def analyze_request(self, request: GatewayRequest) -> List[ThreatEvent]:
        threats = []
        request_text = f"{request.path} "
        for key, value in request.query_params.items():
            request_text += f"{key}={value} "

        for signature in self._signatures:
            if signature.match(request_text):
                threats.append(ThreatEvent(
                    threat_type=signature.name,
                    level=signature.level,
                    source_ip=request.client_ip,
                    description=signature.description,
                    request_id=request.request_id,
                    details={"category": signature.category, "matched_text": request_text[:200]},
                ))

        if request.body and len(request.body) <= self._max_body_scan_size:
            body_text = request.body.decode("utf-8", errors="replace")
            for signature in self._signatures:
                if signature.match(body_text):
                    threats.append(ThreatEvent(
                        threat_type=f"body_{signature.name}",
                        level=signature.level,
                        source_ip=request.client_ip,
                        description=f"Body: {signature.description}",
                        request_id=request.request_id,
                        details={"category": signature.category},
                    ))

        threats.extend(self._check_header_threats(request))
        return threats

    def _check_header_threats(self, request: GatewayRequest) -> List[ThreatEvent]:
        threats = []
        ua = request.user_agent
        if not ua:
            threats.append(ThreatEvent(
                threat_type="missing_user_agent",
                level=ThreatLevel.LOW,
                source_ip=request.client_ip,
                description="Request missing User-Agent header",
                request_id=request.request_id,
            ))
        if self._is_suspicious_user_agent(ua):
            threats.append(ThreatEvent(
                threat_type="suspicious_user_agent",
                level=ThreatLevel.MEDIUM,
                source_ip=request.client_ip,
                description=f"Suspicious User-Agent: {ua[:100]}",
                request_id=request.request_id,
            ))
        host = request.get_header("host", "")
        if host and self._is_suspicious_host(host):
            threats.append(ThreatEvent(
                threat_type="suspicious_host",
                level=ThreatLevel.MEDIUM,
                source_ip=request.client_ip,
                description=f"Suspicious Host header: {host}",
                request_id=request.request_id,
            ))
        return threats

    def _is_suspicious_user_agent(self, ua: str) -> bool:
        suspicious = ["sqlmap", "nikto", "nessus", "burpsuite", "metasploit",
                      "havij", "w3af", "skipfish", "acunetix"]
        ua_lower = ua.lower()
        return any(s in ua_lower for s in suspicious)

    def _is_suspicious_host(self, host: str) -> bool:
        return any(c in host for c in ["\r", "\n", "\x00"])

    def add_signature(self, signature: ThreatSignature) -> None:
        self._signatures.append(signature)

    def remove_signature(self, name: str) -> bool:
        for i, sig in enumerate(self._signatures):
            if sig.name == name:
                self._signatures.pop(i)
                return True
        return False

    def get_signatures(self) -> List[Dict[str, Any]]:
        return [
            {"name": s.name, "level": s.level.value, "category": s.category,
             "description": s.description}
            for s in self._signatures
        ]


class ThreatDetector:
    """Main threat detection agent."""

    def __init__(self, block_duration: float = 3600):
        self._request_analyzer = RequestAnalyzer()
        self._ip_reputation = IPReputation()
        self._threat_history: deque = deque(maxlen=10000)
        self._threat_counts: Dict[str, int] = defaultdict(int)
        self._ip_threat_counts: Dict[str, int] = defaultdict(int)
        self._block_duration = block_duration
        self._auto_block_threshold = 5
        self._whitelist: Set[str] = set()
        self._total_requests_scanned = 0
        self._total_threats_detected = 0
        self._lock = threading.Lock()

    def scan_request(self, request: GatewayRequest) -> Tuple[bool, List[ThreatEvent]]:
        with self._lock:
            self._total_requests_scanned += 1

        if request.client_ip in self._whitelist:
            return False, []

        if self._ip_reputation.is_blocked(request.client_ip):
            return True, [ThreatEvent(
                threat_type="ip_blocked",
                level=ThreatLevel.HIGH,
                source_ip=request.client_ip,
                description="Request from blocked IP",
                request_id=request.request_id,
            )]

        threats = self._request_analyzer.analyze_request(request)

        if threats:
            with self._lock:
                self._total_threats_detected += len(threats)
                for threat in threats:
                    self._threat_counts[threat.threat_type] += 1
                    self._ip_threat_counts[request.client_ip] += 1
                    self._threat_history.append(threat)

            max_level = max(threats, key=lambda t: self._level_value(t.level))
            severity = self._level_value(max_level.level) * 5
            self._ip_reputation.record_violation(
                request.client_ip, severity, self._block_duration
            )

            block_count = self._ip_reputation.get_violation_count(request.client_ip, 3600)
            if block_count >= self._auto_block_threshold:
                pass  # Already handled by reputation system

            is_malicious = any(
                t.level in (ThreatLevel.HIGH, ThreatLevel.CRITICAL) for t in threats
            )
            return is_malicious, threats

        return False, []

    def _level_value(self, level: ThreatLevel) -> int:
        return {
            ThreatLevel.LOW: 1, ThreatLevel.MEDIUM: 2,
            ThreatLevel.HIGH: 3, ThreatLevel.CRITICAL: 4
        }.get(level, 0)

    def is_ip_blocked(self, ip: str) -> bool:
        return self._ip_reputation.is_blocked(ip)

    def block_ip(self, ip: str, duration: float = 0) -> None:
        duration = duration or self._block_duration
        self._ip_reputation.record_violation(ip, 100.0, duration)

    def unblock_ip(self, ip: str) -> None:
        self._ip_reputation.reset_ip(ip)

    def add_to_whitelist(self, ip: str) -> None:
        with self._lock:
            self._whitelist.add(ip)

    def remove_from_whitelist(self, ip: str) -> None:
        with self._lock:
            self._whitelist.discard(ip)

    def get_ip_score(self, ip: str) -> float:
        return self._ip_reputation.get_score(ip)

    def get_recent_threats(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return [t.to_dict() for t in list(self._threat_history)[-limit:]]

    def get_threat_summary(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "total_scanned": self._total_requests_scanned,
                "total_threats": self._total_threats_detected,
                "threat_types": dict(self._threat_counts),
                "top_offending_ips": dict(
                    sorted(self._ip_threat_counts.items(),
                          key=lambda x: x[1], reverse=True)[:20]
                ),
                "blocked_ips": self._ip_reputation.get_blocked_ips(),
                "whitelist_size": len(self._whitelist),
            }

    def get_stats(self) -> Dict[str, Any]:
        return {
            "total_scanned": self._total_requests_scanned,
            "total_threats": self._total_threats_detected,
            "signature_count": len(self._request_analyzer._signatures),
            "blocked_ips": len(self._ip_reputation.get_blocked_ips()),
            "whitelist_size": len(self._whitelist),
        }

    def add_signature(self, name: str, pattern: str, level: ThreatLevel,
                      description: str, category: str = "general") -> None:
        sig = ThreatSignature(name, pattern, level, description, category)
        self._request_analyzer.add_signature(sig)

    def reset(self) -> None:
        with self._lock:
            self._threat_history.clear()
            self._threat_counts.clear()
            self._ip_threat_counts.clear()
            self._total_requests_scanned = 0
            self._total_threats_detected = 0
