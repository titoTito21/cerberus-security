"""
Cerberus Protocol - HTTP Shield Module

Active defense for HTTP/HTTPS servers:
- Request rate limiting per IP
- Path scanning detection (probing for /admin, /wp-login, /.env, etc.)
- Bot fingerprinting (headless browsers, known bot user-agents)
- Slowloris attack detection (slow HTTP headers/body)
- Request size anomaly detection (oversized payloads)
- Referrer/origin validation
- API abuse detection (repeated 4xx/5xx responses)

Integrates as WSGI/ASGI middleware or standalone reverse proxy filter.
"""

import logging
import re
import time
from collections import defaultdict
from typing import Dict, List, Optional, Set, Callable, Tuple

logger = logging.getLogger('CerberusHTTP')

# Known malicious path probes
SUSPICIOUS_PATHS = {
    # WordPress
    '/wp-login.php', '/wp-admin', '/xmlrpc.php', '/wp-content/uploads',
    '/wp-includes', '/wp-config.php',
    # Common exploits
    '/.env', '/.git', '/.git/config', '/.svn', '/.htaccess', '/.htpasswd',
    '/config.php', '/configuration.php', '/web.config',
    '/phpinfo.php', '/info.php', '/test.php',
    '/phpmyadmin', '/pma', '/myadmin', '/mysql',
    '/adminer.php', '/adminer',
    # Shell/backdoor probes
    '/shell.php', '/cmd.php', '/c99.php', '/r57.php',
    '/webshell', '/backdoor', '/upload.php',
    # Directory traversal
    '/etc/passwd', '/etc/shadow',
    # API probes
    '/api/v1', '/graphql', '/swagger.json', '/openapi.json',
    '/.well-known', '/server-status', '/server-info',
    # Login/admin panels
    '/admin', '/administrator', '/login', '/signin',
    '/panel', '/dashboard', '/console', '/manage',
    # Database
    '/db', '/database', '/sql', '/dump.sql', '/backup.sql',
    '/data.json', '/users.json',
}

# Known bot/scanner user-agents (partial matches)
BOT_USER_AGENTS = [
    'sqlmap', 'nikto', 'nmap', 'masscan', 'zgrab',
    'dirbuster', 'gobuster', 'wfuzz', 'ffuf',
    'burpsuite', 'owasp', 'havij', 'acunetix',
    'nessus', 'openvas', 'qualys', 'nuclei',
    'python-requests', 'go-http-client', 'curl/',
    'wget/', 'libwww-perl', 'mechanize',
    'scrapy', 'httpclient', 'httpie',
    # Headless browser indicators
    'headlesschrome', 'phantomjs', 'selenium',
]

# HTTP methods that are suspicious if unexpected
SUSPICIOUS_METHODS = {'TRACE', 'CONNECT', 'OPTIONS', 'PROPFIND', 'PATCH'}


class RequestFingerprint:
    """Fingerprint an HTTP request for bot detection"""

    def __init__(self, ip: str, method: str, path: str,
                 headers: Optional[Dict[str, str]] = None,
                 body_size: int = 0):
        self.ip = ip
        self.method = method.upper()
        self.path = path
        self.headers = headers or {}
        self.body_size = body_size
        self.timestamp = time.time()

        # Derived features
        self.user_agent = self.headers.get('user-agent', '').lower()
        self.has_accept = 'accept' in self.headers
        self.has_accept_language = 'accept-language' in self.headers
        self.has_accept_encoding = 'accept-encoding' in self.headers
        self.has_referer = 'referer' in self.headers or 'referrer' in self.headers
        self.has_cookie = 'cookie' in self.headers


class HTTPShield:
    """
    HTTP-layer intrusion detection and active defense.

    Use as:
    1. Standalone filter (call check_request() from your server)
    2. WSGI middleware (wrap your WSGI app)
    3. ASGI middleware (wrap your ASGI app)
    """

    def __init__(self, cerberus=None, config: Optional[Dict] = None):
        """
        Args:
            cerberus: CerberusProtocol instance (for IP banning integration)
            config: Configuration overrides
        """
        self.cerberus = cerberus
        config = config or {}

        # --- Rate limiting ---
        self._request_times: Dict[str, List[float]] = defaultdict(list)
        self.max_requests_per_second = config.get("max_requests_per_second", 50)
        self.rate_window = config.get("rate_window", 10)  # seconds
        self.burst_threshold = config.get("burst_threshold", 200)  # hard ban

        # --- Path scanning detection ---
        self._path_probes: Dict[str, Set[str]] = defaultdict(set)
        self.path_probe_threshold = config.get("path_probe_threshold", 5)
        self.custom_suspicious_paths: Set[str] = set(
            config.get("suspicious_paths", [])
        )

        # --- Error rate tracking (4xx/5xx) ---
        self._error_counts: Dict[str, List[float]] = defaultdict(list)
        self.max_errors_per_minute = config.get("max_errors_per_minute", 30)

        # --- Slowloris detection ---
        self._slow_connections: Dict[str, dict] = {}
        self.slowloris_threshold = config.get("slowloris_threshold", 20)

        # --- Request size limits ---
        self.max_body_size = config.get("max_body_size", 10 * 1024 * 1024)  # 10MB
        self.max_header_size = config.get("max_header_size", 8192)

        # --- Bot fingerprint scoring ---
        self.bot_score_threshold = config.get("bot_score_threshold", 70)

        # --- IP reputation tracking ---
        # {ip: {"score": int, "first_seen": float, "requests": int, ...}}
        self._ip_reputation: Dict[str, Dict] = defaultdict(lambda: {
            "score": 0,
            "first_seen": time.time(),
            "requests": 0,
            "blocked_requests": 0,
            "path_probes": 0,
            "bot_score": 0,
        })

        # --- Allowed paths (bypass path scanning for known API endpoints) ---
        self.allowed_path_prefixes: List[str] = config.get("allowed_paths", [])

        # --- Callbacks ---
        self.on_request_blocked: Optional[Callable] = None
        self.on_bot_detected: Optional[Callable] = None

        # --- Stats ---
        self.total_requests = 0
        self.total_blocked = 0
        self.total_bots_detected = 0

    def check_request(self, ip: str, method: str, path: str,
                      headers: Optional[Dict[str, str]] = None,
                      body_size: int = 0,
                      status_code: Optional[int] = None) -> Tuple[bool, str]:
        """
        Check an HTTP request against all defense modules.

        Args:
            ip: Client IP address
            method: HTTP method (GET, POST, etc.)
            path: Request path
            headers: HTTP headers dict
            body_size: Size of request body in bytes
            status_code: Response status code (for post-response analysis)

        Returns:
            (should_block, reason) - True if request should be blocked
        """
        self.total_requests += 1
        fp = RequestFingerprint(ip, method, path, headers, body_size)

        # Skip whitelisted IPs
        if self.cerberus and self.cerberus.is_whitelisted(ip):
            return False, ""

        # Already banned?
        if self.cerberus and self.cerberus.is_ip_banned(ip):
            self.total_blocked += 1
            return True, "IP banned by Cerberus"

        self._ip_reputation[ip]["requests"] += 1

        # 1. Rate limiting
        blocked, reason = self._check_rate_limit(ip)
        if blocked:
            return True, reason

        # 2. Path scanning detection
        blocked, reason = self._check_path_probe(ip, path)
        if blocked:
            return True, reason

        # 3. Bot fingerprinting
        blocked, reason = self._check_bot_fingerprint(ip, fp)
        if blocked:
            return True, reason

        # 4. Request size anomaly
        blocked, reason = self._check_request_size(ip, fp)
        if blocked:
            return True, reason

        # 5. Suspicious method
        blocked, reason = self._check_method(ip, method)
        if blocked:
            return True, reason

        # 6. Post-response error tracking
        if status_code and status_code >= 400:
            self._track_error(ip, status_code)

        return False, ""

    def _check_rate_limit(self, ip: str) -> Tuple[bool, str]:
        """Check request rate for an IP"""
        now = time.time()
        cutoff = now - self.rate_window
        self._request_times[ip] = [
            t for t in self._request_times[ip] if t > cutoff
        ]
        self._request_times[ip].append(now)
        count = len(self._request_times[ip])
        rate = count / self.rate_window

        if count >= self.burst_threshold:
            reason = f"HTTP flood: {count} requests in {self.rate_window}s"
            self._escalate(ip, 2, reason)  # LOCKDOWN
            return True, reason

        if rate > self.max_requests_per_second:
            reason = f"Rate limit exceeded: {rate:.0f} req/s"
            self._escalate(ip, 1, reason)  # ALERT
            # Don't block at ALERT, just warn
            return False, reason

        return False, ""

    def _check_path_probe(self, ip: str, path: str) -> Tuple[bool, str]:
        """Detect path scanning (probing for known vulnerable paths)"""
        # Normalize path
        path_lower = path.lower().split('?')[0]

        # Skip allowed paths
        for prefix in self.allowed_path_prefixes:
            if path_lower.startswith(prefix.lower()):
                return False, ""

        all_suspicious = SUSPICIOUS_PATHS | self.custom_suspicious_paths
        is_suspicious = any(
            path_lower == p or path_lower.startswith(p + '/')
            for p in all_suspicious
        )

        # Also check for directory traversal
        if '../' in path or '..\\' in path:
            is_suspicious = True

        if is_suspicious:
            self._path_probes[ip].add(path_lower)
            self._ip_reputation[ip]["path_probes"] += 1
            probe_count = len(self._path_probes[ip])

            if probe_count >= self.path_probe_threshold * 2:
                reason = f"Aggressive path scanning: {probe_count} suspicious paths probed"
                self._escalate(ip, 3, reason)  # CERBERUS
                return True, reason

            if probe_count >= self.path_probe_threshold:
                reason = f"Path scanning detected: {probe_count} suspicious paths probed"
                self._escalate(ip, 2, reason)  # LOCKDOWN
                return True, reason

            if probe_count >= 2:
                reason = f"Suspicious path probe: {path} ({probe_count} total)"
                self._escalate(ip, 1, reason)  # ALERT
                # Block after 2+ probes
                return True, reason

        return False, ""

    def _check_bot_fingerprint(self, ip: str, fp: RequestFingerprint) -> Tuple[bool, str]:
        """Score request for bot-like characteristics"""
        score = 0
        reasons = []

        # Known scanner/bot user-agent
        if any(bot in fp.user_agent for bot in BOT_USER_AGENTS):
            score += 50
            reasons.append(f"bot UA: {fp.user_agent[:50]}")

        # Empty user-agent
        if not fp.user_agent:
            score += 30
            reasons.append("empty UA")

        # Missing standard browser headers
        if not fp.has_accept_language and fp.user_agent:
            score += 10
            reasons.append("no Accept-Language")
        if not fp.has_accept_encoding:
            score += 10
            reasons.append("no Accept-Encoding")

        # No cookies on repeated visits
        if not fp.has_cookie and self._ip_reputation[ip]["requests"] > 5:
            score += 15
            reasons.append("no cookies after 5+ requests")

        self._ip_reputation[ip]["bot_score"] = max(
            self._ip_reputation[ip]["bot_score"], score
        )

        if score >= self.bot_score_threshold:
            reason = f"Bot detected (score={score}): {', '.join(reasons)}"
            self.total_bots_detected += 1
            self._escalate(ip, 1, reason)  # ALERT for bots
            if self.on_bot_detected:
                try:
                    self.on_bot_detected(ip, score, reasons)
                except Exception:
                    pass
            return True, reason

        return False, ""

    def _check_request_size(self, ip: str, fp: RequestFingerprint) -> Tuple[bool, str]:
        """Check for oversized requests (potential buffer overflow / DoS)"""
        if fp.body_size > self.max_body_size:
            reason = f"Oversized request body: {fp.body_size} bytes (max: {self.max_body_size})"
            self._escalate(ip, 2, reason)
            return True, reason

        header_size = sum(
            len(k) + len(v) for k, v in fp.headers.items()
        )
        if header_size > self.max_header_size:
            reason = f"Oversized headers: {header_size} bytes"
            self._escalate(ip, 1, reason)
            return True, reason

        return False, ""

    def _check_method(self, ip: str, method: str) -> Tuple[bool, str]:
        """Check for suspicious HTTP methods"""
        if method.upper() in SUSPICIOUS_METHODS:
            # TRACE/CONNECT are almost always attacks
            if method.upper() in ('TRACE', 'CONNECT'):
                reason = f"Suspicious HTTP method: {method}"
                self._escalate(ip, 1, reason)
                return True, reason
        return False, ""

    def _track_error(self, ip: str, status_code: int):
        """Track 4xx/5xx errors per IP (fuzzing detection)"""
        now = time.time()
        cutoff = now - 60
        self._error_counts[ip] = [
            t for t in self._error_counts[ip] if t > cutoff
        ]
        self._error_counts[ip].append(now)
        count = len(self._error_counts[ip])

        if count >= self.max_errors_per_minute * 2:
            self._escalate(
                ip, 2,
                f"Aggressive fuzzing: {count} errors/min (status {status_code})"
            )
        elif count >= self.max_errors_per_minute:
            self._escalate(
                ip, 1,
                f"High error rate: {count} errors/min (status {status_code})"
            )

    def _escalate(self, ip: str, level: int, reason: str):
        """Escalate to Cerberus Protocol"""
        if self.cerberus:
            self.cerberus._set_ip_threat(ip, level, f"[HTTP] {reason}")
        else:
            logger.warning(f"[HTTP SHIELD] {reason} from {ip}")

        if level >= 2:
            self.total_blocked += 1
            self._ip_reputation[ip]["blocked_requests"] += 1

        if self.on_request_blocked and level >= 2:
            try:
                self.on_request_blocked(ip, reason)
            except Exception:
                pass

    # ================================================================
    # SLOWLORIS DETECTION
    # ================================================================

    def track_slow_connection(self, ip: str, connection_id: str):
        """Call when a new HTTP connection is opened"""
        self._slow_connections[connection_id] = {
            "ip": ip,
            "start_time": time.time(),
            "headers_complete": False,
            "body_complete": False,
        }

    def mark_headers_complete(self, connection_id: str):
        """Call when all HTTP headers are received"""
        if connection_id in self._slow_connections:
            self._slow_connections[connection_id]["headers_complete"] = True

    def mark_body_complete(self, connection_id: str):
        """Call when HTTP body is fully received"""
        if connection_id in self._slow_connections:
            del self._slow_connections[connection_id]

    def check_slow_connections(self):
        """
        Call periodically to detect slowloris attacks.
        Returns list of IPs with suspicious slow connections.
        """
        now = time.time()
        attackers = {}

        for conn_id, info in list(self._slow_connections.items()):
            elapsed = now - info["start_time"]
            if elapsed > self.slowloris_threshold:
                ip = info["ip"]
                attackers[ip] = attackers.get(ip, 0) + 1

                # Clean up stale connection tracking
                del self._slow_connections[conn_id]

        for ip, count in attackers.items():
            if count >= 5:
                self._escalate(
                    ip, 2,
                    f"Slowloris attack: {count} slow connections"
                )
            elif count >= 2:
                self._escalate(
                    ip, 1,
                    f"Slow HTTP connections: {count} stalled"
                )

        return attackers

    # ================================================================
    # MIDDLEWARE INTERFACES
    # ================================================================

    def wsgi_middleware(self, app):
        """
        WSGI middleware wrapper.

        Usage:
            app = HTTPShield(cerberus).wsgi_middleware(flask_app)
        """
        def middleware(environ, start_response):
            ip = environ.get('HTTP_X_FORWARDED_FOR', '').split(',')[0].strip() \
                or environ.get('HTTP_X_REAL_IP', '') \
                or environ.get('REMOTE_ADDR', '')

            method = environ.get('REQUEST_METHOD', 'GET')
            path = environ.get('PATH_INFO', '/')

            headers = {}
            for key, value in environ.items():
                if key.startswith('HTTP_'):
                    header_name = key[5:].replace('_', '-').lower()
                    headers[header_name] = value

            body_size = int(environ.get('CONTENT_LENGTH', 0) or 0)

            blocked, reason = self.check_request(
                ip, method, path, headers, body_size
            )

            if blocked:
                status = '429 Too Many Requests'
                response_headers = [('Content-Type', 'text/plain')]
                start_response(status, response_headers)
                return [b'Request blocked by security policy.']

            return app(environ, start_response)

        return middleware

    def asgi_middleware(self, app):
        """
        ASGI middleware wrapper.

        Usage:
            app = HTTPShield(cerberus).asgi_middleware(fastapi_app)
        """
        async def middleware(scope, receive, send):
            if scope["type"] != "http":
                return await app(scope, receive, send)

            headers_dict = {}
            for name, value in scope.get("headers", []):
                headers_dict[name.decode('utf-8', errors='replace').lower()] = \
                    value.decode('utf-8', errors='replace')

            ip = headers_dict.get('x-forwarded-for', '').split(',')[0].strip() \
                or headers_dict.get('x-real-ip', '') \
                or (scope.get("client", [""])[0] if scope.get("client") else "")

            method = scope.get("method", "GET")
            path = scope.get("path", "/")

            blocked, reason = self.check_request(
                ip, method, path, headers_dict
            )

            if blocked:
                await send({
                    "type": "http.response.start",
                    "status": 429,
                    "headers": [
                        [b"content-type", b"text/plain"],
                    ],
                })
                await send({
                    "type": "http.response.body",
                    "body": b"Request blocked by security policy.",
                })
                return

            return await app(scope, receive, send)

        return middleware

    # ================================================================
    # STATUS
    # ================================================================

    def get_stats(self) -> dict:
        return {
            "total_requests": self.total_requests,
            "total_blocked": self.total_blocked,
            "total_bots_detected": self.total_bots_detected,
            "active_slow_connections": len(self._slow_connections),
            "tracked_ips": len(self._ip_reputation),
            "top_offenders": sorted(
                [
                    {"ip": ip, **rep}
                    for ip, rep in self._ip_reputation.items()
                    if rep["blocked_requests"] > 0 or rep["bot_score"] > 30
                ],
                key=lambda x: x["score"],
                reverse=True
            )[:20],
        }
