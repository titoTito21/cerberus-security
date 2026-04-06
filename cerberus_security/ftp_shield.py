"""
Cerberus Security - FTP & WebDAV Shield Module

Protection for FTP and WebDAV servers:

FTP:
- Brute force login detection (monitors vsftpd/proftpd/pure-ftpd logs)
- Anonymous access abuse detection
- Directory traversal attempts
- Suspicious SITE/EXEC command detection
- Data exfiltration alerts (large download bursts)

WebDAV:
- Unauthorized PROPFIND/PROPPATCH/MKCOL/COPY/MOVE detection
- Directory enumeration via deep PROPFIND (Depth: infinity)
- Lock flooding (LOCK spam to deny access)
- PUT/DELETE abuse on shared resources
- XML External Entity (XXE) attack patterns in WebDAV requests
"""

import logging
import os
import re
import threading
import time
from collections import defaultdict
from typing import Dict, List, Optional, Set, Tuple

logger = logging.getLogger('CerberusFTP')

# ============================================================================
# FTP LOG PATTERNS
# ============================================================================

# vsftpd log patterns
VSFTPD_FAILED_LOGIN = re.compile(
    r'.*FAIL LOGIN: Client "(\d+\.\d+\.\d+\.\d+)".*'
)
VSFTPD_CONNECT = re.compile(
    r'.*CONNECT: Client "(\d+\.\d+\.\d+\.\d+)".*'
)
VSFTPD_DOWNLOAD = re.compile(
    r'.*OK DOWNLOAD: Client "(\d+\.\d+\.\d+\.\d+)", "(.+)", (\d+) bytes.*'
)
VSFTPD_UPLOAD = re.compile(
    r'.*OK UPLOAD: Client "(\d+\.\d+\.\d+\.\d+)", "(.+)", (\d+) bytes.*'
)

# proftpd log patterns
PROFTPD_FAILED_LOGIN = re.compile(
    r'.*\[(\d+\.\d+\.\d+\.\d+)\].*USER (\S+).*no such user found|Login failed'
)
PROFTPD_AUTH_FAIL = re.compile(
    r'.*\[(\d+\.\d+\.\d+\.\d+)\].*Authentication failed'
)

# pure-ftpd log patterns
PUREFTPD_FAILED = re.compile(
    r'.*\[WARNING\] Authentication failed for user \[(\S+)\] from \[(\d+\.\d+\.\d+\.\d+)\]'
)

# Generic patterns (work across FTP servers)
GENERIC_FAILED = re.compile(
    r'(?:FAIL|failed|DENIED|denied|rejected).*?(\d+\.\d+\.\d+\.\d+)'
)

# Suspicious FTP commands
SUSPICIOUS_FTP_COMMANDS = {
    'SITE EXEC', 'SITE CHMOD', 'SITE CPFR', 'SITE CPTO',
    'ADAT', 'CCC', 'CONF', 'ENC', 'MIC',  # security commands (often exploit attempts)
}

# Directory traversal patterns
FTP_TRAVERSAL_PATTERNS = [
    '../', '..\\', '%2e%2e%2f', '%2e%2e/', '..%2f',
    '%2e%2e%5c', '..%5c',
]


class FTPShield:
    """
    FTP server protection - monitors logs and detects attacks.

    Supports vsftpd, proftpd, pure-ftpd, and generic FTP log formats.
    """

    def __init__(self, cerberus=None, config: Optional[Dict] = None):
        config = config or {}
        self.cerberus = cerberus

        # Log monitoring
        self.log_path = config.get('log_path', '/var/log/vsftpd.log')
        self.poll_interval = config.get('poll_interval', 1.0)

        # Thresholds
        self.alert_threshold = config.get('alert_threshold', 5)
        self.lockdown_threshold = config.get('lockdown_threshold', 10)
        self.cerberus_threshold = config.get('cerberus_threshold', 20)

        # Data exfiltration detection
        self.max_downloads_per_minute = config.get('max_downloads_per_minute', 50)
        self.max_download_bytes_per_minute = config.get(
            'max_download_bytes_per_minute', 500 * 1024 * 1024  # 500MB
        )

        # Tracking
        self._failed_logins: Dict[str, List[float]] = defaultdict(list)
        self._downloads: Dict[str, List[dict]] = defaultdict(list)
        self._suspicious_commands: Dict[str, int] = defaultdict(int)

        # Monitoring thread
        self.running = False
        self.thread: Optional[threading.Thread] = None
        self._file_position = 0

        # Stats
        self.total_failed_logins = 0
        self.total_attacks_blocked = 0

    def start(self) -> bool:
        """Start FTP log monitoring"""
        if not os.path.exists(self.log_path):
            logger.warning(f"FTP log not found: {self.log_path}")
            return False

        self.running = True
        try:
            self._file_position = os.path.getsize(self.log_path)
        except OSError:
            self._file_position = 0

        self.thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.thread.start()
        logger.info(f"FTP shield started, monitoring {self.log_path}")
        return True

    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join(timeout=3)
        logger.info("FTP shield stopped")

    def _monitor_loop(self):
        while self.running:
            try:
                self._check_for_new_lines()
            except Exception as e:
                logger.error(f"FTP monitor error: {e}")
            time.sleep(self.poll_interval)

    def _check_for_new_lines(self):
        try:
            current_size = os.path.getsize(self.log_path)
        except OSError:
            return

        if current_size < self._file_position:
            self._file_position = 0

        if current_size <= self._file_position:
            return

        try:
            with open(self.log_path, 'r', encoding='utf-8', errors='replace') as f:
                f.seek(self._file_position)
                new_lines = f.readlines()
                self._file_position = f.tell()
        except (OSError, PermissionError):
            return

        for line in new_lines:
            self._process_line(line.strip())

    def _process_line(self, line: str):
        if not line:
            return

        # Check all failure patterns
        for pattern in [VSFTPD_FAILED_LOGIN, PROFTPD_FAILED_LOGIN,
                        PROFTPD_AUTH_FAIL, PUREFTPD_FAILED, GENERIC_FAILED]:
            match = pattern.search(line)
            if match:
                ip = match.group(1)
                self._handle_failed_login(ip)
                return

        # Check download patterns (exfiltration detection)
        match = VSFTPD_DOWNLOAD.search(line)
        if match:
            ip, filepath, size = match.group(1), match.group(2), int(match.group(3))
            self._track_download(ip, filepath, size)
            return

        # Check for suspicious commands
        line_upper = line.upper()
        for cmd in SUSPICIOUS_FTP_COMMANDS:
            if cmd in line_upper:
                ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                if ip_match:
                    self._handle_suspicious_command(ip_match.group(1), cmd)
                return

        # Check for traversal attempts
        for pattern in FTP_TRAVERSAL_PATTERNS:
            if pattern in line.lower():
                ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                if ip_match:
                    self._escalate(
                        ip_match.group(1), 2,
                        f"FTP directory traversal attempt: {pattern}"
                    )
                return

    def _handle_failed_login(self, ip: str):
        self.total_failed_logins += 1
        now = time.time()
        cutoff = now - 120
        self._failed_logins[ip] = [t for t in self._failed_logins[ip] if t > cutoff]
        self._failed_logins[ip].append(now)
        count = len(self._failed_logins[ip])

        if count >= self.cerberus_threshold:
            self._escalate(ip, 3, f"FTP massive brute force: {count} failures")
        elif count >= self.lockdown_threshold:
            self._escalate(ip, 2, f"FTP brute force: {count} failures")
        elif count >= self.alert_threshold:
            self._escalate(ip, 1, f"FTP suspicious logins: {count} failures")

    def _track_download(self, ip: str, filepath: str, size: int):
        now = time.time()
        cutoff = now - 60
        self._downloads[ip] = [d for d in self._downloads[ip] if d['time'] > cutoff]
        self._downloads[ip].append({'time': now, 'file': filepath, 'size': size})

        count = len(self._downloads[ip])
        total_bytes = sum(d['size'] for d in self._downloads[ip])

        if count > self.max_downloads_per_minute:
            self._escalate(ip, 2, f"FTP data exfiltration: {count} downloads/min")
        elif total_bytes > self.max_download_bytes_per_minute:
            mb = total_bytes / (1024 * 1024)
            self._escalate(ip, 2, f"FTP data exfiltration: {mb:.0f}MB downloaded/min")

    def _handle_suspicious_command(self, ip: str, command: str):
        self._suspicious_commands[ip] += 1
        count = self._suspicious_commands[ip]

        if count >= 3:
            self._escalate(ip, 2, f"FTP suspicious commands: {command} (x{count})")
        else:
            self._escalate(ip, 1, f"FTP suspicious command: {command}")

    def _escalate(self, ip: str, level: int, reason: str):
        if self.cerberus:
            self.cerberus._set_ip_threat(ip, level, f"[FTP] {reason}")
        else:
            logger.warning(f"[FTP SHIELD] {reason} from {ip}")
        if level >= 2:
            self.total_attacks_blocked += 1

    def check_ftp_command(self, ip: str, command: str, args: str = "") -> Tuple[bool, str]:
        """
        Real-time FTP command check (for FTP servers with hook support).
        Returns (should_block, reason).
        """
        cmd_upper = command.upper()
        full = f"{cmd_upper} {args}"

        # Traversal in arguments
        for pattern in FTP_TRAVERSAL_PATTERNS:
            if pattern in args.lower():
                self._escalate(ip, 2, f"FTP traversal in {cmd_upper}: {args[:50]}")
                return True, "Directory traversal blocked"

        # Suspicious commands
        for suspicious in SUSPICIOUS_FTP_COMMANDS:
            if full.startswith(suspicious):
                self._handle_suspicious_command(ip, suspicious)
                return self._suspicious_commands[ip] >= 3, "Suspicious FTP command"

        return False, ""

    def get_stats(self) -> dict:
        return {
            "running": self.running,
            "log_path": self.log_path,
            "total_failed_logins": self.total_failed_logins,
            "total_attacks_blocked": self.total_attacks_blocked,
        }


# ============================================================================
# WebDAV SHIELD
# ============================================================================

# WebDAV methods
WEBDAV_METHODS = {
    'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE',
    'LOCK', 'UNLOCK', 'DELETE', 'PUT',
}

# XXE attack patterns in XML bodies
XXE_PATTERNS = [
    re.compile(r'<!ENTITY\s', re.IGNORECASE),
    re.compile(r'<!DOCTYPE\s.*\[', re.IGNORECASE),
    re.compile(r'SYSTEM\s+["\']file://', re.IGNORECASE),
    re.compile(r'SYSTEM\s+["\']http://', re.IGNORECASE),
    re.compile(r'SYSTEM\s+["\']https://', re.IGNORECASE),
    re.compile(r'SYSTEM\s+["\']ftp://', re.IGNORECASE),
    re.compile(r'%[a-zA-Z]+;', re.IGNORECASE),  # parameter entity reference
]


class WebDAVShield:
    """
    WebDAV server protection.

    Detects and blocks:
    - Unauthorized method usage
    - Deep PROPFIND enumeration (Depth: infinity)
    - Lock flooding
    - XXE attacks in XML bodies
    - Mass DELETE/MOVE operations
    """

    def __init__(self, cerberus=None, config: Optional[Dict] = None):
        config = config or {}
        self.cerberus = cerberus

        # Which methods are considered suspicious (can be customized)
        self.suspicious_methods: Set[str] = set(
            config.get('suspicious_methods', WEBDAV_METHODS)
        )

        # Maximum PROPFIND depth allowed
        self.max_depth = config.get('max_depth', 1)

        # Tracking
        self._method_counts: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._lock_counts: Dict[str, List[float]] = defaultdict(list)
        self._delete_counts: Dict[str, List[float]] = defaultdict(list)

        # Thresholds
        self.lock_flood_threshold = config.get('lock_flood_threshold', 20)
        self.mass_delete_threshold = config.get('mass_delete_threshold', 10)
        self.method_abuse_threshold = config.get('method_abuse_threshold', 50)

        # Stats
        self.total_blocked = 0

    def check_request(self, ip: str, method: str, path: str,
                      headers: Optional[Dict[str, str]] = None,
                      body: Optional[str] = None) -> Tuple[bool, str]:
        """
        Check a WebDAV request.

        Args:
            ip: Client IP
            method: HTTP method (PROPFIND, MKCOL, etc.)
            path: Request path
            headers: HTTP headers
            body: Request body (XML for PROPFIND/PROPPATCH/LOCK)

        Returns:
            (should_block, reason)
        """
        method_upper = method.upper()
        headers = headers or {}

        if self.cerberus and self.cerberus.is_whitelisted(ip):
            return False, ""

        # 1. XXE detection in XML body
        if body and method_upper in ('PROPFIND', 'PROPPATCH', 'LOCK'):
            blocked, reason = self._check_xxe(ip, body)
            if blocked:
                return True, reason

        # 2. PROPFIND depth check
        if method_upper == 'PROPFIND':
            depth = headers.get('depth', headers.get('Depth', '0'))
            blocked, reason = self._check_propfind_depth(ip, depth, path)
            if blocked:
                return True, reason

        # 3. LOCK flooding
        if method_upper == 'LOCK':
            blocked, reason = self._check_lock_flood(ip)
            if blocked:
                return True, reason

        # 4. Mass DELETE detection
        if method_upper == 'DELETE':
            blocked, reason = self._check_mass_delete(ip, path)
            if blocked:
                return True, reason

        # 5. Method abuse (too many WebDAV operations)
        self._method_counts[ip][method_upper] += 1
        total_ops = sum(self._method_counts[ip].values())
        if total_ops > self.method_abuse_threshold:
            self._escalate(ip, 2, f"WebDAV method abuse: {total_ops} operations")
            return True, "WebDAV method limit exceeded"

        # 6. Directory traversal in path
        if '../' in path or '..\\' in path:
            self._escalate(ip, 2, f"WebDAV directory traversal: {path[:80]}")
            return True, "Directory traversal blocked"

        return False, ""

    def _check_xxe(self, ip: str, body: str) -> Tuple[bool, str]:
        """Detect XXE attack patterns in XML body"""
        for pattern in XXE_PATTERNS:
            if pattern.search(body):
                self._escalate(
                    ip, 3,
                    f"WebDAV XXE attack detected: {pattern.pattern[:50]}"
                )
                return True, "XXE attack blocked"
        return False, ""

    def _check_propfind_depth(self, ip: str, depth: str,
                              path: str) -> Tuple[bool, str]:
        """Check PROPFIND Depth header for enumeration"""
        if depth.lower() == 'infinity':
            self._escalate(
                ip, 2,
                f"WebDAV PROPFIND Depth: infinity on {path[:80]}"
            )
            return True, "PROPFIND Depth: infinity not allowed"

        try:
            depth_int = int(depth)
            if depth_int > self.max_depth:
                self._escalate(
                    ip, 1,
                    f"WebDAV PROPFIND Depth: {depth_int} on {path[:80]}"
                )
                return True, f"PROPFIND Depth exceeds maximum ({self.max_depth})"
        except ValueError:
            pass

        return False, ""

    def _check_lock_flood(self, ip: str) -> Tuple[bool, str]:
        """Detect LOCK flooding (denial of access attack)"""
        now = time.time()
        cutoff = now - 60
        self._lock_counts[ip] = [t for t in self._lock_counts[ip] if t > cutoff]
        self._lock_counts[ip].append(now)
        count = len(self._lock_counts[ip])

        if count > self.lock_flood_threshold:
            self._escalate(ip, 2, f"WebDAV LOCK flood: {count} locks/min")
            return True, "LOCK flood detected"

        return False, ""

    def _check_mass_delete(self, ip: str, path: str) -> Tuple[bool, str]:
        """Detect mass DELETE operations"""
        now = time.time()
        cutoff = now - 60
        self._delete_counts[ip] = [t for t in self._delete_counts[ip] if t > cutoff]
        self._delete_counts[ip].append(now)
        count = len(self._delete_counts[ip])

        if count > self.mass_delete_threshold:
            self._escalate(ip, 2, f"WebDAV mass DELETE: {count} deletes/min on {path[:50]}")
            return True, "Mass DELETE detected"

        return False, ""

    def _escalate(self, ip: str, level: int, reason: str):
        if self.cerberus:
            self.cerberus._set_ip_threat(ip, level, f"[WebDAV] {reason}")
        else:
            logger.warning(f"[WEBDAV SHIELD] {reason} from {ip}")
        if level >= 2:
            self.total_blocked += 1

    def get_stats(self) -> dict:
        return {
            "total_blocked": self.total_blocked,
            "active_ips": len(self._method_counts),
            "method_distribution": {
                ip: dict(methods)
                for ip, methods in self._method_counts.items()
                if sum(methods.values()) > 5
            },
        }
