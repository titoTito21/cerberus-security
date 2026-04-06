"""
Cerberus Protocol - Auth Log Monitor

Monitors /var/log/auth.log (or custom path) for SSH login failures
and feeds them into the Cerberus Protocol engine.

Works on any Linux server with sshd logging to auth.log.
"""

import logging
import os
import re
import threading
import time
from typing import Optional

logger = logging.getLogger('CerberusAuthMonitor')

# Patterns for failed SSH logins in auth.log
FAILED_LOGIN_PATTERNS = [
    re.compile(
        r'Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)'
    ),
    re.compile(
        r'Invalid user (\S+) from (\S+) port (\d+)'
    ),
    re.compile(
        r'Connection closed by authenticating user (\S+) (\S+) port (\d+) \[preauth\]'
    ),
    re.compile(
        r'Disconnected from authenticating user (\S+) (\S+) port (\d+) \[preauth\]'
    ),
    re.compile(
        r'maximum authentication attempts exceeded for (?:invalid user )?(\S+) from (\S+)'
    ),
]

SUCCESSFUL_LOGIN_PATTERN = re.compile(
    r'Accepted (?:password|publickey) for (\S+) from (\S+) port (\d+)'
)


class AuthLogMonitor:
    """
    Monitors /var/log/auth.log for SSH login failures and reports to Cerberus.

    Uses tail-follow approach: reads from end of file and watches for new lines.
    Handles log rotation (logrotate) automatically.
    """

    def __init__(self, cerberus, auth_log_path: str = "/var/log/auth.log",
                 poll_interval: float = 1.0):
        """
        Args:
            cerberus: CerberusProtocol instance
            auth_log_path: Path to auth.log
            poll_interval: Seconds between checks for new lines
        """
        self.cerberus = cerberus
        self.auth_log_path = auth_log_path
        self.poll_interval = poll_interval
        self.running = False
        self.thread: Optional[threading.Thread] = None
        self._file_position = 0

        # Stats
        self.total_failed_logins = 0
        self.total_successful_logins = 0
        self.unique_attacker_ips = set()

    def start(self) -> bool:
        """Start monitoring auth.log in a background thread. Returns False if file not found."""
        if not os.path.exists(self.auth_log_path):
            logger.warning(
                f"Auth log not found: {self.auth_log_path} - "
                f"SSH login monitoring disabled"
            )
            return False

        if not os.access(self.auth_log_path, os.R_OK):
            logger.warning(
                f"Cannot read {self.auth_log_path} (permission denied) - "
                f"run as root or add user to adm group"
            )
            return False

        self.running = True

        try:
            self._file_position = os.path.getsize(self.auth_log_path)
        except OSError:
            self._file_position = 0

        self.thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.thread.start()
        logger.info(
            f"Auth log monitor started: {self.auth_log_path} "
            f"(polling every {self.poll_interval}s)"
        )
        return True

    def stop(self):
        """Stop monitoring"""
        self.running = False
        if self.thread:
            self.thread.join(timeout=3)
        logger.info("Auth log monitor stopped")

    def _monitor_loop(self):
        while self.running:
            try:
                self._check_for_new_lines()
            except Exception as e:
                logger.error(f"Auth log monitor error: {e}")
            time.sleep(self.poll_interval)

    def _check_for_new_lines(self):
        try:
            current_size = os.path.getsize(self.auth_log_path)
        except OSError:
            return

        # Log rotation detected
        if current_size < self._file_position:
            logger.info("Auth log rotated, resetting position")
            self._file_position = 0

        if current_size <= self._file_position:
            return

        try:
            with open(self.auth_log_path, 'r', encoding='utf-8', errors='replace') as f:
                f.seek(self._file_position)
                new_lines = f.readlines()
                self._file_position = f.tell()
        except (OSError, PermissionError) as e:
            logger.error(f"Cannot read auth.log: {e}")
            return

        for line in new_lines:
            line = line.strip()
            if not line:
                continue
            if 'sshd' not in line:
                continue
            self._process_line(line)

    def _process_line(self, line: str):
        for pattern in FAILED_LOGIN_PATTERNS:
            match = pattern.search(line)
            if match:
                groups = match.groups()
                username = groups[0]
                ip = groups[1]
                self._handle_failed_login(ip, username)
                return

        match = SUCCESSFUL_LOGIN_PATTERN.search(line)
        if match:
            username, ip = match.group(1), match.group(2)
            self._handle_successful_login(ip, username)

    def _handle_failed_login(self, ip: str, username: str):
        self.total_failed_logins += 1
        self.unique_attacker_ips.add(ip)
        logger.warning(f"[AUTH] Failed SSH login: user={username} from {ip}")

        if self.cerberus:
            blocked = self.cerberus.record_failed_login(ip, username)
            if blocked:
                logger.warning(
                    f"[AUTH] Cerberus blocked IP {ip} after SSH brute force"
                )

    def _handle_successful_login(self, ip: str, username: str):
        self.total_successful_logins += 1
        logger.info(f"[AUTH] Successful SSH login: user={username} from {ip}")

        if self.cerberus:
            self.cerberus.record_successful_login(ip)

    def get_stats(self) -> dict:
        return {
            "running": self.running,
            "auth_log_path": self.auth_log_path,
            "total_failed_logins": self.total_failed_logins,
            "total_successful_logins": self.total_successful_logins,
            "unique_attacker_ips": len(self.unique_attacker_ips),
            "file_position": self._file_position,
        }
