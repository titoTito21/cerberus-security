"""
Cerberus Protocol - Core Intrusion Detection & Lockdown Engine

Zero-dependency IDS for any Python server or standalone daemon.
Detects brute force, DDoS, message floods, and honeypot intrusions.

Threat levels (per-IP, not global):
  0 - NORMAL:   No threats detected
  1 - ALERT:    Suspicious activity - log only
  2 - LOCKDOWN: Attacker IP banned
  3 - CERBERUS: Maximum threat - IP permabanned + shutdown command

Global lockdown only activates for:
  - Distributed DDoS (many IPs attacking simultaneously)
  - Manual admin activation
"""

import logging
import os
import time
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional, Set, Callable, Any

logger = logging.getLogger('CerberusProtocol')

# Threat levels
THREAT_NORMAL = 0
THREAT_ALERT = 1
THREAT_LOCKDOWN = 2
THREAT_CERBERUS = 3

THREAT_NAMES = {
    THREAT_NORMAL: "NORMAL",
    THREAT_ALERT: "ALERT",
    THREAT_LOCKDOWN: "LOCKDOWN",
    THREAT_CERBERUS: "CERBERUS",
}


class CerberusProtocol:
    """
    Core intrusion detection and lockdown engine.

    Works standalone or integrated into any Python server.
    All detection is per-IP by default - one attacker never affects other users.

    Callbacks (set by the integrating server/daemon):
        on_threat_level_change(level, reason, ip)
        on_admin_notify(title, message, level)
        on_shutdown_attacker(ip, reason)
        on_ban_ip(ip, reason, permanent=False)
        on_disconnect_ip(ip)

    Firewall integration (for standalone daemon):
        on_firewall_ban(ip, permanent=False)
        on_firewall_unban(ip)
    """

    def __init__(self, log_dir: str = "logs", config: Optional[Dict] = None):
        """
        Args:
            log_dir: Directory for intrusion logs
            config: Optional dict to override default thresholds
        """
        # Global threat level (only elevated for distributed attacks / manual)
        self.threat_level = THREAT_NORMAL

        # Logging
        self.log_dir = log_dir
        os.makedirs(log_dir, exist_ok=True)
        self._intrusion_log = os.path.join(log_dir, "cerberus_intrusions.log")
        self._setup_intrusion_logger()

        # --- IP Whitelist (never blocked, never triggers alerts) ---
        self._whitelisted_ips: Set[str] = {
            "127.0.0.1",
            "::1",
        }

        # --- Per-IP threat tracking ---
        # {ip: {"level": int, "last_activity": float, "reason": str}}
        self._ip_threat: Dict[str, Dict] = {}

        # --- Brute Force Detection ---
        self._failed_logins: Dict[str, List[float]] = defaultdict(list)
        self.max_failed_logins = 8
        self.failed_login_window = 120
        self.lockdown_failed_logins = 15
        self.cerberus_failed_logins = 30

        # --- DDoS Detection ---
        self._connections: Dict[str, List[float]] = defaultdict(list)
        self.max_connections_per_ip = 50
        self.connection_window = 10
        self.ddos_connections_per_ip = 100
        self.ddos_total_connections = 500
        self.cerberus_connections = 200
        self._total_connections_window: List[float] = []

        # --- Message Flood Detection ---
        self._message_rates: Dict[str, List[float]] = defaultdict(list)
        self.max_messages_per_second = 100
        self.message_window = 5

        # --- Banned IPs ---
        self._banned_ips: Set[str] = set()
        self._permanent_banned_ips: Set[str] = set()

        # --- Tracked attackers ---
        self._tracked_attackers: Dict[str, Dict] = {}

        # --- Global lockdown state ---
        self._lockdown_active = False
        self._lockdown_start: Optional[float] = None
        self._lockdown_reason: str = ""
        self._lockdown_auto_release_seconds = 300

        # --- Auto-cooldown ---
        self._alert_cooldown_seconds = 120
        self._last_incident_time: float = 0

        # --- Callbacks (set by integrating server/daemon) ---
        self.on_threat_level_change: Optional[Callable] = None
        self.on_admin_notify: Optional[Callable] = None
        self.on_shutdown_attacker: Optional[Callable] = None
        self.on_ban_ip: Optional[Callable] = None
        self.on_disconnect_ip: Optional[Callable] = None
        self.on_firewall_ban: Optional[Callable] = None
        self.on_firewall_unban: Optional[Callable] = None

        # --- Stats ---
        self._total_intrusions_blocked = 0
        self._total_ddos_blocked = 0

        # Apply config overrides
        if config:
            self._apply_config(config)

        logger.info("Cerberus Protocol initialized - threat level: NORMAL")

    def _apply_config(self, config: Dict):
        """Apply configuration overrides from dict"""
        thresholds = config.get("thresholds", {})
        for key, value in thresholds.items():
            if hasattr(self, key):
                setattr(self, key, value)

        whitelist = config.get("whitelist", [])
        for ip in whitelist:
            self._whitelisted_ips.add(ip)

        if "lockdown_auto_release_seconds" in config:
            self._lockdown_auto_release_seconds = config["lockdown_auto_release_seconds"]
        if "alert_cooldown_seconds" in config:
            self._alert_cooldown_seconds = config["alert_cooldown_seconds"]

    def _setup_intrusion_logger(self):
        """Setup dedicated intrusion log file"""
        self._intrusion_logger = logging.getLogger('CerberusIntrusions')
        self._intrusion_logger.setLevel(logging.WARNING)
        if not self._intrusion_logger.handlers:
            handler = logging.FileHandler(self._intrusion_log)
            handler.setFormatter(logging.Formatter(
                '%(asctime)s | %(levelname)s | %(message)s'
            ))
            self._intrusion_logger.addHandler(handler)

    def _log_intrusion(self, level: str, ip: str, details: str):
        """Log intrusion event"""
        self._intrusion_logger.warning(
            f"[{level}] IP={ip} | {details}"
        )

    # ================================================================
    # WHITELIST
    # ================================================================

    def add_whitelisted_ip(self, ip: str):
        """Add IP to whitelist - will never be blocked"""
        self._whitelisted_ips.add(ip)
        self._banned_ips.discard(ip)
        self._permanent_banned_ips.discard(ip)
        if self.on_firewall_unban:
            try:
                self.on_firewall_unban(ip)
            except Exception as e:
                logger.error(f"Firewall unban callback error: {e}")
        logger.info(f"[CERBERUS] IP whitelisted: {ip}")

    def remove_whitelisted_ip(self, ip: str):
        """Remove IP from whitelist"""
        self._whitelisted_ips.discard(ip)

    def is_whitelisted(self, ip: str) -> bool:
        """Check if IP is whitelisted"""
        return ip in self._whitelisted_ips

    # ================================================================
    # PER-IP THREAT MANAGEMENT
    # ================================================================

    def _set_ip_threat(self, ip: str, level: int, reason: str):
        """Set threat level for a SPECIFIC IP only"""
        old = self._ip_threat.get(ip, {}).get("level", THREAT_NORMAL)
        if level <= old:
            return

        self._ip_threat[ip] = {
            "level": level,
            "last_activity": time.time(),
            "reason": reason
        }
        self._last_incident_time = time.time()

        level_name = THREAT_NAMES.get(level, "UNKNOWN")
        logger.warning(
            f"CERBERUS: IP {ip} threat -> {level_name} | Reason: {reason}"
        )
        self._log_intrusion(level_name, ip, reason)

        # Notify admins for ALERT and above
        if self.on_admin_notify and level >= THREAT_ALERT:
            try:
                self.on_admin_notify(
                    f"Cerberus: {level_name} - {ip}",
                    f"IP {ip} escalated to {level_name}. Reason: {reason}",
                    level
                )
            except Exception as e:
                logger.error(f"Admin notify callback error: {e}")

        # LOCKDOWN = ban this specific IP
        if level >= THREAT_LOCKDOWN:
            self._banned_ips.add(ip)
            self._total_intrusions_blocked += 1
            if self.on_firewall_ban:
                try:
                    self.on_firewall_ban(ip, permanent=False)
                except Exception as e:
                    logger.error(f"Firewall ban callback error: {e}")
            if self.on_disconnect_ip:
                try:
                    self.on_disconnect_ip(ip)
                except Exception as e:
                    logger.error(f"Disconnect IP callback error: {e}")

        # CERBERUS = permaban + shutdown attacker
        if level >= THREAT_CERBERUS:
            self._permanent_banned_ips.add(ip)
            logger.critical(
                f"CERBERUS ENGAGED on {ip}: permaban + shutdown | Reason: {reason}"
            )
            if self.on_firewall_ban:
                try:
                    self.on_firewall_ban(ip, permanent=True)
                except Exception as e:
                    logger.error(f"Firewall permaban callback error: {e}")
            if self.on_shutdown_attacker:
                try:
                    self.on_shutdown_attacker(ip, reason)
                except Exception as e:
                    logger.error(f"Shutdown attacker callback error: {e}")
            if self.on_ban_ip:
                try:
                    self.on_ban_ip(ip, reason, permanent=True)
                except Exception as e:
                    logger.error(f"Ban IP callback error: {e}")

        # Fire threat level change callback
        if self.on_threat_level_change:
            try:
                self.on_threat_level_change(level, reason, ip)
            except Exception as e:
                logger.error(f"Threat level callback error: {e}")

    def _set_global_threat(self, level: int, reason: str, attacker_ip: str = "unknown"):
        """Set GLOBAL threat level (only for distributed attacks / manual)"""
        old_level = self.threat_level
        if level <= old_level:
            return

        self.threat_level = level
        self._last_incident_time = time.time()
        level_name = THREAT_NAMES.get(level, "UNKNOWN")

        logger.warning(
            f"CERBERUS GLOBAL: {THREAT_NAMES.get(old_level, '?')} -> {level_name} | "
            f"Reason: {reason}"
        )
        self._log_intrusion(f"GLOBAL_{level_name}", attacker_ip, reason)

        if level >= THREAT_LOCKDOWN:
            self._lockdown_active = True
            self._lockdown_start = time.time()
            self._lockdown_reason = reason
            logger.critical(f"GLOBAL LOCKDOWN ACTIVATED: {reason}")

        if self.on_admin_notify:
            try:
                self.on_admin_notify(
                    f"Cerberus GLOBAL: {level_name}",
                    f"Global threat {level_name}. Reason: {reason}",
                    level
                )
            except Exception as e:
                logger.error(f"Admin notify callback error: {e}")

        if self.on_threat_level_change:
            try:
                self.on_threat_level_change(level, reason, attacker_ip)
            except Exception as e:
                logger.error(f"Threat level callback error: {e}")

    # ================================================================
    # LOCKDOWN & COOLDOWN
    # ================================================================

    def is_lockdown_active(self) -> bool:
        """Check if GLOBAL lockdown is active"""
        if not self._lockdown_active:
            return False

        if self._lockdown_start:
            elapsed = time.time() - self._lockdown_start
            if elapsed > self._lockdown_auto_release_seconds:
                self.deactivate_lockdown("Auto-release after timeout")
                return False

        return True

    def is_ip_banned(self, ip: str) -> bool:
        """Check if IP is banned by Cerberus"""
        if self.is_whitelisted(ip):
            return False
        return ip in self._banned_ips or ip in self._permanent_banned_ips

    def _check_cooldown(self):
        """Auto-reset global threat level after cooldown period"""
        if self.threat_level == THREAT_NORMAL:
            return
        if self._last_incident_time == 0:
            return
        elapsed = time.time() - self._last_incident_time
        if elapsed > self._alert_cooldown_seconds and self.threat_level <= THREAT_ALERT:
            self.threat_level = THREAT_NORMAL
            logger.info("CERBERUS: Global threat auto-reset to NORMAL (cooldown)")

    # ================================================================
    # BRUTE FORCE DETECTION
    # ================================================================

    def record_failed_login(self, ip: str, username: str = "unknown") -> bool:
        """
        Record a failed login attempt.
        Returns True if IP should be blocked NOW.
        """
        if self.is_whitelisted(ip):
            return False

        now = time.time()
        self._check_cooldown()

        cutoff = now - self.failed_login_window
        self._failed_logins[ip] = [t for t in self._failed_logins[ip] if t > cutoff]
        self._failed_logins[ip].append(now)
        count = len(self._failed_logins[ip])

        self._log_intrusion("FAILED_LOGIN", ip, f"username={username}, count={count}")

        if ip not in self._tracked_attackers:
            self._tracked_attackers[ip] = {
                "threat_score": 0,
                "first_seen": now,
                "type": "brute_force"
            }
        self._tracked_attackers[ip]["threat_score"] += 1

        if count >= self.cerberus_failed_logins:
            self._set_ip_threat(
                ip, THREAT_CERBERUS,
                f"Massive brute force: {count} failed logins in {self.failed_login_window}s"
            )
            return True

        if count >= self.lockdown_failed_logins:
            self._set_ip_threat(
                ip, THREAT_LOCKDOWN,
                f"Brute force attack: {count} failed logins in {self.failed_login_window}s"
            )
            return True

        if count >= self.max_failed_logins:
            self._set_ip_threat(
                ip, THREAT_ALERT,
                f"Suspicious logins: {count} failed in {self.failed_login_window}s"
            )
            return False

        return False

    def record_successful_login(self, ip: str):
        """Record a successful login - clear failed attempts for this IP"""
        if ip in self._failed_logins:
            del self._failed_logins[ip]

    # ================================================================
    # DDoS DETECTION
    # ================================================================

    def record_connection(self, ip: str) -> bool:
        """
        Record a new connection attempt.
        Returns True if connection should be REJECTED.
        """
        if self.is_whitelisted(ip):
            return False

        if self.is_ip_banned(ip):
            self._total_ddos_blocked += 1
            return True

        now = time.time()
        self._check_cooldown()

        cutoff = now - self.connection_window
        self._connections[ip] = [t for t in self._connections[ip] if t > cutoff]
        self._total_connections_window = [t for t in self._total_connections_window if t > cutoff]

        self._connections[ip].append(now)
        self._total_connections_window.append(now)

        ip_count = len(self._connections[ip])
        total_count = len(self._total_connections_window)

        if ip_count >= self.cerberus_connections:
            self._total_ddos_blocked += 1
            self._set_ip_threat(
                ip, THREAT_CERBERUS,
                f"Extreme flood: {ip_count} connections in {self.connection_window}s"
            )
            return True

        if ip_count >= self.ddos_connections_per_ip:
            self._total_ddos_blocked += 1
            self._set_ip_threat(
                ip, THREAT_LOCKDOWN,
                f"DDoS from IP: {ip_count} connections in {self.connection_window}s"
            )
            return True

        if ip_count >= self.max_connections_per_ip:
            self._set_ip_threat(
                ip, THREAT_ALERT,
                f"High connection rate: {ip_count} in {self.connection_window}s"
            )
            return False

        # Distributed DDoS (GLOBAL lockdown)
        if total_count >= self.ddos_total_connections:
            self._total_ddos_blocked += 1
            self._set_global_threat(
                THREAT_LOCKDOWN,
                f"Distributed DDoS: {total_count} connections in {self.connection_window}s",
                ip
            )
            self._banned_ips.add(ip)
            return True

        return False

    # ================================================================
    # MESSAGE FLOOD DETECTION
    # ================================================================

    def record_message(self, ip: str) -> bool:
        """
        Record a message from IP.
        Returns True if message should be DROPPED and connection closed.
        """
        if self.is_whitelisted(ip):
            return False

        now = time.time()
        cutoff = now - self.message_window
        self._message_rates[ip] = [t for t in self._message_rates[ip] if t > cutoff]
        self._message_rates[ip].append(now)

        rate = len(self._message_rates[ip]) / self.message_window

        if rate > self.max_messages_per_second * 3:
            self._set_ip_threat(
                ip, THREAT_CERBERUS,
                f"Extreme message flood: {rate:.0f} msg/s"
            )
            return True

        if rate > self.max_messages_per_second * 2:
            self._set_ip_threat(
                ip, THREAT_LOCKDOWN,
                f"Message flood: {rate:.0f} msg/s"
            )
            return True

        if rate > self.max_messages_per_second:
            self._set_ip_threat(
                ip, THREAT_ALERT,
                f"High message rate: {rate:.0f} msg/s"
            )
            return False

        return False

    # ================================================================
    # HONEYPOT INTEGRATION
    # ================================================================

    def honeypot_triggered(self, ip: str, username: str = "unknown", password: str = "***"):
        """
        Called on SSH honeypot login attempt. Escalates with each try:
          1st -> ALERT (log + ban IP)
          2nd -> LOCKDOWN (confirmed attacker)
          3rd -> CERBERUS (permaban + shutdown)
        """
        if self.is_whitelisted(ip):
            logger.info(f"[CERBERUS] Honeypot: whitelisted IP {ip} ignored")
            return

        self._log_intrusion(
            "HONEYPOT", ip,
            f"SSH honeypot login attempt: user={username}"
        )

        if ip not in self._tracked_attackers:
            self._tracked_attackers[ip] = {
                "threat_score": 0,
                "first_seen": time.time(),
                "type": "honeypot_ssh",
                "honeypot_attempts": 0
            }
        self._tracked_attackers[ip]["threat_score"] += 25
        self._tracked_attackers[ip]["honeypot_attempts"] = \
            self._tracked_attackers[ip].get("honeypot_attempts", 0) + 1

        attempts = self._tracked_attackers[ip]["honeypot_attempts"]

        if attempts >= 3:
            self._set_ip_threat(
                ip, THREAT_CERBERUS,
                f"SSH honeypot: 3rd login attempt as '{username}' - shutting down attacker"
            )
        elif attempts >= 2:
            self._set_ip_threat(
                ip, THREAT_LOCKDOWN,
                f"SSH honeypot: 2nd login attempt as '{username}' - confirmed intrusion"
            )
        else:
            self._set_ip_threat(
                ip, THREAT_ALERT,
                f"SSH honeypot: login attempt as '{username}'"
            )
            self._banned_ips.add(ip)

    def honeypot_command_executed(self, ip: str, command: str):
        """Called when attacker executes a command in honeypot"""
        if self.is_whitelisted(ip):
            return

        self._log_intrusion("HONEYPOT_CMD", ip, f"Command: {command}")

        critical_commands = [
            '/etc/shadow', 'authorized_keys', 'id_rsa', 'crontab -e',
            'reverse shell', '/dev/tcp', 'base64 -d',
            'rm -rf', 'dd if=', 'mkfs', '> /dev/sd'
        ]

        dangerous_commands = [
            'rm ', 'dd ', 'wget ', 'curl ', 'chmod ', 'chown ',
            'passwd', 'useradd', 'usermod', 'cat /etc/shadow',
            'cat /etc/passwd', 'iptables', 'systemctl', 'service ',
            'kill ', 'pkill', 'nc ', 'ncat ', 'nmap', 'python',
            'perl', 'ruby', 'bash -i', 'sh -i', '/dev/tcp',
            'base64', 'eval ', 'exec ', 'crontab', 'ssh ',
            'scp ', 'rsync', 'tar ', 'zip ', 'mysql', 'sqlite',
            'mongo', 'redis', 'apt ', 'yum ', 'pip ', 'npm '
        ]

        if any(cmd in command.lower() for cmd in critical_commands):
            self._set_ip_threat(
                ip, THREAT_CERBERUS,
                f"Critical attack command in honeypot: {command[:100]}"
            )
        elif any(cmd in command.lower() for cmd in dangerous_commands):
            self._set_ip_threat(
                ip, THREAT_LOCKDOWN,
                f"Dangerous command in honeypot: {command[:100]}"
            )

    # ================================================================
    # ADMIN CONTROLS
    # ================================================================

    def activate_cerberus(self, reason: str = "Manual activation", admin_ip: str = "admin"):
        """Manually activate full GLOBAL Cerberus Protocol"""
        self._set_global_threat(THREAT_CERBERUS, reason, admin_ip)

    def activate_lockdown(self, reason: str = "Manual lockdown", admin_ip: str = "admin"):
        """Manually activate GLOBAL lockdown"""
        self._set_global_threat(THREAT_LOCKDOWN, reason, admin_ip)

    def deactivate_lockdown(self, reason: str = "Manual deactivation"):
        """Deactivate GLOBAL lockdown and reset to NORMAL"""
        self._lockdown_active = False
        self._lockdown_start = None
        self._lockdown_reason = ""
        self.threat_level = THREAT_NORMAL
        logger.info(f"LOCKDOWN DEACTIVATED: {reason}")

    def ban_ip(self, ip: str, permanent: bool = False):
        """Manually ban an IP"""
        self._banned_ips.add(ip)
        if permanent:
            self._permanent_banned_ips.add(ip)
        if self.on_firewall_ban:
            try:
                self.on_firewall_ban(ip, permanent=permanent)
            except Exception as e:
                logger.error(f"Firewall ban callback error: {e}")
        self._log_intrusion("MANUAL_BAN", ip, f"permanent={permanent}")

    def unban_ip(self, ip: str):
        """Remove IP ban"""
        self._banned_ips.discard(ip)
        self._permanent_banned_ips.discard(ip)
        if ip in self._ip_threat:
            del self._ip_threat[ip]
        if self.on_firewall_unban:
            try:
                self.on_firewall_unban(ip)
            except Exception as e:
                logger.error(f"Firewall unban callback error: {e}")

    # ================================================================
    # STATUS & REPORTING
    # ================================================================

    def get_status(self) -> Dict[str, Any]:
        """Get current Cerberus status"""
        self._check_cooldown()
        return {
            "threat_level": self.threat_level,
            "threat_name": THREAT_NAMES.get(self.threat_level, "UNKNOWN"),
            "lockdown_active": self._lockdown_active,
            "lockdown_reason": self._lockdown_reason,
            "lockdown_duration": (
                time.time() - self._lockdown_start
                if self._lockdown_start else 0
            ),
            "banned_ips": list(self._banned_ips),
            "permanent_banned_ips": list(self._permanent_banned_ips),
            "whitelisted_ips": list(self._whitelisted_ips),
            "per_ip_threats": {
                ip: {
                    "level": THREAT_NAMES.get(data["level"], "?"),
                    "reason": data["reason"],
                }
                for ip, data in self._ip_threat.items()
                if data["level"] > THREAT_NORMAL
            },
            "tracked_attackers": {
                ip: {
                    "threat_score": data["threat_score"],
                    "type": data["type"],
                    "first_seen": datetime.fromtimestamp(data["first_seen"]).isoformat()
                }
                for ip, data in self._tracked_attackers.items()
            },
            "stats": {
                "intrusions_blocked": self._total_intrusions_blocked,
                "ddos_blocked": self._total_ddos_blocked,
            }
        }

    def get_logs(self, max_lines: int = 100) -> List[Dict[str, str]]:
        """Read recent intrusion log entries"""
        logs = []
        try:
            if not os.path.exists(self._intrusion_log):
                return logs
            with open(self._intrusion_log, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            for line in lines[-max_lines:]:
                line = line.strip()
                if not line:
                    continue
                parts = line.split(' | ', 2)
                if len(parts) >= 3:
                    logs.append({
                        "timestamp": parts[0].strip(),
                        "severity": parts[1].strip(),
                        "message": parts[2].strip()
                    })
                else:
                    logs.append({
                        "timestamp": "",
                        "severity": "",
                        "message": line
                    })
        except Exception as e:
            logger.error(f"Error reading intrusion log: {e}")
        return logs

    def get_cerberus_client_message(self, reason: str) -> Dict:
        """Build the cerberus_shutdown message for attacker clients"""
        return {
            "type": "cerberus_shutdown",
            "reason": reason,
            "threat_level": THREAT_NAMES.get(self.threat_level, "CERBERUS"),
            "message": "Cerberus Protocol activated. Intrusion attempt detected. "
                       "Your session has been terminated and your system will be shut down.",
            "action": "shutdown",
            "timestamp": datetime.now().isoformat()
        }

    def get_lockdown_rejection_message(self) -> Dict:
        """Build rejection message for login attempts during GLOBAL lockdown"""
        return {
            "type": "login_response",
            "success": False,
            "error": "Server is in lockdown mode. No new connections are allowed.",
            "cerberus_active": True,
            "threat_level": THREAT_NAMES.get(self.threat_level, "LOCKDOWN")
        }

    def get_admin_alert_message(self, reason: str, attacker_ip: str) -> Dict:
        """Build admin notification message"""
        return {
            "type": "cerberus_alert",
            "threat_level": self.threat_level,
            "threat_name": THREAT_NAMES.get(self.threat_level, "UNKNOWN"),
            "reason": reason,
            "attacker_ip": attacker_ip,
            "lockdown_active": self._lockdown_active,
            "status": self.get_status(),
            "timestamp": datetime.now().isoformat()
        }
