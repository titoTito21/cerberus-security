#!/usr/bin/env python3
"""
Cerberus Security - Standalone Daemon

Runs Cerberus as an independent security daemon on any Linux server.
No integration with any specific server required.

Features:
- Monitors auth.log for SSH brute force
- Runs SSH honeypot on decoy port
- Manages firewall (iptables/nftables/ufw) for IP banning
- Active defense: tarpit, bandwidth throttle, port scan detection
- HTTP shield (optional, for web servers)
- FTP shield (optional, for FTP servers)
- Proof-of-work challenges for suspicious IPs
- Webhook/email notifications

Usage:
    cerberus-daemon                           # Default config
    cerberus-daemon -c /etc/cerberus/cerberus.conf  # Custom config
    cerberus-daemon --dry-run                 # Test mode (no firewall changes)
"""

import argparse
import json
import logging
import os
import signal
import sys
import time

# Add parent directory to path for development
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cerberus_security.core import CerberusProtocol, THREAT_NAMES
from cerberus_security.auth_monitor import AuthLogMonitor
from cerberus_security.honeypot import HoneypotServer, HoneypotConfig
from cerberus_security.firewall import detect_firewall
from cerberus_security.lockdown import AttackerLockdown
from cerberus_security.http_shield import HTTPShield
from cerberus_security.ftp_shield import FTPShield, WebDAVShield
from cerberus_security.challenges import ProofOfWork
from cerberus_security.config import load_config
from cerberus_security.notifications import NotificationManager

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(name)s] %(levelname)s: %(message)s',
    handlers=[
        logging.StreamHandler(),
    ]
)
logger = logging.getLogger('CerberusDaemon')


class CerberusDaemon:
    """Main daemon process that orchestrates all Cerberus modules"""

    def __init__(self, config_path=None, dry_run=False):
        self.dry_run = dry_run
        self.running = False

        # Load config
        self.config = load_config(config_path)
        log_dir = self.config.get('log_dir', '/var/log/cerberus')

        # Add file logging
        os.makedirs(log_dir, exist_ok=True)
        file_handler = logging.FileHandler(
            os.path.join(log_dir, 'cerberus-daemon.log')
        )
        file_handler.setFormatter(logging.Formatter(
            '%(asctime)s [%(name)s] %(levelname)s: %(message)s'
        ))
        logging.getLogger().addHandler(file_handler)

        # --- Core engine ---
        self.cerberus = CerberusProtocol(
            log_dir=log_dir,
            config=self.config
        )

        # --- Firewall ---
        self.firewall = None
        if not dry_run:
            fw_config = self.config.get('firewall', {})
            backend = fw_config.get('backend', 'auto')
            if backend == 'auto':
                self.firewall = detect_firewall()
            # Could add manual backend selection here

            if self.firewall:
                self.cerberus.on_firewall_ban = self._firewall_ban
                self.cerberus.on_firewall_unban = self._firewall_unban
                # Restore persistent bans
                if hasattr(self.firewall, 'restore_persistent_bans'):
                    self.firewall.restore_persistent_bans()
            else:
                logger.warning("No firewall backend - bans are in-memory only")
        else:
            logger.info("DRY RUN mode - no firewall changes will be made")

        # --- Notifications ---
        self.notifications = NotificationManager(
            self.config.get('notifications', {})
        )
        self.cerberus.on_admin_notify = self.notifications.send

        # --- Auth log monitor ---
        self.auth_monitor = None
        auth_conf = self.config.get('auth_monitor', {})
        if auth_conf.get('enabled', True):
            self.auth_monitor = AuthLogMonitor(
                self.cerberus,
                auth_log_path=auth_conf.get('log_path', '/var/log/auth.log'),
                poll_interval=auth_conf.get('poll_interval', 1.0),
            )

        # --- Honeypot ---
        self.honeypot = None
        hp_conf = self.config.get('honeypot', {})
        if hp_conf.get('enabled', True):
            hp_config = HoneypotConfig()
            hp_config.hostname = hp_conf.get('hostname', 'prod-server-01')
            hp_config.os_name = hp_conf.get('os_name', 'Ubuntu 22.04.3 LTS')
            self.honeypot = HoneypotServer(
                host=hp_conf.get('host', '0.0.0.0'),
                port=hp_conf.get('port', 2222),
                cerberus=self.cerberus,
                config=hp_config,
                log_dir=log_dir,
            )

        # --- Active defense (lockdown) ---
        self.lockdown = None
        lockdown_config = {
            'tarpit': self.config.get('tarpit', {}),
            'throttle': self.config.get('throttle', {}),
            'portscan': self.config.get('portscan', {}),
        }
        # Only start if at least one component is enabled
        if any(lockdown_config[k].get('enabled', False)
               for k in lockdown_config):
            self.lockdown = AttackerLockdown(
                cerberus=self.cerberus,
                config=lockdown_config,
            )

        # --- FTP shield ---
        self.ftp_shield = None
        ftp_conf = self.config.get('ftp', {})
        if ftp_conf.get('enabled', False):
            self.ftp_shield = FTPShield(
                cerberus=self.cerberus,
                config=ftp_conf,
            )

        # --- HTTP shield (standalone mode just logs, middleware mode is separate) ---
        self.http_shield = None
        http_conf = self.config.get('http', {})
        if http_conf.get('enabled', False):
            self.http_shield = HTTPShield(
                cerberus=self.cerberus,
                config=http_conf,
            )

        # --- Proof-of-Work ---
        self.pow_engine = None
        pow_conf = self.config.get('challenges', {})
        if pow_conf.get('enabled', False):
            self.pow_engine = ProofOfWork(config=pow_conf)

        logger.info("Cerberus Daemon initialized")

    def _firewall_ban(self, ip, permanent=False):
        if self.firewall:
            self.firewall.ban_ip(ip, permanent=permanent)

    def _firewall_unban(self, ip):
        if self.firewall:
            self.firewall.unban_ip(ip)

    def start(self):
        """Start all enabled modules"""
        self.running = True
        logger.info("=" * 60)
        logger.info("  Cerberus Security Daemon starting...")
        logger.info("=" * 60)

        if self.auth_monitor:
            if self.auth_monitor.start():
                logger.info("[OK] Auth log monitor started")
            else:
                logger.warning("[--] Auth log monitor could not start")

        if self.honeypot:
            self.honeypot.start()
            logger.info(f"[OK] SSH honeypot on port {self.honeypot.port}")

        if self.lockdown:
            self.lockdown.start()
            logger.info("[OK] Active defense (lockdown) started")

        if self.ftp_shield:
            if self.ftp_shield.start():
                logger.info("[OK] FTP shield started")
            else:
                logger.warning("[--] FTP shield could not start")

        if self.firewall:
            logger.info(f"[OK] Firewall backend: {self.firewall.name}")

        if self.http_shield:
            logger.info("[OK] HTTP shield active (use middleware for full protection)")

        if self.pow_engine:
            logger.info("[OK] Proof-of-Work challenges enabled")

        logger.info("=" * 60)
        logger.info("  Cerberus is watching. Threat level: NORMAL")
        logger.info("=" * 60)

    def stop(self):
        """Stop all modules gracefully"""
        logger.info("Cerberus Daemon shutting down...")
        self.running = False

        if self.auth_monitor:
            self.auth_monitor.stop()
        if self.honeypot:
            self.honeypot.stop()
        if self.lockdown:
            self.lockdown.stop()
        if self.ftp_shield:
            self.ftp_shield.stop()

        logger.info("Cerberus Daemon stopped")

    def get_status(self) -> dict:
        """Get full system status"""
        status = {
            "daemon": "running" if self.running else "stopped",
            "dry_run": self.dry_run,
            "cerberus": self.cerberus.get_status(),
        }

        if self.auth_monitor:
            status["auth_monitor"] = self.auth_monitor.get_stats()
        if self.honeypot:
            status["honeypot"] = self.honeypot.get_stats()
        if self.lockdown:
            status["lockdown"] = self.lockdown.get_stats()
        if self.ftp_shield:
            status["ftp_shield"] = self.ftp_shield.get_stats()
        if self.http_shield:
            status["http_shield"] = self.http_shield.get_stats()
        if self.pow_engine:
            status["challenges"] = self.pow_engine.get_stats()
        if self.firewall:
            status["firewall"] = {
                "backend": self.firewall.name,
                "banned_ips": list(self.firewall.list_banned()),
            }

        return status

    def write_status_file(self, path: str = "/var/run/cerberus/status.json"):
        """Write status to file (for cerberus-ctl to read)"""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        try:
            with open(path, 'w') as f:
                json.dump(self.get_status(), f, indent=2, default=str)
        except OSError as e:
            logger.error(f"Cannot write status file: {e}")

    def run_forever(self):
        """Main loop - runs until SIGINT/SIGTERM"""
        self.start()

        # Write PID file
        pid_file = "/var/run/cerberus/cerberus.pid"
        try:
            os.makedirs(os.path.dirname(pid_file), exist_ok=True)
            with open(pid_file, 'w') as f:
                f.write(str(os.getpid()))
        except OSError:
            pass

        try:
            while self.running:
                # Periodic status update
                self.write_status_file()
                time.sleep(5)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()
            # Cleanup PID file
            try:
                os.remove(pid_file)
            except OSError:
                pass


def main():
    parser = argparse.ArgumentParser(
        description='Cerberus Security - Intrusion Detection & Active Defense Daemon'
    )
    parser.add_argument(
        '-c', '--config',
        help='Path to cerberus.conf',
        default=None,
    )
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='Test mode - no firewall changes',
    )
    parser.add_argument(
        '--status',
        action='store_true',
        help='Show current status and exit',
    )
    args = parser.parse_args()

    if args.status:
        status_file = "/var/run/cerberus/status.json"
        if os.path.exists(status_file):
            with open(status_file, 'r') as f:
                print(json.dumps(json.load(f), indent=2))
        else:
            print("Cerberus daemon is not running")
        return

    daemon = CerberusDaemon(
        config_path=args.config,
        dry_run=args.dry_run,
    )

    # Handle signals
    def signal_handler(signum, frame):
        daemon.running = False

    signal.signal(signal.SIGTERM, signal_handler)
    signal.signal(signal.SIGINT, signal_handler)

    daemon.run_forever()


if __name__ == '__main__':
    main()
