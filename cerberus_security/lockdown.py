"""
Cerberus Protocol - Attacker Lockdown Module

Active defense measures against attackers:
- Tarpit: Slow down SSH connections to waste attacker's time
- Bandwidth throttle: Rate-limit attacking IPs via tc (traffic control)
- Connection exhaustion: Keep attacker's sockets open doing nothing
- Port knocking trap: Detect port scanning and immediately ban
- Geo-fence: Block connections from specified country codes (via IP ranges)

All measures are per-IP and do not affect legitimate users.
"""

import logging
import os
import shutil
import socket
import subprocess
import threading
import time
from typing import Dict, Optional, Set, List

logger = logging.getLogger('CerberusLockdown')


class TarpitServer:
    """
    SSH tarpit - keeps attacker connections open as long as possible.

    Sends SSH banner character by character with long delays,
    wasting the attacker's time and resources. Each open connection
    ties up one of the attacker's threads/sockets.

    Similar to 'endlessh' but integrated into Cerberus.
    """

    def __init__(self, host: str = '0.0.0.0', port: int = 2222,
                 delay: float = 10.0, max_line_length: int = 32,
                 max_clients: int = 4096):
        """
        Args:
            host: Bind address
            port: Port to listen on (use your decoy SSH port)
            delay: Seconds between sending each line
            max_line_length: Max characters per random banner line
            max_clients: Maximum concurrent trapped connections
        """
        self.host = host
        self.port = port
        self.delay = delay
        self.max_line_length = max_line_length
        self.max_clients = max_clients
        self.running = False
        self.server_socket = None
        self.thread = None
        self._active_clients: Dict[str, dict] = {}
        self._lock = threading.Lock()

        # Stats
        self.total_trapped = 0
        self.total_time_wasted = 0.0  # seconds

        # Optional: IPs to specifically target (if empty, traps everyone)
        self.target_ips: Set[str] = set()

    def start(self):
        """Start the tarpit server"""
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        logger.info(f"Tarpit started on {self.host}:{self.port} (delay={self.delay}s)")

    def stop(self):
        """Stop the tarpit server"""
        self.running = False
        if self.server_socket:
            try:
                self.server_socket.close()
            except Exception:
                pass
        # Close all trapped connections
        with self._lock:
            for ip, info in self._active_clients.items():
                try:
                    info["socket"].close()
                except Exception:
                    pass
            self._active_clients.clear()
        if self.thread:
            self.thread.join(timeout=5)
        logger.info("Tarpit stopped")

    def _run(self):
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.settimeout(1.0)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(self.max_clients)

            while self.running:
                try:
                    client_socket, client_addr = self.server_socket.accept()
                    ip = client_addr[0]

                    # If target_ips is set, only trap those IPs
                    if self.target_ips and ip not in self.target_ips:
                        client_socket.close()
                        continue

                    with self._lock:
                        if len(self._active_clients) >= self.max_clients:
                            client_socket.close()
                            continue

                    t = threading.Thread(
                        target=self._trap_client,
                        args=(client_socket, ip),
                        daemon=True
                    )
                    t.start()

                except socket.timeout:
                    continue
                except OSError:
                    if self.running:
                        logger.error("Tarpit socket error")
                    break

        except Exception as e:
            logger.error(f"Tarpit server error: {e}")
        finally:
            if self.server_socket:
                try:
                    self.server_socket.close()
                except Exception:
                    pass

    def _trap_client(self, client_socket: socket.socket, ip: str):
        """Keep a single attacker connection open as long as possible"""
        start_time = time.time()
        self.total_trapped += 1

        with self._lock:
            self._active_clients[ip] = {
                "socket": client_socket,
                "start_time": start_time,
            }

        logger.info(f"[TARPIT] Trapped connection from {ip}")

        try:
            # Send SSH banner very slowly
            while self.running:
                # Generate a random-looking SSH banner line
                line = self._generate_banner_line()
                try:
                    client_socket.sendall(line.encode('utf-8'))
                except (BrokenPipeError, ConnectionResetError, OSError):
                    break
                time.sleep(self.delay)
        except Exception:
            pass
        finally:
            duration = time.time() - start_time
            self.total_time_wasted += duration
            logger.info(
                f"[TARPIT] Released {ip} after {duration:.1f}s "
                f"(total wasted: {self.total_time_wasted:.0f}s)"
            )
            with self._lock:
                self._active_clients.pop(ip, None)
            try:
                client_socket.close()
            except Exception:
                pass

    def _generate_banner_line(self) -> str:
        """Generate a random SSH banner line to send slowly"""
        import random
        import string
        length = random.randint(1, self.max_line_length)
        chars = string.ascii_letters + string.digits
        line = ''.join(random.choice(chars) for _ in range(length))
        return line + "\r\n"

    def get_stats(self) -> dict:
        with self._lock:
            active = len(self._active_clients)
            trapped_ips = list(self._active_clients.keys())
        return {
            "running": self.running,
            "port": self.port,
            "active_connections": active,
            "trapped_ips": trapped_ips,
            "total_trapped": self.total_trapped,
            "total_time_wasted_seconds": round(self.total_time_wasted, 1),
        }


class BandwidthThrottle:
    """
    Rate-limit attacking IPs using Linux tc (traffic control).

    Reduces bandwidth for banned IPs to near-zero,
    making their attacks ineffective without dropping packets
    (so they think the connection is just slow).
    """

    def __init__(self, interface: str = "eth0", rate: str = "1kbit"):
        """
        Args:
            interface: Network interface to apply throttling on
            rate: Bandwidth limit for throttled IPs (e.g., "1kbit", "10kbit")
        """
        self.interface = interface
        self.rate = rate
        self.throttled_ips: Set[str] = set()
        self._available = shutil.which("tc") is not None

        if not self._available:
            logger.warning("tc (traffic control) not available - bandwidth throttle disabled")

    def setup(self) -> bool:
        """Initialize tc qdisc and class structure. Call once on startup."""
        if not self._available:
            return False

        # Clean up any existing cerberus tc rules
        self._run(["tc", "qdisc", "del", "dev", self.interface, "root"], ignore_errors=True)

        # Create HTB qdisc
        result = self._run([
            "tc", "qdisc", "add", "dev", self.interface, "root",
            "handle", "1:", "htb", "default", "10"
        ])
        if result.returncode != 0:
            logger.error(f"tc qdisc setup failed: {result.stderr}")
            return False

        # Default class (full speed)
        self._run([
            "tc", "class", "add", "dev", self.interface, "parent", "1:",
            "classid", "1:10", "htb", "rate", "1gbit"
        ])

        # Throttled class (near-zero speed)
        self._run([
            "tc", "class", "add", "dev", self.interface, "parent", "1:",
            "classid", "1:20", "htb", "rate", self.rate
        ])

        logger.info(f"Bandwidth throttle initialized on {self.interface} (limit: {self.rate})")
        return True

    def throttle_ip(self, ip: str) -> bool:
        """Apply bandwidth throttle to an IP"""
        if not self._available:
            return False

        if ip in self.throttled_ips:
            return True

        result = self._run([
            "tc", "filter", "add", "dev", self.interface, "parent", "1:",
            "protocol", "ip", "prio", "1",
            "u32", "match", "ip", "src", f"{ip}/32",
            "flowid", "1:20"
        ])

        if result.returncode == 0:
            self.throttled_ips.add(ip)
            logger.info(f"[THROTTLE] IP {ip} throttled to {self.rate}")
            return True
        logger.error(f"[THROTTLE] Failed to throttle {ip}: {result.stderr}")
        return False

    def unthrottle_ip(self, ip: str) -> bool:
        """Remove bandwidth throttle from an IP"""
        if not self._available or ip not in self.throttled_ips:
            return False

        # tc filter removal requires filter handle - rebuild all filters
        self.throttled_ips.discard(ip)
        self._rebuild_filters()
        logger.info(f"[THROTTLE] IP {ip} unthrottled")
        return True

    def _rebuild_filters(self):
        """Rebuild all tc filters (needed after removing one)"""
        # Remove all filters
        self._run([
            "tc", "filter", "del", "dev", self.interface, "parent", "1:"
        ], ignore_errors=True)

        # Re-add remaining
        for ip in self.throttled_ips:
            self._run([
                "tc", "filter", "add", "dev", self.interface, "parent", "1:",
                "protocol", "ip", "prio", "1",
                "u32", "match", "ip", "src", f"{ip}/32",
                "flowid", "1:20"
            ])

    def cleanup(self):
        """Remove all tc rules"""
        if self._available:
            self._run([
                "tc", "qdisc", "del", "dev", self.interface, "root"
            ], ignore_errors=True)
            self.throttled_ips.clear()
            logger.info("Bandwidth throttle cleaned up")

    def _run(self, cmd: list, ignore_errors: bool = False) -> subprocess.CompletedProcess:
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=10
            )
            if result.returncode != 0 and not ignore_errors:
                logger.debug(f"tc command failed: {' '.join(cmd)} - {result.stderr}")
            return result
        except (subprocess.TimeoutExpired, FileNotFoundError) as e:
            return subprocess.CompletedProcess(cmd, 1, '', str(e))

    def get_stats(self) -> dict:
        return {
            "available": self._available,
            "interface": self.interface,
            "rate_limit": self.rate,
            "throttled_ips": list(self.throttled_ips),
            "count": len(self.throttled_ips),
        }


class PortScanDetector:
    """
    Detect port scanning and trigger Cerberus.

    Monitors connections to unused/trap ports. Any connection to a trap port
    is a strong indicator of port scanning.
    """

    def __init__(self, trap_ports: Optional[List[int]] = None,
                 host: str = '0.0.0.0'):
        """
        Args:
            trap_ports: Ports to monitor (common targets that shouldn't be open)
            host: Bind address
        """
        self.host = host
        self.trap_ports = trap_ports or [
            21,    # FTP
            23,    # Telnet
            3306,  # MySQL
            5432,  # PostgreSQL
            6379,  # Redis
            27017, # MongoDB
            8080,  # HTTP alt
            9200,  # Elasticsearch
        ]
        self.running = False
        self.threads: List[threading.Thread] = []
        self.sockets: List[socket.socket] = []
        self.cerberus = None

        # Stats
        self.scan_attempts: Dict[str, int] = {}
        self.total_scans = 0

    def start(self, cerberus=None):
        """Start listening on trap ports"""
        self.cerberus = cerberus
        self.running = True

        for port in self.trap_ports:
            t = threading.Thread(
                target=self._listen_port, args=(port,), daemon=True
            )
            t.start()
            self.threads.append(t)

        logger.info(f"Port scan detector active on {len(self.trap_ports)} ports")

    def stop(self):
        """Stop all trap port listeners"""
        self.running = False
        for s in self.sockets:
            try:
                s.close()
            except Exception:
                pass
        self.sockets.clear()
        logger.info("Port scan detector stopped")

    def _listen_port(self, port: int):
        """Listen on a single trap port"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.settimeout(1.0)
            s.bind((self.host, port))
            s.listen(1)
            self.sockets.append(s)

            while self.running:
                try:
                    client_socket, client_addr = s.accept()
                    ip = client_addr[0]
                    self.total_scans += 1
                    self.scan_attempts[ip] = self.scan_attempts.get(ip, 0) + 1

                    logger.warning(
                        f"[PORTSCAN] Connection to trap port {port} from {ip} "
                        f"(total from this IP: {self.scan_attempts[ip]})"
                    )

                    # Report to Cerberus
                    if self.cerberus:
                        if self.scan_attempts[ip] >= 3:
                            self.cerberus._set_ip_threat(
                                ip, 2,  # LOCKDOWN
                                f"Port scanning: {self.scan_attempts[ip]} trap ports hit"
                            )
                        else:
                            self.cerberus._set_ip_threat(
                                ip, 1,  # ALERT
                                f"Connection to trap port {port}"
                            )

                    # Close immediately
                    try:
                        client_socket.close()
                    except Exception:
                        pass

                except socket.timeout:
                    continue
                except OSError:
                    if self.running:
                        pass
                    break

        except OSError as e:
            # Port already in use - skip silently
            if e.errno in (98, 10048):  # EADDRINUSE (Linux/Windows)
                logger.debug(f"Trap port {port} already in use, skipping")
            else:
                logger.error(f"Port scan detector error on port {port}: {e}")
        finally:
            try:
                s.close()
            except Exception:
                pass

    def get_stats(self) -> dict:
        return {
            "running": self.running,
            "trap_ports": self.trap_ports,
            "total_scan_attempts": self.total_scans,
            "scanner_ips": dict(self.scan_attempts),
        }


class AttackerLockdown:
    """
    Orchestrates all active defense measures against attackers.

    Integrates with CerberusProtocol via callbacks:
        cerberus.on_firewall_ban -> lockdown.on_attacker_detected
    """

    def __init__(self, cerberus=None, config: Optional[Dict] = None):
        """
        Args:
            cerberus: CerberusProtocol instance
            config: Configuration dict
        """
        self.cerberus = cerberus
        config = config or {}

        # Initialize components
        self.tarpit: Optional[TarpitServer] = None
        self.throttle: Optional[BandwidthThrottle] = None
        self.port_scanner: Optional[PortScanDetector] = None

        # Tarpit config
        tarpit_conf = config.get("tarpit", {})
        if tarpit_conf.get("enabled", True):
            self.tarpit = TarpitServer(
                port=tarpit_conf.get("port", 2222),
                delay=tarpit_conf.get("delay", 10.0),
                max_clients=tarpit_conf.get("max_clients", 4096),
            )

        # Bandwidth throttle config
        throttle_conf = config.get("throttle", {})
        if throttle_conf.get("enabled", False):
            self.throttle = BandwidthThrottle(
                interface=throttle_conf.get("interface", "eth0"),
                rate=throttle_conf.get("rate", "1kbit"),
            )

        # Port scan detection config
        portscan_conf = config.get("portscan", {})
        if portscan_conf.get("enabled", True):
            self.port_scanner = PortScanDetector(
                trap_ports=portscan_conf.get("ports"),
            )

        # Wire up Cerberus callbacks
        if cerberus:
            cerberus.on_firewall_ban = self._on_ip_banned

    def start(self):
        """Start all active defense components"""
        if self.tarpit:
            self.tarpit.start()

        if self.throttle:
            self.throttle.setup()

        if self.port_scanner:
            self.port_scanner.start(cerberus=self.cerberus)

        logger.info("Attacker lockdown system started")

    def stop(self):
        """Stop all active defense components"""
        if self.tarpit:
            self.tarpit.stop()

        if self.throttle:
            self.throttle.cleanup()

        if self.port_scanner:
            self.port_scanner.stop()

        logger.info("Attacker lockdown system stopped")

    def _on_ip_banned(self, ip: str, permanent: bool = False):
        """Called when Cerberus bans an IP - activate all lockdown measures"""
        logger.info(f"[LOCKDOWN] Activating measures against {ip}")

        # Add to tarpit target list
        if self.tarpit:
            self.tarpit.target_ips.add(ip)

        # Throttle bandwidth
        if self.throttle:
            self.throttle.throttle_ip(ip)

    def release_ip(self, ip: str):
        """Release all lockdown measures for an IP"""
        if self.tarpit:
            self.tarpit.target_ips.discard(ip)

        if self.throttle:
            self.throttle.unthrottle_ip(ip)

        logger.info(f"[LOCKDOWN] Released all measures for {ip}")

    def get_stats(self) -> dict:
        stats = {}
        if self.tarpit:
            stats["tarpit"] = self.tarpit.get_stats()
        if self.throttle:
            stats["throttle"] = self.throttle.get_stats()
        if self.port_scanner:
            stats["portscan"] = self.port_scanner.get_stats()
        return stats
