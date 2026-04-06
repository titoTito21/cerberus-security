"""
Cerberus Protocol - Firewall Integration

Manages IP banning via iptables, nftables, or ufw.
Auto-detects available firewall backend on the system.
"""

import logging
import os
import shutil
import subprocess
from typing import Optional, Set

logger = logging.getLogger('CerberusFirewall')


class FirewallBackend:
    """Base class for firewall backends"""

    name = "none"

    def ban_ip(self, ip: str, permanent: bool = False) -> bool:
        raise NotImplementedError

    def unban_ip(self, ip: str) -> bool:
        raise NotImplementedError

    def is_banned(self, ip: str) -> bool:
        raise NotImplementedError

    def list_banned(self) -> Set[str]:
        raise NotImplementedError

    def _run(self, cmd: list, check: bool = False) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(
                cmd, capture_output=True, text=True, timeout=10, check=check
            )
        except subprocess.TimeoutExpired:
            logger.error(f"Firewall command timed out: {' '.join(cmd)}")
            return subprocess.CompletedProcess(cmd, 1, '', 'timeout')
        except subprocess.CalledProcessError as e:
            logger.error(f"Firewall command failed: {e}")
            return subprocess.CompletedProcess(cmd, e.returncode, e.stdout, e.stderr)
        except FileNotFoundError:
            logger.error(f"Firewall command not found: {cmd[0]}")
            return subprocess.CompletedProcess(cmd, 127, '', 'command not found')


class IptablesBackend(FirewallBackend):
    """iptables firewall backend"""

    name = "iptables"
    chain = "CERBERUS"

    def __init__(self):
        # Ensure CERBERUS chain exists
        result = self._run(["iptables", "-N", self.chain])
        if result.returncode == 0:
            # Chain created, add jump rule
            self._run(["iptables", "-I", "INPUT", "1", "-j", self.chain])
            logger.info(f"Created iptables chain: {self.chain}")

    def ban_ip(self, ip: str, permanent: bool = False) -> bool:
        # Check if already banned
        if self.is_banned(ip):
            return True
        result = self._run([
            "iptables", "-A", self.chain, "-s", ip, "-j", "DROP",
            "-m", "comment", "--comment",
            f"cerberus:{'perm' if permanent else 'temp'}"
        ])
        if result.returncode == 0:
            logger.info(f"[FIREWALL] Banned IP: {ip} (permanent={permanent})")
            if permanent:
                self._save_persistent(ip)
            return True
        logger.error(f"[FIREWALL] Failed to ban {ip}: {result.stderr}")
        return False

    def unban_ip(self, ip: str) -> bool:
        result = self._run([
            "iptables", "-D", self.chain, "-s", ip, "-j", "DROP"
        ])
        if result.returncode == 0:
            logger.info(f"[FIREWALL] Unbanned IP: {ip}")
            self._remove_persistent(ip)
            return True
        return False

    def is_banned(self, ip: str) -> bool:
        result = self._run(["iptables", "-L", self.chain, "-n"])
        return ip in result.stdout

    def list_banned(self) -> Set[str]:
        result = self._run(["iptables", "-L", self.chain, "-n"])
        banned = set()
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "DROP":
                banned.add(parts[3])
        return banned

    def _save_persistent(self, ip: str):
        """Save permanent ban to file for restoration after reboot"""
        ban_file = "/etc/cerberus/permanent_bans.txt"
        os.makedirs(os.path.dirname(ban_file), exist_ok=True)
        try:
            existing = set()
            if os.path.exists(ban_file):
                with open(ban_file, 'r') as f:
                    existing = {line.strip() for line in f if line.strip()}
            existing.add(ip)
            with open(ban_file, 'w') as f:
                f.write('\n'.join(sorted(existing)) + '\n')
        except OSError as e:
            logger.error(f"Cannot save persistent ban: {e}")

    def _remove_persistent(self, ip: str):
        ban_file = "/etc/cerberus/permanent_bans.txt"
        if not os.path.exists(ban_file):
            return
        try:
            with open(ban_file, 'r') as f:
                existing = {line.strip() for line in f if line.strip()}
            existing.discard(ip)
            with open(ban_file, 'w') as f:
                f.write('\n'.join(sorted(existing)) + '\n')
        except OSError as e:
            logger.error(f"Cannot update persistent bans: {e}")

    def restore_persistent_bans(self):
        """Restore permanent bans from file (called on startup)"""
        ban_file = "/etc/cerberus/permanent_bans.txt"
        if not os.path.exists(ban_file):
            return
        try:
            with open(ban_file, 'r') as f:
                for line in f:
                    ip = line.strip()
                    if ip:
                        self.ban_ip(ip, permanent=True)
            logger.info("Restored persistent bans from file")
        except OSError as e:
            logger.error(f"Cannot restore persistent bans: {e}")


class NftablesBackend(FirewallBackend):
    """nftables firewall backend"""

    name = "nftables"
    table = "cerberus"
    set_name = "banned_ips"

    def __init__(self):
        # Create table and set
        setup_cmds = [
            f"add table inet {self.table}",
            f"add set inet {self.table} {self.set_name} {{ type ipv4_addr; }}",
            f"add chain inet {self.table} input {{ type filter hook input priority -1; policy accept; }}",
            f"add rule inet {self.table} input ip saddr @{self.set_name} drop",
        ]
        for cmd in setup_cmds:
            self._run(["nft", cmd])
        logger.info("nftables cerberus table initialized")

    def ban_ip(self, ip: str, permanent: bool = False) -> bool:
        result = self._run([
            "nft", f"add element inet {self.table} {self.set_name} {{ {ip} }}"
        ])
        if result.returncode == 0:
            logger.info(f"[FIREWALL] Banned IP: {ip}")
            if permanent:
                self._save_persistent(ip)
            return True
        logger.error(f"[FIREWALL] Failed to ban {ip}: {result.stderr}")
        return False

    def unban_ip(self, ip: str) -> bool:
        result = self._run([
            "nft", f"delete element inet {self.table} {self.set_name} {{ {ip} }}"
        ])
        if result.returncode == 0:
            logger.info(f"[FIREWALL] Unbanned IP: {ip}")
            self._remove_persistent(ip)
            return True
        return False

    def is_banned(self, ip: str) -> bool:
        result = self._run([
            "nft", f"list set inet {self.table} {self.set_name}"
        ])
        return ip in result.stdout

    def list_banned(self) -> Set[str]:
        result = self._run([
            "nft", f"list set inet {self.table} {self.set_name}"
        ])
        banned = set()
        # Parse nft output for IPs
        import re
        for match in re.finditer(r'(\d+\.\d+\.\d+\.\d+)', result.stdout):
            banned.add(match.group(1))
        return banned

    def _save_persistent(self, ip: str):
        IptablesBackend._save_persistent(self, ip)

    def _remove_persistent(self, ip: str):
        IptablesBackend._remove_persistent(self, ip)

    def restore_persistent_bans(self):
        IptablesBackend.restore_persistent_bans(self)


class UfwBackend(FirewallBackend):
    """UFW (Uncomplicated Firewall) backend"""

    name = "ufw"

    def ban_ip(self, ip: str, permanent: bool = False) -> bool:
        result = self._run(["ufw", "deny", "from", ip, "to", "any"])
        if result.returncode == 0:
            logger.info(f"[FIREWALL] Banned IP via UFW: {ip}")
            return True
        logger.error(f"[FIREWALL] UFW ban failed for {ip}: {result.stderr}")
        return False

    def unban_ip(self, ip: str) -> bool:
        result = self._run(["ufw", "delete", "deny", "from", ip, "to", "any"])
        if result.returncode == 0:
            logger.info(f"[FIREWALL] Unbanned IP via UFW: {ip}")
            return True
        return False

    def is_banned(self, ip: str) -> bool:
        result = self._run(["ufw", "status"])
        return ip in result.stdout

    def list_banned(self) -> Set[str]:
        result = self._run(["ufw", "status"])
        banned = set()
        import re
        for line in result.stdout.splitlines():
            if "DENY" in line:
                match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                if match:
                    banned.add(match.group(1))
        return banned


def detect_firewall() -> Optional[FirewallBackend]:
    """Auto-detect and initialize the best available firewall backend"""

    # Prefer nftables (modern)
    if shutil.which("nft"):
        try:
            backend = NftablesBackend()
            logger.info("Using nftables firewall backend")
            return backend
        except Exception as e:
            logger.warning(f"nftables init failed: {e}")

    # Try UFW (user-friendly)
    if shutil.which("ufw"):
        result = subprocess.run(
            ["ufw", "status"], capture_output=True, text=True, timeout=5
        )
        if "Status: active" in result.stdout:
            logger.info("Using UFW firewall backend")
            return UfwBackend()

    # Fallback to iptables
    if shutil.which("iptables"):
        try:
            backend = IptablesBackend()
            logger.info("Using iptables firewall backend")
            return backend
        except Exception as e:
            logger.warning(f"iptables init failed: {e}")

    logger.warning("No firewall backend available - IP bans will be in-memory only")
    return None
