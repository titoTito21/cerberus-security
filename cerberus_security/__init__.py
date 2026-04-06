"""
Cerberus Security - Intrusion Detection & Active Defense System

A standalone, zero-dependency security system for SSH, HTTP, FTP, and WebDAV servers.
Protects against brute force, DDoS, botnets, path scanning, message floods,
XXE attacks, and provides active defense measures (tarpit, throttle, PoW challenges).

Quick start (SSH server):
    from cerberus_security import CerberusProtocol, AuthLogMonitor, HoneypotServer

    cerberus = CerberusProtocol(log_dir='/var/log/cerberus')
    monitor = AuthLogMonitor(cerberus)
    honeypot = HoneypotServer(cerberus=cerberus, port=2222)

    monitor.start()
    honeypot.start()

Quick start (HTTP server):
    from cerberus_security import CerberusProtocol, HTTPShield

    cerberus = CerberusProtocol()
    shield = HTTPShield(cerberus)

    # As WSGI middleware (Flask, Django):
    app = shield.wsgi_middleware(flask_app)

    # As ASGI middleware (FastAPI, Starlette):
    app = shield.asgi_middleware(fastapi_app)

Full active defense:
    from cerberus_security import CerberusProtocol, AttackerLockdown, ProofOfWork

    cerberus = CerberusProtocol()
    lockdown = AttackerLockdown(cerberus)
    pow_engine = ProofOfWork()

    lockdown.start()  # Tarpit + throttle + port scan detection
"""

from cerberus_security.core import (
    CerberusProtocol,
    THREAT_NORMAL,
    THREAT_ALERT,
    THREAT_LOCKDOWN,
    THREAT_CERBERUS,
    THREAT_NAMES,
)
from cerberus_security.honeypot import HoneypotServer, HoneypotSession, HoneypotConfig
from cerberus_security.auth_monitor import AuthLogMonitor
from cerberus_security.firewall import (
    detect_firewall,
    FirewallBackend,
    IptablesBackend,
    NftablesBackend,
    UfwBackend,
)
from cerberus_security.lockdown import (
    AttackerLockdown,
    TarpitServer,
    BandwidthThrottle,
    PortScanDetector,
)
from cerberus_security.http_shield import HTTPShield
from cerberus_security.ftp_shield import FTPShield, WebDAVShield
from cerberus_security.challenges import ProofOfWork, solve_challenge
from cerberus_security.config import load_config

__version__ = "1.0.0"
__author__ = "Titosoft"
__all__ = [
    # Core
    "CerberusProtocol",
    "THREAT_NORMAL",
    "THREAT_ALERT",
    "THREAT_LOCKDOWN",
    "THREAT_CERBERUS",
    "THREAT_NAMES",
    # Config
    "load_config",
    # SSH
    "HoneypotServer",
    "HoneypotSession",
    "HoneypotConfig",
    "AuthLogMonitor",
    # Firewall
    "detect_firewall",
    "FirewallBackend",
    "IptablesBackend",
    "NftablesBackend",
    "UfwBackend",
    # Active Defense
    "AttackerLockdown",
    "TarpitServer",
    "BandwidthThrottle",
    "PortScanDetector",
    # HTTP
    "HTTPShield",
    # FTP / WebDAV
    "FTPShield",
    "WebDAVShield",
    # Challenges
    "ProofOfWork",
    "solve_challenge",
]
