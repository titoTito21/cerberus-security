# Cerberus Security

Intrusion Detection & Active Defense System for Linux servers.

Zero-dependency Python library + standalone daemon that protects SSH, HTTP, FTP, and WebDAV servers against brute force attacks, DDoS, botnets, path scanning, and more.

## Features

**Detection:**
- SSH brute force detection (auth.log monitoring)
- DDoS / connection flood detection (per-IP and distributed)
- HTTP path scanning, bot fingerprinting, slowloris detection
- FTP brute force, data exfiltration, directory traversal
- WebDAV XXE attacks, LOCK flooding, mass DELETE
- Message flood detection (WebSocket, TCP)
- Port scanning detection (trap ports)

**Active Defense:**
- SSH honeypot (fake server that traps attackers)
- Tarpit (wastes attacker's time with slow responses)
- Bandwidth throttle (rate-limit attacking IPs via tc)
- Proof-of-Work challenges (CPU-expensive puzzles for suspicious IPs)
- Firewall integration (iptables / nftables / ufw)

**Operations:**
- Per-IP threat levels (NORMAL / ALERT / LOCKDOWN / CERBERUS)
- IP whitelist and permanent ban list
- Webhook (Slack/Discord) and email notifications
- CLI management tool (`cerberus-ctl`)
- Systemd service integration
- Log rotation

## Quick Install

```bash
# One-line install on any Linux server
curl -sSL https://raw.githubusercontent.com/titosoft/cerberus-security/main/scripts/install.sh | sudo bash

# Then configure and start
sudo nano /etc/cerberus/cerberus.conf
sudo systemctl start cerberus-daemon
sudo systemctl enable cerberus-daemon
```

## Python Library Usage

```bash
pip install cerberus-security
```

### SSH Server Protection

```python
from cerberus_security import CerberusProtocol, AuthLogMonitor, HoneypotServer

cerberus = CerberusProtocol(log_dir='/var/log/cerberus')
monitor = AuthLogMonitor(cerberus)
honeypot = HoneypotServer(cerberus=cerberus, port=2222)

monitor.start()
honeypot.start()
```

### HTTP Server Protection (Flask/Django)

```python
from cerberus_security import CerberusProtocol, HTTPShield

cerberus = CerberusProtocol()
shield = HTTPShield(cerberus)

# WSGI middleware (Flask, Django)
app = shield.wsgi_middleware(flask_app)
```

### HTTP Server Protection (FastAPI/Starlette)

```python
from cerberus_security import CerberusProtocol, HTTPShield

cerberus = CerberusProtocol()
shield = HTTPShield(cerberus)

# ASGI middleware
app = shield.asgi_middleware(fastapi_app)
```

### FTP Server Protection

```python
from cerberus_security import CerberusProtocol, FTPShield

cerberus = CerberusProtocol()
ftp_shield = FTPShield(cerberus, config={'log_path': '/var/log/vsftpd.log'})
ftp_shield.start()
```

### Active Defense

```python
from cerberus_security import CerberusProtocol, AttackerLockdown, ProofOfWork

cerberus = CerberusProtocol()
lockdown = AttackerLockdown(cerberus, config={
    'tarpit': {'enabled': True, 'delay': 10.0},
    'throttle': {'enabled': True, 'interface': 'eth0', 'rate': '1kbit'},
    'portscan': {'enabled': True},
})
lockdown.start()

# Proof-of-Work for suspicious IPs
pow_engine = ProofOfWork()
challenge = pow_engine.issue_challenge(suspicious_ip, threat_level=2)
# Send challenge to client, verify solution
valid, token = pow_engine.verify_solution(challenge_id, solution, ip)
```

## CLI Management

```bash
cerberus-ctl status              # Show daemon status
cerberus-ctl threats             # Show active threats
cerberus-ctl ban 1.2.3.4         # Ban an IP
cerberus-ctl ban --permanent 1.2.3.4  # Permanent ban
cerberus-ctl unban 1.2.3.4       # Unban
cerberus-ctl whitelist 10.0.0.1  # Add to whitelist
cerberus-ctl logs -n 100         # Show intrusion logs
cerberus-ctl test                # Run self-test
```

## Threat Levels

| Level | Name | Action |
|-------|------|--------|
| 0 | NORMAL | No threats detected |
| 1 | ALERT | Suspicious activity - log only |
| 2 | LOCKDOWN | Attacker IP banned (firewall + in-memory) |
| 3 | CERBERUS | Maximum threat - permaban + active defense |

All threat levels are **per-IP** by default. One attacker never affects other users.
Global lockdown only activates for distributed DDoS or manual admin action.

## Architecture

```
cerberus_security/
    core.py          # Core IDS engine (threat levels, detection)
    auth_monitor.py  # SSH auth.log monitoring
    honeypot.py      # Fake SSH server (trap)
    firewall.py      # iptables/nftables/ufw integration
    lockdown.py      # Tarpit, bandwidth throttle, port scan detection
    http_shield.py   # HTTP protection (WSGI/ASGI middleware)
    ftp_shield.py    # FTP and WebDAV protection
    challenges.py    # Proof-of-Work system
    notifications.py # Webhook and email alerts
    config.py        # Configuration parser
```

## Requirements

- Python 3.8+
- Linux (for firewall integration, auth.log monitoring)
- Zero external Python dependencies (stdlib only)
- Root access (for firewall rules and low port binding)

## License

MIT
