"""
Cerberus Security - Configuration Parser

Reads cerberus.conf and builds config dicts for all modules.
"""

import configparser
import logging
import os
from typing import Dict, List, Optional

logger = logging.getLogger('CerberusConfig')

DEFAULT_CONFIG_PATHS = [
    '/etc/cerberus/cerberus.conf',
    os.path.expanduser('~/.cerberus/cerberus.conf'),
    './cerberus.conf',
]


def load_config(path: Optional[str] = None) -> Dict:
    """
    Load and parse cerberus.conf.

    Args:
        path: Explicit path to config file. If None, searches default locations.

    Returns:
        Parsed configuration dict organized by module.
    """
    config_path = path
    if not config_path:
        for p in DEFAULT_CONFIG_PATHS:
            if os.path.exists(p):
                config_path = p
                break

    if not config_path or not os.path.exists(config_path):
        logger.warning("No config file found, using defaults")
        return _defaults()

    parser = configparser.ConfigParser()
    parser.read(config_path, encoding='utf-8')
    logger.info(f"Loaded config from {config_path}")

    return _parse(parser)


def _parse(parser: configparser.ConfigParser) -> Dict:
    """Parse configparser into structured dict"""
    config = _defaults()

    # [general]
    if parser.has_section('general'):
        s = parser['general']
        config['log_dir'] = s.get('log_dir', config['log_dir'])
        config['whitelist'] = _parse_list(s.get('whitelist', ''))
        config['lockdown_auto_release_seconds'] = s.getint(
            'lockdown_auto_release', 300
        )
        config['alert_cooldown_seconds'] = s.getint('alert_cooldown', 120)

    # [brute_force]
    if parser.has_section('brute_force'):
        s = parser['brute_force']
        config['thresholds']['max_failed_logins'] = s.getint('alert_threshold', 8)
        config['thresholds']['lockdown_failed_logins'] = s.getint('lockdown_threshold', 15)
        config['thresholds']['cerberus_failed_logins'] = s.getint('cerberus_threshold', 30)
        config['thresholds']['failed_login_window'] = s.getint('window', 120)

    # [ddos]
    if parser.has_section('ddos'):
        s = parser['ddos']
        config['thresholds']['max_connections_per_ip'] = s.getint('alert_connections', 50)
        config['thresholds']['ddos_connections_per_ip'] = s.getint('lockdown_connections', 100)
        config['thresholds']['cerberus_connections'] = s.getint('cerberus_connections', 200)
        config['thresholds']['ddos_total_connections'] = s.getint('distributed_threshold', 500)
        config['thresholds']['connection_window'] = s.getint('window', 10)

    # [message_flood]
    if parser.has_section('message_flood'):
        s = parser['message_flood']
        config['thresholds']['max_messages_per_second'] = s.getint('alert_rate', 100)
        config['thresholds']['message_window'] = s.getint('window', 5)

    # [honeypot]
    if parser.has_section('honeypot'):
        s = parser['honeypot']
        config['honeypot'] = {
            'enabled': s.getboolean('enabled', True),
            'port': s.getint('port', 2222),
            'host': s.get('host', '0.0.0.0'),
            'hostname': s.get('hostname', 'prod-server-01'),
            'os_name': s.get('os_name', 'Ubuntu 22.04.3 LTS'),
        }

    # [auth_monitor]
    if parser.has_section('auth_monitor'):
        s = parser['auth_monitor']
        config['auth_monitor'] = {
            'enabled': s.getboolean('enabled', True),
            'log_path': s.get('log_path', '/var/log/auth.log'),
            'poll_interval': s.getfloat('poll_interval', 1.0),
        }

    # [firewall]
    if parser.has_section('firewall'):
        s = parser['firewall']
        config['firewall'] = {
            'backend': s.get('backend', 'auto'),
            'persistent_bans_file': s.get(
                'persistent_bans_file', '/etc/cerberus/permanent_bans.txt'
            ),
        }

    # [tarpit]
    if parser.has_section('tarpit'):
        s = parser['tarpit']
        config['tarpit'] = {
            'enabled': s.getboolean('enabled', True),
            'delay': s.getfloat('delay', 10.0),
            'max_clients': s.getint('max_clients', 4096),
            'port': s.getint('port', 0),
        }

    # [throttle]
    if parser.has_section('throttle'):
        s = parser['throttle']
        config['throttle'] = {
            'enabled': s.getboolean('enabled', False),
            'interface': s.get('interface', 'eth0'),
            'rate': s.get('rate', '1kbit'),
        }

    # [portscan]
    if parser.has_section('portscan'):
        s = parser['portscan']
        config['portscan'] = {
            'enabled': s.getboolean('enabled', True),
            'ports': _parse_int_list(s.get('ports', '')),
        }

    # [http]
    if parser.has_section('http'):
        s = parser['http']
        config['http'] = {
            'enabled': s.getboolean('enabled', False),
            'max_requests_per_second': s.getint('max_requests_per_second', 50),
            'burst_threshold': s.getint('burst_threshold', 200),
            'rate_window': s.getint('rate_window', 10),
            'path_probe_threshold': s.getint('path_probe_threshold', 5),
            'max_body_size': s.getint('max_body_size', 10 * 1024 * 1024),
            'bot_score_threshold': s.getint('bot_score_threshold', 70),
            'max_errors_per_minute': s.getint('max_errors_per_minute', 30),
            'slowloris_threshold': s.getint('slowloris_threshold', 20),
            'suspicious_paths': _parse_list(s.get('extra_suspicious_paths', '')),
            'allowed_paths': _parse_list(s.get('allowed_paths', '')),
        }

    # [challenges]
    if parser.has_section('challenges'):
        s = parser['challenges']
        config['challenges'] = {
            'enabled': s.getboolean('enabled', False),
            'difficulty_normal': s.getint('difficulty_normal', 4),
            'difficulty_suspicious': s.getint('difficulty_suspicious', 16),
            'difficulty_attacker': s.getint('difficulty_attacker', 24),
            'difficulty_botnet': s.getint('difficulty_botnet', 28),
            'token_ttl': s.getint('token_ttl', 300),
            'challenge_ttl': s.getint('challenge_ttl', 120),
        }

    # [ftp]
    if parser.has_section('ftp'):
        s = parser['ftp']
        config['ftp'] = {
            'enabled': s.getboolean('enabled', False),
            'log_path': s.get('log_path', '/var/log/vsftpd.log'),
            'poll_interval': s.getfloat('poll_interval', 1.0),
            'alert_threshold': s.getint('alert_threshold', 5),
            'lockdown_threshold': s.getint('lockdown_threshold', 10),
        }

    # [webdav]
    if parser.has_section('webdav'):
        s = parser['webdav']
        config['webdav'] = {
            'enabled': s.getboolean('enabled', False),
            'suspicious_methods': _parse_list(
                s.get('suspicious_methods', 'PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK')
            ),
            'max_depth': s.getint('max_depth', 1),
        }

    # [notifications]
    if parser.has_section('notifications'):
        s = parser['notifications']
        config['notifications'] = {
            'webhook_url': s.get('webhook_url', ''),
            'email_to': s.get('email_to', ''),
            'email_from': s.get('email_from', ''),
            'smtp_host': s.get('smtp_host', 'localhost'),
            'smtp_port': s.getint('smtp_port', 25),
            'notify_levels': _parse_list(s.get('notify_levels', 'lockdown, cerberus')),
        }

    return config


def _defaults() -> Dict:
    """Return default configuration"""
    return {
        'log_dir': '/var/log/cerberus',
        'whitelist': ['127.0.0.1', '::1'],
        'lockdown_auto_release_seconds': 300,
        'alert_cooldown_seconds': 120,
        'thresholds': {},
        'honeypot': {'enabled': True, 'port': 2222, 'host': '0.0.0.0'},
        'auth_monitor': {'enabled': True, 'log_path': '/var/log/auth.log', 'poll_interval': 1.0},
        'firewall': {'backend': 'auto'},
        'tarpit': {'enabled': True, 'delay': 10.0, 'max_clients': 4096, 'port': 0},
        'throttle': {'enabled': False, 'interface': 'eth0', 'rate': '1kbit'},
        'portscan': {'enabled': True, 'ports': None},
        'http': {'enabled': False},
        'challenges': {'enabled': False},
        'ftp': {'enabled': False},
        'webdav': {'enabled': False},
        'notifications': {},
    }


def _parse_list(value: str) -> List[str]:
    """Parse comma-separated string into list"""
    if not value:
        return []
    return [item.strip() for item in value.split(',') if item.strip()]


def _parse_int_list(value: str) -> Optional[List[int]]:
    """Parse comma-separated integers"""
    if not value:
        return None
    try:
        return [int(item.strip()) for item in value.split(',') if item.strip()]
    except ValueError:
        return None
