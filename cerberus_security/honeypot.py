"""
Cerberus Protocol - SSH Honeypot Module

Standalone fake SSH server that presents a convincing decoy environment.
All commands are logged and analyzed. Triggers Cerberus escalation on intrusion.

Runs on a decoy port (default 2222) while real SSH runs on a non-standard port.
"""

import logging
import os
import socket
import threading
import time
from datetime import datetime
from typing import Optional, Callable

logger = logging.getLogger('CerberusHoneypot')

# Fake system info (customizable via HoneypotConfig)
DEFAULT_HOSTNAME = "prod-server-01"
DEFAULT_OS = "Ubuntu 22.04.3 LTS"
DEFAULT_KERNEL = "5.15.0-91-generic"
DEFAULT_USER = "admin"

DEFAULT_MOTD = """Welcome to {os_name} (GNU/Linux {kernel} x86_64)

 * Documentation:  https://help.ubuntu.com
 * Management:     https://landscape.canonical.com
 * Support:        https://ubuntu.com/advantage

  System information as of {{date}}

  System load:  0.42              Processes:             187
  Usage of /:   34.2% of 49.09GB  Users logged in:      1
  Memory usage: 62%               IPv4 address for eth0: 10.0.0.15
  Swap usage:   3%                IPv6 address for eth0: fe80::1

Last login: {{last_login}} from {{last_ip}}
"""

# Fake filesystem
DEFAULT_FILESYSTEM = {
    "/": ["bin", "boot", "dev", "etc", "home", "lib", "media", "mnt",
          "opt", "proc", "root", "run", "sbin", "srv", "sys", "tmp",
          "usr", "var"],
    "/home": ["admin"],
    "/home/admin": [".bash_history", ".bashrc", ".profile", ".ssh", "scripts"],
    "/home/admin/.ssh": ["authorized_keys", "id_rsa", "id_rsa.pub", "known_hosts"],
    "/home/admin/scripts": ["backup.sh", "monitor.sh", "deploy.sh"],
    "/opt": [],
    "/etc": ["passwd", "shadow", "hosts", "hostname", "resolv.conf",
             "ssh", "systemd", "nginx", "ufw"],
    "/etc/ssh": ["sshd_config", "ssh_host_rsa_key", "ssh_host_rsa_key.pub"],
    "/root": [".bash_history", ".bashrc", ".profile", ".ssh"],
    "/var/log": ["syslog", "auth.log", "kern.log", "ufw.log"],
}

DEFAULT_FILES = {
    "/etc/hostname": DEFAULT_HOSTNAME,
    "/etc/hosts": (
        "127.0.0.1 localhost\n"
        f"127.0.1.1 {DEFAULT_HOSTNAME}\n"
        "10.0.0.15 prod-server-01\n"
    ),
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "sshd:x:106:65534::/run/sshd:/usr/sbin/nologin\n"
        "admin:x:1000:1000:Admin:/home/admin:/bin/bash\n"
    ),
    "/etc/shadow": "cat: /etc/shadow: Permission denied",
    "/home/admin/.bash_history": (
        "df -h\nfree -m\nhtop\nufw status\n"
    ),
    "/home/admin/.ssh/authorized_keys": (
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQ... admin@prod\n"
    ),
    "/home/admin/.ssh/id_rsa": (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "ERROR: Permission denied. Key protected by passphrase.\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
    ),
}


class HoneypotConfig:
    """Configuration for the honeypot environment"""

    def __init__(self):
        self.hostname = DEFAULT_HOSTNAME
        self.os_name = DEFAULT_OS
        self.kernel = DEFAULT_KERNEL
        self.default_user = DEFAULT_USER
        self.motd_template = DEFAULT_MOTD
        self.filesystem = dict(DEFAULT_FILESYSTEM)
        self.files = dict(DEFAULT_FILES)
        # How many login attempts before "accepting" (trapping attacker)
        self.accept_on_attempt = 3
        # Extra directories to add to fake filesystem
        self.extra_dirs: dict = {}
        # Extra files to add
        self.extra_files: dict = {}

    def add_service_decoy(self, name: str, path: str, files: list):
        """Add a fake service directory to the honeypot filesystem"""
        self.filesystem[path] = files
        # Add to parent directory listing
        parent = '/'.join(path.rstrip('/').split('/')[:-1]) or '/'
        dirname = path.rstrip('/').split('/')[-1]
        if parent in self.filesystem and dirname not in self.filesystem[parent]:
            self.filesystem[parent].append(dirname)

    def get_motd(self) -> str:
        return self.motd_template.format(
            os_name=self.os_name,
            kernel=self.kernel
        )


class HoneypotSession:
    """A single fake SSH session for one attacker"""

    def __init__(self, client_socket: socket.socket, client_ip: str,
                 config: Optional[HoneypotConfig] = None,
                 on_command: Optional[Callable] = None,
                 on_login: Optional[Callable] = None):
        self.socket = client_socket
        self.ip = client_ip
        self.config = config or HoneypotConfig()
        self.on_command = on_command
        self.on_login = on_login
        self.cwd = f"/home/{self.config.default_user}"
        self.user = self.config.default_user
        self.authenticated = False
        self.commands_executed = 0
        self.login_attempts = 0
        self.start_time = time.time()

    def send(self, text: str):
        try:
            self.socket.sendall(text.encode('utf-8'))
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def recv(self, size: int = 4096) -> str:
        try:
            data = self.socket.recv(size)
            if not data:
                return ""
            return data.decode('utf-8', errors='replace').strip()
        except (ConnectionResetError, OSError, UnicodeDecodeError):
            return ""

    def handle_session(self):
        """Main session handler - fake SSH login then shell"""
        try:
            self.send("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
            time.sleep(0.5)

            for attempt in range(self.config.accept_on_attempt):
                self.send(f"{self.config.hostname} login: ")
                username = self.recv()
                if not username:
                    return

                self.send("Password: ")
                password = self.recv()
                if not password:
                    return

                self.login_attempts += 1

                if self.on_login:
                    self.on_login(self.ip, username, password)

                if attempt < self.config.accept_on_attempt - 1:
                    self.send("Login incorrect\r\n")
                    time.sleep(1.5)
                else:
                    self.authenticated = True
                    self.user = username
                    break

            if not self.authenticated:
                self.send("Maximum login attempts exceeded.\r\n")
                return

            now = datetime.now()
            motd = self.config.get_motd()
            motd = motd.replace("{date}", now.strftime("%a %b %d %H:%M:%S UTC %Y"))
            motd = motd.replace("{last_login}", now.strftime("%a %b %d %H:%M:%S %Y"))
            motd = motd.replace("{last_ip}", "10.0.0.5")
            self.send(motd + "\r\n")

            while True:
                prompt = f"{self.user}@{self.config.hostname}:{self.cwd}$ "
                self.send(prompt)

                command = self.recv()
                if not command:
                    break

                self.commands_executed += 1

                if self.on_command:
                    self.on_command(self.ip, command)

                output = self.process_command(command)
                if output is None:
                    self.send("logout\r\nConnection to server closed.\r\n")
                    break

                if output:
                    self.send(output + "\r\n")

        except Exception as e:
            logger.error(f"Honeypot session error for {self.ip}: {e}")
        finally:
            try:
                self.socket.close()
            except Exception:
                pass

    def process_command(self, command: str) -> Optional[str]:
        """Process a fake shell command. Returns None for exit."""
        parts = command.split()
        if not parts:
            return ""

        cmd = parts[0]
        args = parts[1:] if len(parts) > 1 else []

        if cmd in ('exit', 'logout', 'quit'):
            return None
        if cmd == 'cd':
            return self._cmd_cd(args)
        if cmd == 'ls':
            return self._cmd_ls(args)
        if cmd == 'cat':
            return self._cmd_cat(args)
        if cmd == 'pwd':
            return self.cwd
        if cmd == 'whoami':
            return self.user
        if cmd == 'id':
            if self.user == 'root':
                return "uid=0(root) gid=0(root) groups=0(root)"
            return f"uid=1000({self.user}) gid=1000({self.user}) groups=1000({self.user}),27(sudo)"
        if cmd == 'hostname':
            return self.config.hostname
        if cmd == 'uname':
            if '-a' in args:
                return f"Linux {self.config.hostname} {self.config.kernel} #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux"
            return "Linux"
        if cmd == 'uptime':
            return " 14:23:07 up 47 days,  3:12,  2 users,  load average: 0.42, 0.38, 0.31"
        if cmd in ('w', 'who'):
            return (
                f"{self.user}   pts/0    {self.ip}   {datetime.now().strftime('%H:%M')}\n"
                "admin    pts/1    10.0.0.5         09:15"
            )
        if cmd == 'ps':
            return (
                "  PID TTY          TIME CMD\n"
                "    1 ?        00:05:12 systemd\n"
                "  412 ?        00:00:03 sshd\n"
                " 1205 pts/0    00:00:00 bash\n"
                f" {1300 + self.commands_executed} pts/0    00:00:00 ps"
            )
        if cmd in ('netstat', 'ss'):
            return (
                "Proto  Local Address          Foreign Address        State\n"
                "tcp    0.0.0.0:22             0.0.0.0:*              LISTEN\n"
                "tcp    0.0.0.0:443            0.0.0.0:*              LISTEN\n"
                f"tcp    10.0.0.15:22           {self.ip}:54321    ESTABLISHED"
            )
        if cmd == 'df':
            return (
                "Filesystem     1K-blocks    Used Available Use% Mounted on\n"
                "/dev/sda1       51474528 17602432  31228696  37% /\n"
                "tmpfs            2013336        0   2013336   0% /dev/shm"
            )
        if cmd == 'free':
            return (
                "              total        used        free      shared  buff/cache   available\n"
                "Mem:        4026672     2498412      312856       18932     1215404     1284560\n"
                "Swap:       2097148       62480     2034668"
            )
        if cmd in ('ifconfig', 'ip'):
            return (
                "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
                "        inet 10.0.0.15  netmask 255.255.255.0  broadcast 10.0.0.255\n"
                "\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
                "        inet 127.0.0.1  netmask 255.0.0.0"
            )
        if cmd == 'systemctl':
            if 'status' in args:
                return (
                    "sshd.service - OpenBSD Secure Shell server\n"
                    "     Loaded: loaded (/lib/systemd/system/ssh.service; enabled)\n"
                    "     Active: active (running)\n"
                    "   Main PID: 412 (sshd)"
                )
            if any(x in args for x in ('stop', 'restart', 'disable')):
                time.sleep(1)
                return ""
            return "Usage: systemctl {start|stop|restart|status|enable|disable} [unit]"
        if cmd == 'sudo':
            if args:
                return self.process_command(' '.join(args))
            return "usage: sudo [-h] command"
        if cmd in ('wget', 'curl'):
            time.sleep(2)
            return f"Connecting to {''.join(args[:1])}... failed: Connection timed out."
        if cmd == 'rm':
            time.sleep(0.5)
            return ""
        if cmd in ('chmod', 'chown'):
            return ""
        if cmd == 'history':
            return self.config.files.get(
                f"/home/{self.config.default_user}/.bash_history", ""
            )
        if cmd == 'echo':
            return ' '.join(args)
        if cmd == 'date':
            return datetime.now().strftime("%a %b %d %H:%M:%S UTC %Y")
        if cmd == 'env':
            return (
                f"USER={self.user}\n"
                f"HOME=/home/{self.user}\n"
                f"HOSTNAME={self.config.hostname}\n"
                "SHELL=/bin/bash\n"
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
                "LANG=en_US.UTF-8"
            )
        if cmd in ('head', 'tail'):
            if args:
                return self._cmd_cat(args[-1:])
            return f"{cmd}: missing operand"
        if cmd == 'find':
            time.sleep(1)
            return "\n".join(
                f for f in self.config.files.keys()
                if any(a in f for a in args) or not args
            )[:500]

        return f"-bash: {cmd}: command not found"

    def _cmd_cd(self, args: list) -> str:
        if not args or args[0] == '~':
            self.cwd = f"/home/{self.user}"
            return ""
        target = args[0]
        if target.startswith('/'):
            new_path = target
        elif target == '..':
            new_path = '/'.join(self.cwd.rstrip('/').split('/')[:-1]) or '/'
        else:
            new_path = f"{self.cwd.rstrip('/')}/{target}"

        if new_path in self.config.filesystem or new_path.rstrip('/') in self.config.filesystem:
            self.cwd = new_path.rstrip('/') or '/'
            return ""
        return f"-bash: cd: {target}: No such file or directory"

    def _cmd_ls(self, args: list) -> str:
        target = self.cwd
        show_hidden = False
        for arg in args:
            if arg.startswith('-'):
                if 'a' in arg:
                    show_hidden = True
            else:
                target = arg if arg.startswith('/') else f"{self.cwd.rstrip('/')}/{arg}"

        entries = self.config.filesystem.get(
            target, self.config.filesystem.get(target.rstrip('/'), None)
        )
        if entries is None:
            return f"ls: cannot access '{target}': No such file or directory"
        if show_hidden:
            entries = ['.', '..'] + list(entries)
        return '  '.join(entries)

    def _cmd_cat(self, args: list) -> str:
        if not args:
            return "cat: missing operand"
        filepath = args[0]
        if not filepath.startswith('/'):
            filepath = f"{self.cwd.rstrip('/')}/{filepath}"
        content = self.config.files.get(filepath)
        if content:
            return content
        if filepath in self.config.filesystem:
            return f"cat: {filepath}: Is a directory"
        return f"cat: {filepath}: No such file or directory"


class HoneypotServer:
    """TCP server that simulates SSH for honeypot purposes"""

    def __init__(self, host: str = '0.0.0.0', port: int = 2222,
                 cerberus=None, config: Optional[HoneypotConfig] = None,
                 log_dir: str = "logs"):
        self.host = host
        self.port = port
        self.cerberus = cerberus
        self.config = config or HoneypotConfig()
        self.running = False
        self.server_socket = None
        self.thread = None

        self.log_dir = log_dir
        os.makedirs(log_dir, exist_ok=True)
        self._session_log = os.path.join(log_dir, "honeypot_sessions.log")
        self._setup_session_logger()

        self.total_connections = 0
        self.total_commands = 0

    def _setup_session_logger(self):
        self._session_logger = logging.getLogger('HoneypotSessions')
        self._session_logger.setLevel(logging.INFO)
        if not self._session_logger.handlers:
            handler = logging.FileHandler(self._session_log)
            handler.setFormatter(logging.Formatter('%(asctime)s | %(message)s'))
            self._session_logger.addHandler(handler)

    def _on_login(self, ip: str, username: str, password: str):
        self._session_logger.info(
            f"LOGIN_ATTEMPT | IP={ip} | user={username} | pass={password}"
        )
        if self.cerberus:
            self.cerberus.honeypot_triggered(ip, username, password)

    def _on_command(self, ip: str, command: str):
        self.total_commands += 1
        self._session_logger.info(f"COMMAND | IP={ip} | cmd={command}")
        if self.cerberus:
            self.cerberus.honeypot_command_executed(ip, command)

    def _handle_client(self, client_socket: socket.socket, client_addr):
        ip = client_addr[0]
        self.total_connections += 1
        logger.warning(f"Honeypot connection from {ip}:{client_addr[1]}")
        self._session_logger.info(f"CONNECTION | IP={ip} | port={client_addr[1]}")

        session = HoneypotSession(
            client_socket, ip,
            config=self.config,
            on_command=self._on_command,
            on_login=self._on_login
        )
        session.handle_session()

        duration = time.time() - session.start_time
        self._session_logger.info(
            f"DISCONNECT | IP={ip} | duration={duration:.1f}s | "
            f"commands={session.commands_executed} | "
            f"login_attempts={session.login_attempts}"
        )

    def start(self):
        """Start the honeypot server in a background thread"""
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        logger.info(f"Honeypot SSH server started on {self.host}:{self.port}")

    def _run(self):
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.settimeout(1.0)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(5)
            logger.info(f"Honeypot listening on {self.host}:{self.port}")

            while self.running:
                try:
                    client_socket, client_addr = self.server_socket.accept()
                    client_thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_socket, client_addr),
                        daemon=True
                    )
                    client_thread.start()
                except socket.timeout:
                    continue
                except OSError:
                    if self.running:
                        logger.error("Honeypot socket error")
                    break
        except Exception as e:
            logger.error(f"Honeypot server error: {e}")
        finally:
            if self.server_socket:
                try:
                    self.server_socket.close()
                except Exception:
                    pass

    def stop(self):
        """Stop the honeypot server"""
        self.running = False
        if self.server_socket:
            try:
                self.server_socket.close()
            except Exception:
                pass
        if self.thread:
            self.thread.join(timeout=3)
        logger.info("Honeypot server stopped")

    def get_stats(self) -> dict:
        return {
            "running": self.running,
            "port": self.port,
            "total_connections": self.total_connections,
            "total_commands": self.total_commands,
        }
