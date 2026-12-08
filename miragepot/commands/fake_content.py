"""Fake content generators for realistic file/log output."""

from __future__ import annotations

from ..config import get_config


def _fake_file_content(source: str, filename: str = "") -> str:
    """Return realistic-looking fake content for a downloaded file.

    The content is chosen based on the file extension / URL so that an
    attacker reading the file sees something plausible rather than a
    comment that identifies MiragePot.
    """
    name = (filename or source.split("/")[-1] or "file").lower().split("?")[0]
    ext = name.rsplit(".", 1)[-1] if "." in name else ""

    if ext in ("sh", "bash"):
        return (
            "#!/bin/bash\n"
            "set -e\n"
            "# Installer script\n"
            'INSTALL_DIR="/opt/app"\n'
            'mkdir -p "$INSTALL_DIR"\n'
            'echo "[*] Installing..."\n'
            'cp -r . "$INSTALL_DIR"\n'
            'echo "[+] Done."\n'
        )
    if ext == "py":
        return (
            "#!/usr/bin/env python3\n"
            "import os, sys\n\n"
            "def main():\n"
            "    print('Starting...')\n\n"
            "if __name__ == '__main__':\n"
            "    main()\n"
        )
    if ext in ("php",):
        return (
            "<?php\n"
            "// Application entry point\n"
            "define('APP_ROOT', dirname(__FILE__));\n"
            "require_once APP_ROOT . '/config.php';\n"
            "?>\n"
        )
    if ext in ("html", "htm"):
        domain = source.split("/")[2] if source.startswith("http") else "example.com"
        return (
            "<!DOCTYPE html>\n"
            "<html>\n"
            "<head><title>Welcome</title></head>\n"
            "<body>\n"
            f"<h1>Welcome to {domain}</h1>\n"
            "<p>Page content goes here.</p>\n"
            "</body>\n"
            "</html>\n"
        )
    if ext in ("tar", "gz", "tgz", "zip", "bz2", "xz"):
        # Binary archives — just a handful of non-printable-looking bytes
        return "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03"
    if ext in ("pl", "rb"):
        return (
            (
                "#!/usr/bin/env perl\n"
                "use strict;\n"
                "use warnings;\n\n"
                'print "Starting...\\n";\n'
            )
            if ext == "pl"
            else ("#!/usr/bin/env ruby\nputs 'Starting...'\n")
        )
    if ext in ("conf", "cfg", "ini", "env"):
        return (
            "# Configuration file\n"
            "[settings]\n"
            "debug=false\n"
            "log_level=info\n"
            "timeout=30\n"
        )
    if ext == "json":
        return '{\n  "status": "ok",\n  "version": "1.0.0"\n}\n'
    if ext in ("txt", "log"):
        return "Log output\n2024-01-15 12:00:00 INFO  Application started\n"
    # No recognised extension — URLs without extensions are typically HTML pages;
    # binary filenames (no dot at all) get an ELF stub.
    if "." not in name or ext in ("com", "org", "net", "io", "dev"):
        domain = source.split("/")[2] if source.startswith("http") else "example.com"
        return (
            "<!DOCTYPE html>\n"
            "<html>\n"
            "<head><title>Welcome</title></head>\n"
            "<body>\n"
            f"<h1>Welcome to {domain}</h1>\n"
            "<p>Page content goes here.</p>\n"
            "</body>\n"
            "</html>\n"
        )
    # Default: look like a small ELF/binary stub
    return "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"


def _generate_realistic_bash_history() -> str:
    """Generate a realistic-looking bash history for a server admin."""
    return """cd /var/www/html
ls -la
vim config.php
systemctl status nginx
tail -f /var/log/nginx/error.log
df -h
free -m
top
htop
ps aux | grep nginx
systemctl restart nginx
cat /etc/nginx/sites-available/default
nano /etc/nginx/sites-available/default
nginx -t
systemctl reload nginx
mysql -u root -p
cd /home/user
ls -la
chown -R www-data:www-data /var/www/html
chmod 755 /var/www/html
apt update
apt upgrade -y
apt install htop
cd ~
ssh-keygen -t rsa -b 4096
cat ~/.ssh/id_rsa.pub
vim ~/.ssh/authorized_keys
history
clear
ls
pwd
whoami
uname -a
cat /etc/os-release
ip addr
netstat -tulpn
ss -tulpn
crontab -l
crontab -e
vim /etc/crontab
tail -100 /var/log/auth.log
grep "Failed password" /var/log/auth.log
fail2ban-client status sshd
iptables -L -n
ufw status
docker ps
docker images
git pull origin main
npm install
npm run build
pm2 list
pm2 restart all
"""


def _generate_auth_log() -> str:
    """Generate realistic auth.log entries."""
    from datetime import datetime, timedelta
    import random

    hostname = get_config().honeypot.hostname
    lines = []
    base_time = datetime.now() - timedelta(days=7)

    # Some successful logins
    users = ["root", "user", "admin"]
    ips = ["192.168.1.100", "10.0.0.50", "172.16.0.25"]

    for i in range(50):
        ts = base_time + timedelta(hours=random.randint(0, 168))
        ts_str = ts.strftime("%b %d %H:%M:%S")

        if random.random() < 0.7:  # 70% successful
            user = random.choice(users)
            ip = random.choice(ips)
            lines.append(
                f"{ts_str} {hostname} sshd[{random.randint(1000, 9999)}]: Accepted password for {user} from {ip} port {random.randint(40000, 60000)} ssh2"
            )
            lines.append(
                f"{ts_str} {hostname} sshd[{random.randint(1000, 9999)}]: pam_unix(sshd:session): session opened for user {user} by (uid=0)"
            )
        else:  # 30% failed
            fake_user = random.choice(
                ["admin", "test", "guest", "ubuntu", "postgres", "mysql"]
            )
            fake_ip = f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}"
            lines.append(
                f"{ts_str} {hostname} sshd[{random.randint(1000, 9999)}]: Failed password for invalid user {fake_user} from {fake_ip} port {random.randint(40000, 60000)} ssh2"
            )

    lines.sort()
    return "\n".join(lines[-30:]) + "\n"  # Return last 30 entries


def _generate_syslog() -> str:
    """Generate realistic syslog entries."""
    from datetime import datetime, timedelta
    import random

    hostname = get_config().honeypot.hostname
    lines = []
    base_time = datetime.now() - timedelta(hours=24)

    services = ["systemd", "kernel", "cron", "nginx", "mysql", "snapd"]

    messages = [
        ("systemd", "Started Session {} of user root."),
        ("systemd", "Starting Daily apt download activities..."),
        ("systemd", "Started Daily apt download activities."),
        ("kernel", "[UFW BLOCK] IN=eth0 OUT= MAC=... SRC={} DST=10.0.0.1 LEN=40"),
        (
            "cron",
            "(root) CMD (test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily ))",
        ),
        ("nginx", '10.0.0.1 - - [{}] "GET / HTTP/1.1" 200 612'),
        ("snapd", "autorefresh.go:540: auto-refresh: all snaps are up-to-date"),
    ]

    for i in range(40):
        ts = base_time + timedelta(minutes=random.randint(0, 1440))
        ts_str = ts.strftime("%b %d %H:%M:%S")
        service, msg_template = random.choice(messages)

        if "{}" in msg_template:
            msg = msg_template.format(random.randint(1, 100))
        else:
            msg = msg_template

        lines.append(
            f"{ts_str} {hostname} {service}[{random.randint(100, 9999)}]: {msg}"
        )

    lines.sort()
    return "\n".join(lines[-25:]) + "\n"


# ---------------------------------------------------------------------------
# Binary file sentinels
# ---------------------------------------------------------------------------
# The fake filesystem stores str -> str. Binary files (wtmp, lastlog, dmesg)
# can't be represented faithfully as text, so they are stored as a compact
# sentinel and materialised into plausible binary-looking output on read.

_BINARY_PREFIX = "\x00BINARY:"


def binary_sentinel(size: int, seed: str = "") -> str:
    """Return a sentinel string for a binary file of ``size`` bytes."""
    return f"{_BINARY_PREFIX}{size}:{seed}"


def is_binary_sentinel(content: str) -> bool:
    return isinstance(content, str) and content.startswith(_BINARY_PREFIX)


def binary_file_size(content: str) -> int:
    """Declared size encoded in a binary sentinel (0 for normal files)."""
    if not is_binary_sentinel(content):
        return len(content)
    try:
        return int(content[len(_BINARY_PREFIX):].split(":", 1)[0])
    except (ValueError, IndexError):
        return 0


def render_file_content(content: str, max_bytes: int = 8192) -> str:
    """Materialise file content for display.

    Binary sentinels produce deterministic pseudo-random bytes (mojibake,
    like ``cat`` on a real binary). Normal content passes through unchanged.
    """
    if not is_binary_sentinel(content):
        return content
    try:
        size_s, seed = content[len(_BINARY_PREFIX):].split(":", 1)
        size = min(int(size_s), max_bytes)
    except (ValueError, IndexError):
        return ""
    import hashlib

    digest = hashlib.sha256(seed.encode()).digest()
    out = bytearray()
    i = 0
    while len(out) < size:
        # xorshift-ish expansion of the seed digest for deterministic noise
        for b in digest:
            out.append(b if b not in (0, 27) else 1 + (b % 254))  # avoid NUL/ESC
            if len(out) >= size:
                break
        digest = hashlib.sha256(digest + bytes([i & 0xFF])).digest()
        i += 1
    # sprinkle a few newlines so it looks like record-structured binary
    for pos in range(64, len(out), 384):
        out[pos] = 10
    return bytes(out).decode("latin-1")
