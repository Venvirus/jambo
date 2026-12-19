"""Bounded TCP connect checks with optional service banners."""

from __future__ import annotations

import socket

from ..base import make_finding, make_result
from ...engine import RunContext
from ...utils import classify_target

NAME = "TCP Port Check"
SPEC = {
    "key": "network.connect.ports",
    "name": NAME,
    "side": "offensive",
    "category": "Network",
    "operation": "network.connect",
    "description": "Connect to a bounded port list and read a short banner from open services. No exploitation or payloads.",
    "passive": False,
    "risk": "Medium",
    "tags": ("ports", "banner", "network", "active"),
    "impact": "sensitive",
}

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 587, 993, 995,
    1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017,
]
RISKY = {
    23: ("High", "Telnet is unencrypted", "Disable Telnet and use SSH."),
    445: ("High", "SMB is exposed", "Restrict SMB to trusted networks and enforce SMB signing."),
    3389: ("High", "Remote Desktop is exposed", "Place RDP behind VPN/MFA and restrict source IPs."),
    3306: ("High", "MySQL is exposed", "Bind MySQL to localhost or a private network."),
    6379: ("High", "Redis is exposed", "Bind Redis to localhost and enable authentication."),
    9200: ("High", "Elasticsearch is exposed", "Restrict access and enable authentication."),
    27017: ("High", "MongoDB is exposed", "Bind MongoDB to a private interface and enable authentication."),
    21: ("Medium", "FTP is exposed", "Prefer SFTP and restrict access."),
    1433: ("Medium", "SQL Server is exposed", "Restrict database access to application hosts."),
    1521: ("Medium", "Oracle listener is exposed", "Restrict listener access to application hosts."),
    5900: ("Medium", "VNC is exposed", "Put VNC behind VPN and require authentication."),
}
BANNER_PORTS = {21, 22, 25, 80, 110, 143, 443, 587, 993, 995, 3306, 3389, 8080, 8443}


def _banner(host: str, port: int, timeout: float, limit: int) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port in (80, 8080, 8443, 443):
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
            data = sock.recv(limit)
            lines = [
                line for line in data.decode("utf-8", "replace").splitlines()
                if line.strip()
            ]
            return "\n".join(lines[:3])
    except (OSError, UnicodeError):
        return ""


def run(ctx: RunContext):
    host, kind = classify_target(ctx.host)
    if kind not in ("domain", "ipv4", "ipv6"):
        return make_result(
            ctx, NAME, SPEC["key"], ["Port checks need a domain or IP target."]
        )
    cap = int(ctx.config.get("modules.max_ports", 200))
    ports = (ctx.ports or DEFAULT_PORTS)[:cap]
    per_port = max(0.2, min(1.5, float(ctx.timeout) / 4))
    lines = [f"target: {host}   ports checked: {len(ports)}   timeout: {per_port:.1f}s"]
    findings = []
    open_ports: list[int] = []
    banners: dict[int, str] = {}
    for port in ports:
        if ctx.cancel.is_set():
            break
        ctx.throttle()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(per_port)
                reachable = sock.connect_ex((host, port)) == 0
        except OSError:
            reachable = False
        if not reachable:
            continue
        open_ports.append(port)
        banner = _banner(host, port, per_port, ctx.max_banner_bytes) if port in BANNER_PORTS else ""
        banners[port] = banner
        lines.append(f"  {port:<6} open   {banner.splitlines()[0] if banner else ''}".rstrip())

    if not open_ports:
        lines.append("  no ports responded in the configured list.")
    for port in open_ports:
        if port in RISKY:
            severity, title, advice = RISKY[port]
            findings.append(make_finding(
                NAME, host, severity, title,
                f"TCP/{port} accepted a connection on {host}.",
                advice, "network",
            ))
        else:
            findings.append(make_finding(
                NAME, host, "Info", f"Service listening on TCP/{port}",
                f"TCP/{port} accepted a connection.",
                "Confirm this service is intentional and restricted.", "network",
            ))
    return make_result(ctx, NAME, SPEC["key"], lines, findings, {
        "ports_checked": len(ports), "open_ports": open_ports, "banners": banners,
    })
