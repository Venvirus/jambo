"""Read-only TLS certificate and protocol inspection."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from ..base import make_finding, make_result
from ...engine import RunContext
from ...utils import classify_target

NAME = "TLS Inspection"
SPEC = {
    "key": "recon.tls.config",
    "name": NAME,
    "side": "offensive",
    "category": "Web / TLS",
    "operation": "recon.tls",
    "description": "Inspect the TLS certificate, protocol and cipher offered by an in-scope host. No data is sent beyond the handshake.",
    "passive": False,
    "risk": "Low",
    "tags": ("tls", "certificate", "https"),
    "impact": "sensitive",
}

PORT = 443
DATE_FORMAT = "%b %d %H:%M:%S %Y GMT"


def _parse_gmt(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, DATE_FORMAT).replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def run(ctx: RunContext):
    host, kind = classify_target(ctx.host)
    if kind != "domain" and kind != "ipv4" and kind != "ipv6":
        return make_result(
            ctx, NAME, SPEC["key"], ["TLS inspection needs a domain or IP target."]
        )
    ctx.throttle()
    lines: list[str] = [f"endpoint: {host}:{PORT}"]
    findings = []
    data: dict = {}
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, PORT), timeout=ctx.timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                cipher = tls.cipher() or ("", "", 0)
                version = tls.version()
                data = {
                    "subject": dict(item[0] for item in cert.get("subject", ()) if item),
                    "issuer": dict(item[0] for item in cert.get("issuer", ()) if item),
                    "not_before": cert.get("notBefore", ""),
                    "not_after": cert.get("notAfter", ""),
                    "version": version,
                    "cipher": cipher[0],
                    "alpn": getattr(tls, "selected_alpn_protocol", lambda: None)(),
                }
    except ssl.CertificateError as exc:
        return make_result(
            ctx, NAME, SPEC["key"], [f"Certificate verification failed: {exc}"],
            [make_finding(
                NAME, host, "High", "TLS certificate verification failed",
                str(exc), "Install a valid certificate trusted by clients.", "tls",
            )],
            {"error": str(exc)},
        )
    except (OSError, ssl.SSLError) as exc:
        return make_result(
            ctx, NAME, SPEC["key"], [f"TLS handshake unavailable: {exc}"],
            status="ok", data={"error": str(exc)},
        )

    lines.append(f"subject: {data['subject']}")
    lines.append(f"issuer: {data['issuer']}")
    lines.append(f"valid: {data['not_before']} -> {data['not_after']}")
    lines.append(f"protocol: {version}   cipher: {cipher[0]}   alpn: {data['alpn'] or '(none)'}")

    if version and version < "TLSv1.2":
        findings.append(make_finding(
            NAME, host, "High", "Legacy TLS protocol negotiated",
            f"Server negotiated {version}.",
            "Disable TLS 1.0/1.1 and require TLS 1.2 or newer.", "tls",
        ))
    not_after = _parse_gmt(str(data["not_after"]))
    if not_after:
        days = (not_after - datetime.now(timezone.utc)).days
        if days < 0:
            findings.append(make_finding(
                NAME, host, "Critical", "TLS certificate has expired",
                f"Certificate expired on {data['not_after']}.",
                "Renew the certificate immediately.", "tls",
            ))
        elif days <= 21:
            findings.append(make_finding(
                NAME, host, "High", "TLS certificate expires soon",
                f"Certificate expires on {data['not_after']} ({days} days).",
                "Renew the certificate and check automatic renewal.", "tls",
            ))
    return make_result(ctx, NAME, SPEC["key"], lines, findings, data)
