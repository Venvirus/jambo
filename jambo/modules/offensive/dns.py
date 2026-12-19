"""Read-only DNS reconnaissance."""

from __future__ import annotations

import secrets

from .. import netdns
from ..base import make_finding, make_result
from ...engine import RunContext
from ...utils import classify_target

NAME = "DNS Record Sweep"
SPEC = {
    "key": "recon.dns.records",
    "name": NAME,
    "side": "offensive",
    "category": "DNS",
    "operation": "recon.dns",
    "description": "Enumerate common DNS records and check DNSSEC/wildcard behaviour without touching the target service.",
    "passive": True,
    "risk": "Low",
    "tags": ("dns", "dnssec", "passive", "recon"),
    "impact": "routine",
}

TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]


def run(ctx: RunContext):
    host, kind = classify_target(ctx.host)
    if kind != "domain":
        return make_result(
            ctx, NAME, SPEC["key"], ["DNS sweep needs a domain target."],
            status="ok",
        )
    ctx.throttle()
    timeout = min(float(ctx.timeout), 5.0)
    resolver = ctx.resolver
    records = netdns.sweep(host, TYPES, resolver, timeout)
    dnssec = netdns.sweep(host, ["DNSKEY", "DS"], resolver, timeout)

    lines = [f"resolver: {resolver}", "records:"]
    for rtype, answers in records.items():
        lines.append(f"  {rtype:<5} " + ("; ".join(answers) if answers else "(none)"))
    lines.append("dnssec: " + ("DNSKEY/DS present" if any(dnssec.values()) else "not observed"))

    findings = []
    if not records.get("MX") or any("failed" in item for item in records.get("MX", [])):
        findings.append(make_finding(
            NAME, host, "Low", "No MX records observed",
            "MX lookup returned no answers.",
            "Confirm the domain is not expected to receive email; publish MX/SPF if it is.",
            "dns",
        ))
    if not any(dnssec.values()):
        findings.append(make_finding(
            NAME, host, "Low", "DNSSEC is not published",
            "No DNSKEY or DS records were returned by the configured resolver.",
            "Consider enabling DNSSEC to protect DNS integrity.",
            "dns",
        ))

    probe = f"jambo-{secrets.token_hex(4)}.{host}"
    ctx.throttle()
    try:
        wildcard = netdns.query(probe, "A", resolver, timeout)
    except (netdns.DNSError, OSError) as exc:
        wildcard = []
        lines.append(f"wildcard probe: unavailable ({exc})")
    else:
        lines.append(f"wildcard probe: {'RESOLVED -> ' + ', '.join(wildcard) if wildcard else 'no answer'}")
        if wildcard:
            findings.append(make_finding(
                NAME, host, "Medium", "Wildcard DNS appears to be enabled",
                f"Random label {probe} resolved to {', '.join(wildcard)}.",
                "Review wildcard records; they can enlarge the effective attack surface.",
                "dns",
            ))
    return make_result(ctx, NAME, SPEC["key"], lines, findings, {
        "records": records, "dnssec": dnssec, "wildcard": bool(wildcard),
    })
