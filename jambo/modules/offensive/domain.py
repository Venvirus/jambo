"""Passive domain intelligence from public RDAP and certificate sources."""

from __future__ import annotations

from datetime import datetime, timezone

import requests

from ..base import make_finding, make_result
from ...engine import RunContext
from ...utils import classify_target, friendly_error

NAME = "Domain Intelligence"
SPEC = {
    "key": "recon.domain.intel",
    "name": NAME,
    "side": "offensive",
    "category": "OSINT",
    "operation": "recon.domain",
    "description": "Read public RDAP registration data and certificate-transparency counts for an in-scope domain.",
    "passive": True,
    "risk": "Low",
    "tags": ("rdap", "certificates", "passive", "osint"),
    "impact": "routine",
}

RDAP_URL = "https://rdap.org/domain/{domain}"
CT_URL = "https://crt.sh/?q=%25.{domain}&output=json"


def _parse_date(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def _rdap(host: str, timeout: int) -> tuple[dict, str]:
    ctx_headers = {"User-Agent": "JAMBO/0.2 (authorized assessment; read-only)"}
    response = requests.get(
        RDAP_URL.format(domain=host), timeout=timeout, headers=ctx_headers
    )
    response.raise_for_status()
    payload = response.json()
    entities = []
    for entity in payload.get("entities", [])[:10]:
        roles = entity.get("roles", [])
        vcard = entity.get("vcardArray", [])
        name = ""
        if len(vcard) > 1:
            for field in vcard[1]:
                if field and field[0] == "fn":
                    name = str(field[-1])
                    break
        entities.append({"roles": roles, "name": name})
    events = [
        {"action": item.get("eventAction", ""), "date": item.get("eventDate", "")}
        for item in payload.get("events", [])[:10]
    ]
    nameservers = [
        item.get("ldhName", "") for item in payload.get("nameservers", [])[:10]
    ]
    return {"entities": entities, "events": events, "nameservers": nameservers}, ""


def _certificates(host: str, timeout: int, limit: int) -> tuple[dict, str]:
    response = requests.get(
        CT_URL.format(domain=host), timeout=timeout + 5,
        headers={"User-Agent": "JAMBO/0.2 (authorized assessment; read-only)"},
    )
    response.raise_for_status()
    rows = response.json()
    if not isinstance(rows, list):
        return {}, "Unexpected certificate-transparency response."
    names: set[str] = set()
    for row in rows[:500]:
        value = row.get("common_name") or row.get("name_value") or ""
        for line in str(value).splitlines():
            names.add(line.strip().lower().lstrip("*."))
    return {
        "total_records": len(rows),
        "unique_name_count": len(names),
        "unique_names": sorted(names)[:limit],
    }, ""


def run(ctx: RunContext):
    host, kind = classify_target(ctx.host)
    if kind != "domain":
        return make_result(
            ctx, NAME, SPEC["key"], ["Domain intelligence needs a domain target."]
        )
    ctx.throttle()
    timeout = max(3, min(int(ctx.timeout), 15))
    data: dict = {"rdap": {}, "certificates": {}}
    lines = [f"domain: {host}"]
    findings = []
    try:
        data["rdap"], error = _rdap(host, timeout)
        lines.append("RDAP:")
        for item in data["rdap"].get("entities", []):
            lines.append(f"  entity: {', '.join(item['roles']) or 'unspecified'} — {item['name'] or '(hidden)'}")
        for item in data["rdap"].get("events", []):
            lines.append(f"  event: {item['action']} {item['date']}")
            if item["action"] == "expiration":
                expiry = _parse_date(item["date"])
                if expiry:
                    days = (expiry - datetime.now(timezone.utc)).days
                    if days <= 30:
                        findings.append(make_finding(
                            NAME, host, "High", "Domain registration expires soon",
                            f"Expiration recorded as {item['date']} ({days} days).",
                            "Renew the domain and enable auto-renewal to prevent takeover.",
                            "domain",
                        ))
        lines.append("  nameservers: " + (", ".join(data["rdap"].get("nameservers", [])) or "(none)"))
    except Exception as exc:  # noqa: BLE001 - public source may be unavailable
        lines.append(f"RDAP unavailable: {friendly_error(exc)}")

    ctx.throttle()
    try:
        limit = int(ctx.config.get("modules.max_ct_records", 25))
        data["certificates"], error = _certificates(host, timeout, limit)
        if error:
            lines.append(f"Certificate transparency: {error}")
        else:
            names = data["certificates"].get("unique_names", [])
            lines.append(f"certificate transparency: {data['certificates']['total_records']} records, "
                         f"{len(names)} unique names")
            for name in names[:10]:
                lines.append(f"  cert: {name}")
            unique_name_count = data["certificates"]["unique_name_count"]
            if unique_name_count > limit:
                findings.append(make_finding(
                    NAME, host, "Info", "Many distinct certificate names observed",
                    f"{unique_name_count} distinct names were published in transparency logs.",
                    "Inventory discovered hostnames and confirm each is still intended.",
                    "domain",
                ))
    except Exception as exc:  # noqa: BLE001
        lines.append(f"Certificate transparency unavailable: {friendly_error(exc)}")

    return make_result(ctx, NAME, SPEC["key"], lines, findings, data)
