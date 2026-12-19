"""Command-line interface for JAMBO v0.2."""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import unittest
from pathlib import Path
from typing import Any

import yaml

from . import __version__
from .audit import AuditError, AuditLog, NullAudit
from .auth import ApprovalStore, AuthorizationEngine
from .config import Config, ConfigError
from .engine import ExecutionEngine, RunOptions
from .models import (
    AuthorizationRequest,
    ExecutionMode,
    Finding,
    ModuleResult,
    RunSummary,
)
from .modules import build_registry
from .owner import OwnerAuthority
from .registry import RegistryError
from .reporting import Reporter
from .scope import ScopeSet
from .utils import classify_target

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_CONFIG = ROOT / "configs" / "jambo.example.yaml"


class CliError(RuntimeError):
    pass


def _print(message: str = "") -> None:
    print(message)


def _paint(message: str, code: str, stream: Any = None) -> str:
    output = stream if stream is not None else sys.stdout
    if (
        "NO_COLOR" in os.environ
        or os.environ.get("TERM", "").lower() == "dumb"
        or not output.isatty()
    ):
        return message
    return f"\033[{code}m{message}\033[0m"


def _header(section: str) -> None:
    _print(_paint("  G-JAMBO", "1;36"))
    _print(_paint(f"  {section.upper()} | Scoped security, authorized use only", "2;37"))
    _print()


def _warn(message: str) -> None:
    prefix = _paint("[!]", "1;33", sys.stderr)
    print(f"{prefix} {message}", file=sys.stderr)


def _parse_value(text: str) -> Any:
    lowered = text.strip().lower()
    if lowered in ("true", "yes", "on"):
        return True
    if lowered in ("false", "no", "off"):
        return False
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        pass
    if text.strip().startswith(("[", "{")):
        try:
            return json.loads(text)
        except ValueError as exc:
            raise CliError(f"Could not parse value: {exc}") from exc
    return text


def load_config(path: str | None) -> Config:
    if path:
        source = Path(path)
        if not source.is_file():
            raise CliError(f"Configuration file not found: {source}")
        return Config.load(source)
    return Config.default()


def build_components(args: argparse.Namespace) -> dict[str, Any]:
    config = load_config(getattr(args, "config", None))
    audit: Any
    if config.get("audit.enabled", True):
        audit = AuditLog(
            config.get("audit.path", "./data/audit.jsonl"),
            hash_chain=bool(config.get("audit.hash_chain", True)),
            fail_closed=bool(config.get("audit.fail_closed", True)),
        )
    else:
        audit = NullAudit()
    store = ApprovalStore(config.get("policy.approval_store", "./data/approvals.json"))
    auth = AuthorizationEngine(config, audit, store)
    return {
        "config": config,
        "audit": audit,
        "store": store,
        "auth": auth,
        "registry": build_registry(),
        "scope": ScopeSet.from_config(config),
    }


# ------------------------------------------------------------------ commands

def cmd_version(args: argparse.Namespace) -> int:
    _header("Framework")
    _print(f"JAMBO {__version__}")
    _print("Modular security assessment framework - authorized use only.")
    _print("Built-in modules: " + str(len(build_registry().keys())))
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    components = build_components(args)
    config: Config = components["config"]
    registry = components["registry"]
    audit = components["audit"]
    ok, errors = audit.verify()
    _header("System doctor")
    _print(f"JAMBO {__version__}")
    _print(f"Runtime:            Python {platform.python_version()} ({sys.executable})")
    _print(f"OS / architecture:  {platform.platform()} / {platform.machine()}")
    _print(f"Configuration:      {config.path or 'built-in defaults'}")
    _print(f"                    {config.summary()}")
    _print(f"Execution mode:     {config.mode.value}")
    _print(f"Owner controls:     {OwnerAuthority(config).summary()}")
    _print(f"Modules registered: {len(registry.keys())}")
    _print(f"Audit file:         {getattr(audit, 'path', '(disabled)')}")
    _print(f"Audit chain:        {'OK' if ok else 'FAILED'}")
    for error in errors[:5]:
        _warn(error)
    _print("Status:             foundation checks complete")
    return 0 if ok else 3


def cmd_modules(args: argparse.Namespace) -> int:
    registry = build_registry()
    modules = registry.filter(
        side=args.side or "",
        category=args.category or "",
        passive=True if args.passive else False if args.active else None,
        text=args.text or "",
    )
    _header("Module registry")
    _print(
        _paint(
            f"{'KEY':<30}{'SIDE':<11}{'MODE':<9}{'IMPACT':<11}"
            f"{'RISK':<9}{'OPERATION':<24}NAME",
            "1;36",
        )
    )
    for spec in modules:
        _print(
            f"{spec.key:<30}{spec.side:<11}"
            f"{'passive' if spec.passive else 'active':<9}"
            f"{spec.impact:<11}{spec.risk:<9}{spec.operation:<24}{spec.name}"
        )
    _print(f"{len(modules)} module(s).")
    return 0


def cmd_config_init(args: argparse.Namespace) -> int:
    destination = Path(args.path or (Path.cwd() / "configs" / "jambo.yaml"))
    if destination.exists() and not args.force:
        raise CliError(f"Refusing to overwrite {destination}; use --force.")
    if not EXAMPLE_CONFIG.is_file():
        raise CliError(f"Example configuration is missing: {EXAMPLE_CONFIG}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(EXAMPLE_CONFIG.read_text(encoding="utf-8"), encoding="utf-8")
    Config.load(destination)
    _print(f"Wrote validated configuration to {destination}")
    return 0


def cmd_config_show(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    _print(yaml.safe_dump(config.data, sort_keys=False, allow_unicode=True), end="")
    return 0


def cmd_config_validate(args: argparse.Namespace) -> int:
    config = load_config(args.config or str(EXAMPLE_CONFIG))
    _print(f"Configuration valid: {config.path or 'built-in defaults'}")
    _print(config.summary())
    return 0


def cmd_config_set(args: argparse.Namespace) -> int:
    destination = Path(args.config or (Path.cwd() / "configs" / "jambo.yaml"))
    config = load_config(str(destination)) if destination.is_file() else Config.default()
    config.set(args.key, _parse_value(args.value))
    saved = config.save(destination)
    _print(f"Set {args.key} = {config.get(args.key)!r} in {saved}")
    return 0


def cmd_scope_check(args: argparse.Namespace) -> int:
    components = build_components(args)
    scope: ScopeSet = components["scope"]
    host, kind = classify_target(args.target)
    allowed, reason = scope.check(args.target, allow_local=kind == "local")
    _print(f"target  {args.target}")
    _print(f"host    {host} ({kind or 'invalid'})")
    _print(f"scope   {'ALLOW' if allowed else 'DENY'} - {reason}")
    for rule in scope.describe():
        _print(f"  rule  {rule}")
    return 0 if allowed else 3


def cmd_scope_add(args: argparse.Namespace) -> int:
    destination = Path(args.config or (Path.cwd() / "configs" / "jambo.yaml"))
    config = load_config(str(destination)) if destination.is_file() else Config.default()
    key = "scope.exclude" if args.exclude else "scope.include"
    values = list(config.get(key, []))
    for entry in args.entries:
        if entry not in values:
            values.append(entry)
    config.set(key, values)
    config.save(destination)
    _print(f"Added {len(args.entries)} rule(s) to {key} in {destination}")
    return 0


def cmd_approve_create(args: argparse.Namespace) -> int:
    components = build_components(args)
    config: Config = components["config"]
    store: ApprovalStore = components["store"]
    approval = store.create(
        approver=args.approver,
        operations=[item for value in args.operations for item in value.split(",")],
        scope=args.scope,
        engagement=args.engagement,
        hours=args.hours,
        evidence=args.evidence or "",
        approval_id=args.id or "",
    )
    components["audit"].append(
        "approval.created",
        actor=args.approver,
        decision="granted",
        data=approval.to_dict(),
    )
    _print(f"Approval {approval.id} created (expires {approval.expires_at}).")
    _print(f"Allowed operations: {', '.join(approval.operations)}")
    _print(f"Scope: {', '.join(approval.scope) or '(none)'}")
    _print(f"Mode in config: {config.mode.value}")
    return 0


def cmd_approve_list(args: argparse.Namespace) -> int:
    store: ApprovalStore = build_components(args)["store"]
    approvals = store.all()
    if not approvals:
        _print("No approvals recorded.")
        return 0
    for item in approvals:
        state = "revoked" if item.revoked else "valid" if item.is_valid_at() else "expired"
        _print(
            f"{item.id:<18}{state:<9}{item.approver:<20}{item.engagement:<24}"
            f"ops={','.join(item.operations)} scope={','.join(item.scope)}"
        )
    return 0


def cmd_approve_revoke(args: argparse.Namespace) -> int:
    components = build_components(args)
    store: ApprovalStore = components["store"]
    if not store.revoke(args.id):
        raise CliError(f"Unknown approval: {args.id}")
    components["audit"].append("approval.revoked", decision="revoked", data={"id": args.id})
    _print(f"Approval {args.id} revoked.")
    return 0


def _event(kind: str, payload: Any) -> None:
    if kind == "progress":
        index, total, name = payload
        tag = _paint("[progress]", "36", sys.stderr)
        print(f"{tag} {index}/{total} {name}", file=sys.stderr)
    elif kind == "result":
        color = "32" if payload.status == "ok" else "33"
        tag = _paint("[result]", "36", sys.stderr)
        status = _paint(f"{payload.status:<8}", color, sys.stderr)
        print(
            f"{tag} {payload.key:<30} {status} "
            f"{len(payload.findings)} finding(s)", file=sys.stderr,
        )
    elif kind == "note":
        tag = _paint("[note]", "36", sys.stderr)
        print(f"{tag} {payload}", file=sys.stderr)


def cmd_run(args: argparse.Namespace) -> int:
    components = build_components(args)
    config: Config = components["config"]
    registry = components["registry"]
    keys = registry.resolve(" ".join(args.modules))
    options = RunOptions(
        target=args.target,
        keys=keys,
        operator=args.operator,
        engagement=args.engagement,
        evidence=args.evidence,
        approval_id=args.approval or "",
        auto_scope=args.auto_scope,
        ports=args.ports,
    )
    if not args.json_only:
        _header("Authorized assessment")
        _print(f"JAMBO {__version__} | mode={config.mode.value} | target={args.target}")
        _print(f"Modules ({len(keys)}): " + ", ".join(keys))

    if args.dry_run:
        auth: AuthorizationEngine = components["auth"]
        scope: ScopeSet = components["scope"]
        if args.auto_scope and not scope.include:
            scope = scope.with_target(classify_target(args.target)[0])
        for key in keys:
            spec = registry.require(key)
            request = AuthorizationRequest(
                target=classify_target(args.target)[0],
                operation=spec.operation,
                module=key,
                operator=args.operator,
                engagement=args.engagement,
                evidence=args.evidence,
                approval_id=args.approval or "",
                mode=config.mode,
                impact=spec.impact,
            )
            decision = auth.authorize(
                request,
                lambda target, local: scope.check(target, allow_local=local),
            )
            _print(f"  {key:<30}{decision.decision.value:<18}{decision.reason}")
        return 0

    engine = ExecutionEngine(
        config, registry, components["scope"], components["auth"],
        components["audit"], on_event=_event,
    )
    summary = engine.run(options)
    reporter = Reporter(summary)
    if not args.json_only:
        _print()
        _print(reporter.terminal())
    if args.json or args.json_only:
        _print(reporter.to_json())
    if not args.no_report:
        formats = args.report_format or list(config.get("reporting.formats", ["json"]))
        written = reporter.write(config.get("reporting.output_dir", "./reports"), formats)
        if not args.json_only:
            for fmt, path in written.items():
                _print(f"[{fmt}] report written to {path}")
    return 0


def _summary_from_report(data: dict[str, Any]) -> RunSummary:
    results: list[ModuleResult] = []
    for item in data.get("modules", []):
        findings = [Finding(**finding) for finding in item.get("findings", [])]
        results.append(ModuleResult(
            module=item.get("module", ""),
            key=item.get("key", ""),
            target=item.get("target", ""),
            status=item.get("status", "ok"),
            output=item.get("output", ""),
            findings=findings,
            data=item.get("data", {}),
            error=item.get("error", ""),
            duration_ms=item.get("duration_ms", 0),
        ))
    return RunSummary(
        target=data.get("target", ""),
        operator=data.get("operator", ""),
        mode=data.get("mode", ""),
        results=results,
        started_at=data.get("started_at", ""),
        finished_at=data.get("finished_at", ""),
    )


def cmd_report(args: argparse.Namespace) -> int:
    source = Path(args.report)
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CliError(f"Could not read report {source}: {exc}") from exc
    if not isinstance(data, dict):
        raise CliError("Report JSON must be an object.")
    reporter = Reporter(_summary_from_report(data))
    if args.format == "terminal":
        _print(reporter.terminal())
        return 0
    if args.format == "json":
        _print(reporter.to_json())
        return 0
    if args.format == "markdown":
        _print(reporter.to_markdown())
        return 0
    _print(reporter.to_html())
    return 0


def cmd_audit_verify(args: argparse.Namespace) -> int:
    components = build_components(args)
    audit = components["audit"]
    ok, errors = audit.verify()
    _print(f"Audit chain: {'OK' if ok else 'FAILED'} ({len(errors)} issue(s))")
    for error in errors[:20]:
        _print(f"  - {error}")
    return 0 if ok else 3


def cmd_audit_show(args: argparse.Namespace) -> int:
    entries = build_components(args)["audit"].entries(args.limit)
    if not entries:
        _print("No audit entries yet.")
        return 0
    for item in reversed(entries):
        _print(
            f"#{item.get('seq'):>5} {item.get('timestamp','')} "
            f"{item.get('event',''):<24}{item.get('decision','') or '-':<18}"
            f"{item.get('target','') or '-'}"
        )
        if item.get("reason"):
            _print(f"        {item['reason'][:160]}")
    return 0


def cmd_audit_export(args: argparse.Namespace) -> int:
    path = build_components(args)["audit"].export(args.path)
    _print(f"Audit log exported to {path}")
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    tests = ROOT / "tests"
    if not tests.is_dir():
        raise CliError(f"Test directory not found: {tests}")
    loader = unittest.TestLoader()
    suite = loader.discover(str(tests), pattern="test_*.py", top_level_dir=str(ROOT))
    runner = unittest.TextTestRunner(verbosity=2)
    return 0 if runner.run(suite).wasSuccessful() else 1


def _owner_config_path(args: argparse.Namespace) -> Path:
    return Path(getattr(args, "config", None) or (Path.cwd() / "configs" / "jambo.yaml"))


def _owner_config(args: argparse.Namespace, missing_ok: bool = True) -> Config:
    path = _owner_config_path(args)
    if not path.is_file():
        if not missing_ok:
            raise CliError(f"Configuration file not found: {path}")
        return Config.default()
    return Config.load(path)


def _audit_control(config: Config, event: str, reason: str) -> None:
    if not config.get("audit.enabled", True):
        return
    AuditLog(
        config.get("audit.path", "./data/audit.jsonl"),
        hash_chain=bool(config.get("audit.hash_chain", True)),
        fail_closed=bool(config.get("audit.fail_closed", True)),
    ).append(event, decision="granted", reason=reason)


def cmd_owner_status(args: argparse.Namespace) -> int:
    authority = OwnerAuthority(build_components(args)["config"])
    _print(f"Owner:    {authority.summary()}")
    limits = authority.limits()
    _print(
        "Limits:   workers={max_workers}  timeout={timeout_seconds}s  "
        "rate={rate_per_second}/s  ports={max_ports}  banner={max_banner_bytes}B".format(**limits)
    )
    stop = authority.stop.detail()
    if stop:
        _print(f"Stop:     {stop.get('engaged_at', '')}  {stop.get('reason', '')}")
    return 0


def _owner_toggle(args: argparse.Namespace, enabled: bool) -> int:
    path = _owner_config_path(args)
    config = _owner_config(args)
    OwnerAuthority(config).set_enabled(enabled)
    config.save(path)
    _audit_control(
        config, "owner.automation",
        f"Automated execution {'enabled' if enabled else 'disabled'} by owner.",
    )
    _print(f"Automated execution {'enabled' if enabled else 'disabled'} in {path}")
    return 0


def cmd_owner_enable(args: argparse.Namespace) -> int:
    return _owner_toggle(args, True)


def cmd_owner_disable(args: argparse.Namespace) -> int:
    return _owner_toggle(args, False)


def cmd_stop(args: argparse.Namespace) -> int:
    config = _owner_config(args)
    path = OwnerAuthority(config).engage_stop(args.reason or "")
    _audit_control(config, "execution.stopped", f"Emergency stop engaged: {path}")
    _print(f"Emergency stop engaged. New runs are blocked until resume: {path}")
    return 0


def cmd_resume(args: argparse.Namespace) -> int:
    config = _owner_config(args)
    cleared = OwnerAuthority(config).clear_stop()
    _audit_control(
        config, "execution.resumed",
        "Emergency stop cleared." if cleared else "Emergency stop was not engaged.",
    )
    _print("Emergency stop cleared; runs may continue." if cleared
           else "No emergency stop was engaged.")
    return 0


# ------------------------------------------------------------------- parser

def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--config", default=argparse.SUPPRESS,
        help="Path to jambo.yaml (otherwise built-in defaults are used)."
    )
    parser = argparse.ArgumentParser(
        prog="jambo",
        description="JAMBO v0.2 - authorized, policy-enforced security assessments.",
    )
    parser.add_argument("--version", action="version", version=f"JAMBO {__version__}")
    parser.add_argument(
        "--config", help="Path to jambo.yaml (otherwise built-in defaults are used)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("version", parents=[common], help="Show version information").set_defaults(handler=cmd_version)
    sub.add_parser("doctor", parents=[common], help="Check runtime, config, registry and audit").set_defaults(handler=cmd_doctor)

    modules = sub.add_parser("modules", parents=[common], help="List built-in modules")
    modules.add_argument("--side", choices=["offensive", "defensive", "control"])
    modules.add_argument("--category")
    modules.add_argument("--passive", action="store_true")
    modules.add_argument("--active", action="store_true")
    modules.add_argument("--text")
    modules.set_defaults(handler=cmd_modules)

    config = sub.add_parser("config", parents=[common], help="Configuration management")
    cfg_sub = config.add_subparsers(dest="config_command", required=True)
    init = cfg_sub.add_parser("init", help="Write an example config")
    init.add_argument("--path")
    init.add_argument("--force", action="store_true")
    init.set_defaults(handler=cmd_config_init)
    show = cfg_sub.add_parser("show", help="Print the effective configuration")
    show.set_defaults(handler=cmd_config_show)
    validate = cfg_sub.add_parser("validate", help="Validate a configuration file")
    validate.set_defaults(handler=cmd_config_validate)
    setting = cfg_sub.add_parser("set", help="Set a dotted configuration key")
    setting.add_argument("key")
    setting.add_argument("value")
    setting.set_defaults(handler=cmd_config_set)

    scope = sub.add_parser("scope", parents=[common], help="Scope rules")
    scope_sub = scope.add_subparsers(dest="scope_command", required=True)
    check = scope_sub.add_parser("check", help="Check one target against scope")
    check.add_argument("target")
    check.set_defaults(handler=cmd_scope_check)
    add = scope_sub.add_parser("add", help="Add include/exclude rules")
    add.add_argument("entries", nargs="+")
    add.add_argument("--exclude", action="store_true")
    add.set_defaults(handler=cmd_scope_add)

    approve = sub.add_parser("approve", parents=[common], help="Approval records")
    approve_sub = approve.add_subparsers(dest="approve_command", required=True)
    create = approve_sub.add_parser("create", help="Create an approval")
    create.add_argument("--approver", required=True)
    create.add_argument("--operations", nargs="+", required=True)
    create.add_argument("--scope", nargs="+", required=True)
    create.add_argument("--engagement", default="")
    create.add_argument("--hours", type=int, default=24)
    create.add_argument("--evidence", default="")
    create.add_argument("--id", default="")
    create.set_defaults(handler=cmd_approve_create)
    listing = approve_sub.add_parser("list", help="List approvals")
    listing.set_defaults(handler=cmd_approve_list)
    revoke = approve_sub.add_parser("revoke", help="Revoke an approval")
    revoke.add_argument("id")
    revoke.set_defaults(handler=cmd_approve_revoke)

    run = sub.add_parser("run", parents=[common], help="Run an authorized assessment")
    run.add_argument("--target", required=True)
    run.add_argument("-m", "--modules", nargs="+", required=True)
    run.add_argument("--operator", default="operator")
    run.add_argument("--engagement", default="")
    run.add_argument("--evidence", default="")
    run.add_argument("--approval", default="")
    run.add_argument("--auto-scope", action="store_true")
    run.add_argument("--ports", default="")
    run.add_argument("--dry-run", action="store_true")
    run.add_argument("--json", action="store_true")
    run.add_argument("--json-only", action="store_true", help="Print only the JSON report to stdout.")
    run.add_argument("--no-report", action="store_true")
    run.add_argument("--report-format", nargs="+", choices=["json", "markdown", "html"])
    run.set_defaults(handler=cmd_run)

    report = sub.add_parser("report", parents=[common], help="Re-render a JSON report")
    report.add_argument("report")
    report.add_argument("--format", choices=["terminal", "json", "markdown", "html"], default="terminal")
    report.set_defaults(handler=cmd_report)

    audit = sub.add_parser("audit", parents=[common], help="Audit trail")
    audit_sub = audit.add_subparsers(dest="audit_command", required=True)
    verify = audit_sub.add_parser("verify", help="Verify the hash chain")
    verify.set_defaults(handler=cmd_audit_verify)
    show = audit_sub.add_parser("show", help="Show recent audit records")
    show.add_argument("--limit", type=int, default=30)
    show.set_defaults(handler=cmd_audit_show)
    export = audit_sub.add_parser("export", help="Export audit records as JSON")
    export.add_argument("path")
    export.set_defaults(handler=cmd_audit_export)

    owner = sub.add_parser("owner", parents=[common], help="Owner controls")
    owner_sub = owner.add_subparsers(dest="owner_command", required=True)
    status = owner_sub.add_parser("status", help="Show owner authority and limits")
    status.set_defaults(handler=cmd_owner_status)
    enable = owner_sub.add_parser("enable", help="Enable automated execution")
    enable.set_defaults(handler=cmd_owner_enable)
    disable = owner_sub.add_parser("disable", help="Disable automated execution")
    disable.set_defaults(handler=cmd_owner_disable)

    stop = sub.add_parser("stop", parents=[common], help="Engage emergency stop")
    stop.add_argument("--reason", default="")
    stop.set_defaults(handler=cmd_stop)
    resume = sub.add_parser("resume", parents=[common], help="Clear emergency stop")
    resume.set_defaults(handler=cmd_resume)

    sub.add_parser("selftest", parents=[common], help="Run the unit test suite").set_defaults(handler=cmd_selftest)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (CliError, ConfigError, RegistryError, ValueError, AuditError) as exc:
        _warn(str(exc))
        return 2
    except KeyboardInterrupt:
        _warn("Interrupted.")
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
