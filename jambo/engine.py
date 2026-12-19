"""Bounded, observable execution of authorized modules."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from typing import Any, Callable

from .audit import AuditLog
from .auth import AuthorizationEngine
from .config import Config
from .models import AuthorizationRequest, ModuleResult, ModuleSpec, RunSummary
from .owner import EmergencyStop
from .registry import ModuleRegistry
from .scope import ScopeSet
from .utils import classify_target, friendly_error, now_iso, parse_port_spec

EventCallback = Callable[[str, Any], None]


class RateLimiter:
    """Single shared floor on request frequency across all modules."""

    def __init__(self, rate: float) -> None:
        self.minimum = 1.0 / max(0.1, rate)
        self._last = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            delay = self._last + self.minimum - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            self._last = time.monotonic()


@dataclass
class RunContext:
    config: Config
    target: str
    host: str
    scope: ScopeSet
    limiter: RateLimiter
    cancel: threading.Event = field(default_factory=threading.Event)
    ports: list[int] = field(default_factory=list)
    logger: EventCallback | None = None
    stop: EmergencyStop | None = None

    def throttle(self) -> None:
        self.limiter.wait()
        if self.stop is not None and self.stop.is_engaged():
            self.cancel.set()
            raise RuntimeError("Emergency stop engaged by owner.")
        if self.cancel.is_set():
            raise RuntimeError("Run cancelled by operator.")

    def note(self, message: str) -> None:
        if self.logger:
            self.logger("note", message)

    @property
    def timeout(self) -> int:
        return int(self.config.get("execution.timeout_seconds", 10))

    @property
    def max_banner_bytes(self) -> int:
        return int(self.config.get("modules.max_banner_bytes", 512))

    @property
    def resolver(self) -> str:
        return str(self.config.get("modules.dns_resolver", "1.1.1.1"))


@dataclass
class RunOptions:
    target: str
    keys: list[str]
    operator: str = "operator"
    engagement: str = ""
    evidence: str = ""
    approval_id: str = ""
    auto_scope: bool = False
    ports: str = ""


class ExecutionEngine:
    """Orchestrates authorization, scope, execution, audit and results."""

    def __init__(
        self,
        config: Config,
        registry: ModuleRegistry,
        scope: ScopeSet,
        auth: AuthorizationEngine,
        audit: AuditLog,
        on_event: EventCallback | None = None,
    ) -> None:
        self.config = config
        self.registry = registry
        self.scope = scope
        self.auth = auth
        self.audit = audit
        self.on_event = on_event
        self.cancel = threading.Event()
        self._active = False

    @property
    def busy(self) -> bool:
        return self._active

    def stop(self) -> None:
        self.cancel.set()

    def _emit(self, kind: str, payload: Any) -> None:
        if self.on_event:
            self.on_event(kind, payload)

    def run(self, options: RunOptions) -> RunSummary:
        if self._active:
            raise RuntimeError("An assessment is already running.")
        host, kind = classify_target(options.target)
        if not host or kind == "unknown":
            raise ValueError(f"Invalid target: {options.target!r}")
        specs = [self.registry.require(key) for key in options.keys]
        if not specs:
            raise ValueError("No modules selected.")

        stop = EmergencyStop(self.config.get("execution.stop_file", "./data/STOP"))
        enabled = bool(self.config.get("execution.enabled", True))
        if not enabled or stop.is_engaged():
            reason = (
                "Automated execution is disabled by owner control."
                if not enabled else "Emergency stop is engaged."
            )
            self.audit.append(
                "execution.blocked",
                actor=options.operator,
                target=host,
                decision="deny",
                reason=reason,
                data={"modules": [spec.key for spec in specs]},
            )
            blocked = RunSummary(
                target=host, operator=options.operator, mode=self.config.mode.value
            )
            blocked.results = [
                ModuleResult(spec.name, spec.key, host, status="denied", error=reason)
                for spec in specs
            ]
            blocked.finished_at = now_iso()
            return blocked

        active_scope = self.scope
        if options.auto_scope and not self.scope.include:
            active_scope = self.scope.with_target(host)
            self.audit.append(
                "scope.auto",
                actor=options.operator,
                target=host,
                reason="Exact target added to an empty scope for this run only.",
            )

        ports = parse_port_spec(
            options.ports or "", int(self.config.get("modules.max_ports", 200))
        ) if any(spec.operation == "network.connect" for spec in specs) else []

        ctx = RunContext(
            config=self.config,
            target=options.target,
            host=host,
            scope=active_scope,
            limiter=RateLimiter(float(self.config.get("execution.rate_per_second", 4))),
            ports=ports,
            logger=self._emit,
            stop=stop,
        )
        summary = RunSummary(
            target=host,
            operator=options.operator,
            mode=self.config.mode.value,
        )
        self.cancel.clear()
        self._active = True
        workers = max(1, int(self.config.get("execution.max_workers", 8)))
        timeout = int(self.config.get("execution.timeout_seconds", 10)) + 10
        try:
            with ThreadPoolExecutor(max_workers=min(workers, 4), thread_name_prefix="jambo") as pool:
                for index, spec in enumerate(specs, start=1):
                    if stop.is_engaged() and not self.cancel.is_set():
                        self.cancel.set()
                        self.audit.append(
                            "execution.stopped",
                            actor=options.operator,
                            target=host,
                            decision="stop",
                            reason="Emergency stop engaged during run.",
                        )
                    if self.cancel.is_set():
                        summary.results.append(
                            ModuleResult(
                                spec.name, spec.key, host, status="skipped",
                                error="Emergency stop engaged." if stop.is_engaged()
                                else "Run cancelled.",
                            )
                        )
                        continue
                    self._emit("progress", (index, len(specs), spec.name))
                    result = self._execute(
                        pool, timeout, spec, options, ctx, active_scope
                    )
                    summary.results.append(result)
                    self._emit("result", result)
                    if (
                        result.status == "error"
                        and self.config.get("execution.stop_on_error", False)
                    ):
                        break
        finally:
            self._active = False
            summary.finished_at = now_iso()
            self.audit.append(
                "run.finished",
                actor=options.operator,
                target=host,
                decision="complete",
                data={"modules": len(summary.results), "score": summary.score},
            )
        return summary

    def _execute(
        self,
        pool: ThreadPoolExecutor,
        timeout: int,
        spec: ModuleSpec,
        options: RunOptions,
        ctx: RunContext,
        scope: ScopeSet,
    ) -> ModuleResult:
        request = AuthorizationRequest(
            target=ctx.host,
            operation=spec.operation,
            module=spec.key,
            operator=options.operator,
            engagement=options.engagement,
            evidence=options.evidence,
            approval_id=options.approval_id,
            mode=self.config.mode,
            impact=spec.impact,
        )
        started = time.monotonic()
        decision = self.auth.authorize(
            request,
            lambda target, local: scope.check(target, allow_local=local),
        )
        if not decision.allowed:
            self.audit.append(
                "module.blocked",
                actor=options.operator,
                target=ctx.host,
                operation=spec.operation,
                decision=decision.decision.value,
                reason=decision.reason,
                data={"module": spec.key},
            )
            return ModuleResult(
                module=spec.name, key=spec.key, target=ctx.host,
                status="denied", error=decision.reason,
            )

        try:
            future = pool.submit(spec.runner, ctx)
            result = future.result(timeout=timeout)
            if not isinstance(result, ModuleResult):
                result = ModuleResult(
                    spec.name, spec.key, ctx.host, status="error",
                    error="Module returned an unexpected value.",
                )
        except FutureTimeout:
            result = ModuleResult(
                spec.name, spec.key, ctx.host, status="error",
                error=f"Module exceeded its {timeout}s execution budget.",
            )
        except Exception as exc:  # noqa: BLE001 - keep the run observable
            result = ModuleResult(
                spec.name, spec.key, ctx.host, status="error",
                error=friendly_error(exc),
            )
        result.duration_ms = int((time.monotonic() - started) * 1000)
        for finding in result.findings:
            finding.validate()
        self.audit.append(
            "module.finished",
            actor=options.operator,
            target=ctx.host,
            operation=spec.operation,
            decision=result.status,
            reason=result.error[:300],
            data={
                "module": spec.key,
                "findings": len(result.findings),
                "duration_ms": result.duration_ms,
                "approval_id": decision.approval_id,
            },
        )
        return result
