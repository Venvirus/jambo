"""JAMBO v0.2 — a modular, policy-enforced security assessment framework.

The framework separates five concerns that were tangled together in v0.1:

* configuration (typed, validated YAML with safe defaults),
* scope and authorization (explicit decisions for every operation),
* audit (append-only, hash-chained security records),
* execution (bounded, rate-limited, observable module runs), and
* reporting (structured JSON plus human-readable summaries).

Safety boundary: all built-in modules are read-only reconnaissance or local
configuration checks. There is no exploitation, credential attacking, brute
force, flooding or evasion. Every run requires authorization and scope checks.
"""

from .models import Decision, ExecutionMode, Finding, ModuleResult, ModuleSpec, RunSummary

__version__ = "0.2.0"
__all__ = [
    "Decision",
    "ExecutionMode",
    "Finding",
    "ModuleResult",
    "ModuleSpec",
    "RunSummary",
    "__version__",
]
