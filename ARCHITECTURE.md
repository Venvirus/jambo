# JAMBO v0.2 architecture

## Why a rewrite

v0.1 had three working modules and four declared execution modes, but the YAML
config was never loaded, `doctor` reported `runtime/runtime` instead of the real
OS/architecture, scope matching was exact-only, and audit errors were ignored.
v0.2 fixes those defects by separating concerns instead of adding features on
top of an unreliable foundation.

## Confirmed operating model

Three decisions drive the design:

1. **Supervised autonomy.** Routine work is automatic inside approved scope and
   limits; sensitive work needs a recorded approval; intrusive work needs an
   explicit owner approval, evidence and a controlled environment; prohibited
   work is never executed.
2. **Balanced offensive and defensive development.** Both domains have equal
   status in the registry, policy and roadmap. The intelligence layer will join
   their findings rather than treating defence as an afterthought.
3. **Owner-authorised mode with boundaries.** An owner can approve campaigns and
   reduce repeated prompts, disable automation, stop all work and set limits.
   Ownership never bypasses scope, approvals, impact gates or audit.

| Impact | Policy action | Examples in the current build |
|---|---|---|
| `routine` | `auto` | DNS, RDAP/CT, host audit, file integrity |
| `sensitive` | `approval` | TLS handshake, TCP connect, security-event reading |
| `intrusive` | `explicit` | reserved for isolated lab validation |
| `prohibited` | `deny` | destructive or unrestricted operations |

## Request lifecycle

```
CLI / API
   |
   v
Config (validated YAML, defaults, env overrides)
   |
   v
ScopeSet -----> OwnerAuthority -----> AuthorizationEngine -----> AuditLog
   |                   |                       |
   +-------------------+-----------------------+
                       v
              ExecutionEngine (registry, impact gates, rate limit, stop file, events)
                       v
              ModuleResult + Finding[]
                       v
                   Reporter (JSON / Markdown / HTML / terminal)
```

1. **Config** is loaded once. Invalid values fail before any module runs.
2. **Scope** normalizes URLs, IPs and domains. Exclusions win; wildcards match
   subdomains only; private addresses require explicit opt-in.
3. **Owner authority** resolves owner identity, the automation kill switch and
   optional per-module permissions.
4. **Authorization** checks scope, operation policy, impact class and approvals
   (or a manual token), checks the approval's own scope and expiry, then emits
   an audited `allow`, `deny` or `require_approval` decision.
5. **Execution** refuses to start unless authorization allowed the operation.
   Modules run with a shared rate limiter, an execution budget, cancellation and
   a stop-file check before network activity. Every start, finish and block is
   audited.
6. **Reporting** turns findings into a weighted score (Critical 25 … Info 1,
   capped at 100), de-duplicated next actions and exportable reports.

## Defects fixed from v0.1

| v0.1 issue | v0.2 fix |
|---|---|
| YAML example never loaded | `Config.load()` with defaults, merge, validation and env overrides |
| `doctor` printed `runtime/runtime` | `platform.python_version()`, `platform.platform()`, `platform.machine()` |
| Mode not enforced | Four modes implemented in `AuthorizationEngine` |
| Approval too simplistic | Time-limited approvals with operation/scope/engagement/owner checks |
| Audit errors ignored | `fail_closed` + `AuditError`; hash chain verifies edits/reordering |
| Exact-only domain scope | Controlled subdomain, wildcard, CIDR, exclusion and private-address rules |
| Registry only registered | Metadata validation, duplicate rejection, grouping and search |
| No runtime owner control | `owner enable/disable`, per-module permissions and `stop`/`resume` sentinel |

## Module contract

A module exports a `SPEC` dictionary and a `run(ctx) -> ModuleResult` function.
`build_registry()` registers all of them. Every spec declares an `impact` used by
the control plane. The engine supplies a `RunContext` with the normalized host,
resolved scope, rate limiter, cancellation event, stop flag, port list and
configuration access. Modules must never write to targets and must respect
`ctx.throttle()` before network requests.

## Safety model

Authorization is checked per module, not per run, so a partially approved set
still blocks unapproved operations. An approval for one operation never
authorises an unrelated one. Network-capable modules (`recon.tls`,
`network.connect`) are marked active and sensitive; `network.connect` also
requires an approval in the shipped policy. Port counts are capped
(`modules.max_ports`) and banners are truncated (`modules.max_banner_bytes`).
The owner kill switch and stop file are checked before a run and before each
network request. No module accepts a payload, credential, exploit or command to
run on a target.

## Testing

`python jambo.py selftest` runs 63 unit tests covering configuration, scope,
audit tamper detection, impact gates, owner controls, authorization decisions,
registry validation, engine gating and report rendering. Network modules are
tested at the wire-format level only; they are never pointed at a live system by
the test suite.
