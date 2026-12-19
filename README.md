# G-JAMBO

**JAMBO v0.2 - a modular, policy-enforced security assessment CLI.**

G-JAMBO is the terminal interface for JAMBO, a Python 3.12 framework for
authorized reconnaissance and local defensive checks. It combines explicit
scope rules, impact-based approvals, owner controls, tamper-evident audit
records, bounded module execution and report generation.

> **Authorized use only.** JAMBO is not a full exploitation toolkit. It does
> not implement exploits, credential attacks, arbitrary payloads, privilege
> escalation, flooding or evasion. Its bounded active checks require
> authorization and in-scope targets.

## Quick start

From the project directory, install the Python dependencies and verify the
installation:

```powershell
cd D:\JAMBO-v02\JAMBO-v02
python -m pip install -r requirements.txt
python jambo.py version
python jambo.py doctor
python jambo.py modules
python jambo.py config init
python jambo.py --config configs\jambo.yaml config validate
python jambo.py owner status
python jambo.py selftest
```

`config init` creates `configs\jambo.yaml`. Review it before use; by default
there is no included target scope, private targets are disabled, and auditing
is fail-closed. Pass `--config` before the command (or immediately after a
top-level command such as `config`).

### First authorized assessment

Replace `<authorized-domain>` with a domain explicitly covered by your
engagement authorization. Add it to the configured scope, then preview the
routine DNS and public domain-information checks:

```powershell
python jambo.py --config configs\jambo.yaml scope add <authorized-domain>
python jambo.py --config configs\jambo.yaml scope check <authorized-domain>
python jambo.py --config configs\jambo.yaml run --target <authorized-domain> `
  -m recon.dns.records recon.domain.intel --dry-run
```

If the preview is allowed, remove `--dry-run` to execute. The modules contact
DNS and the configured public RDAP/certificate-transparency services. Use
`python jambo.py modules` to inspect other available checks first.

Sensitive modules (TLS inspection, TCP port checks and local security-event
collection) require a recorded approval in the default supervised mode. Create
an approval for only the operation and scope you have permission to assess,
then use the returned approval ID:

```powershell
python jambo.py --config configs\jambo.yaml approve create --approver <approver> `
  --operations recon.tls --scope <authorized-domain> `
  --engagement "<engagement-name>" --hours 24 --evidence "<authorization-reference>"
python jambo.py --config configs\jambo.yaml run --target <authorized-domain> `
  -m recon.tls.config --engagement "<engagement-name>" --approval <approval-id> --dry-run
```

Remove `--dry-run` only after confirming the preview. The `--auto-scope` option
is intended for a one-run exact target when the configured include scope is
empty; it does not bypass exclusions, private-target rules or authorization.

## Commands

### Terminal styling

The CLI uses a compact `G-JAMBO` header and color accents in interactive
terminals. Set `NO_COLOR=1` to disable ANSI color; color is also omitted when
output is redirected, keeping logs and machine-readable output clean.

| Command | Purpose |
|---|---|
| `version` | Version and module count |
| `doctor` | Runtime, configuration, registry and audit integrity checks |
| `modules [--side --category --passive/--active --text]` | List/filter modules |
| `config init/show/validate/set` | Manage validated YAML configuration |
| `scope check/add` | Evaluate and edit include/exclude rules |
| `approve create/list/revoke` | Manage time-limited approval records |
| `owner status/enable/disable` | Owner identity, limits and automation kill switch |
| `stop --reason` / `resume` | Engage/clear the cross-process emergency stop |
| `run --target -m ... [--dry-run]` | Authorized, audited assessment |
| `report <file.json> --format ...` | Re-render a saved report |
| `audit verify/show/export` | Inspect and verify the hash-chained audit log |
| `selftest` | Run the unit test suite |

Global `--config path\to\jambo.yaml` may be placed before the subcommand.

## Execution modes

| Mode | Gate |
|---|---|
| `manual` | Each run needs an explicit confirmation token (`--evidence`) |
| `supervised` | Routine operations run automatically in scope; sensitive operations need a recorded approval |
| `automatic` | Pre-approved engagement policy covers operations within configured limits |
| `owner_authorized` | Owner approver plus supporting evidence; expiry enforced |

Every operation is also classified by impact. This is the "supervised autonomy"
decision made concrete:

| Impact | Execution policy | Built-in examples |
|---|---|---|
| `routine` | Automatic inside approved scope and limits | DNS, RDAP/CT, host audit, file integrity |
| `sensitive` | Recorded approval required | TLS handshake, TCP connect, local security events |
| `intrusive` | Explicit owner approval + evidence + `controlled_environment: true` | reserved for future lab-only validation |
| `prohibited` | Always denied | no module may register destructive work |

Operations listed in `policy.approval_required_for` always need an approval, and
`policy.module_permissions` can disable any module for an owner. Exclusions
always win over inclusions, and wildcard rules never expand to the apex domain.

Owner authority controls JAMBO, not external targets: `owner disable` blocks all
runs, and `stop` writes a sentinel file that every worker checks before network
activity. Both are recorded in the hash-chained audit log.

## Modules (7)

“Offensive” in the table means reconnaissance; it does not imply exploitation.

| Key | Side | Impact | What it does |
|---|---|---|---|
| `recon.dns.records` | offensive | routine | A/AAAA/MX/NS/TXT/SOA/CNAME, DNSSEC and wildcard checks (UDP DNS, no target service contact) |
| `recon.domain.intel` | offensive | routine | Public RDAP data and certificate-transparency counts |
| `recon.tls.config` | offensive | sensitive | TLS certificate, protocol, cipher and ALPN inspection |
| `network.connect.ports` | offensive | sensitive | Bounded TCP connect checks and short banners; requires approval |
| `defensive.host.config` | defensive | routine | Local OS, firewall, password-age and update settings |
| `defensive.integrity.files` | defensive | routine | SHA-256 baseline/verify manifest for configured paths |
| `defensive.events.auth` | defensive | sensitive | Bounded local authentication-event summary; requires approval |

Plus the control plane itself: scope parsing, policy evaluation, approvals and
audit (`control` side is reserved for future control modules).

The file-integrity module creates its configured baseline manifest locally the
first time it runs; later runs compare files against that manifest. It does not
modify the files being measured.

## Audit integrity

`data/audit.jsonl` is append-only JSONL. Each record contains a SHA-256 hash of
its canonical content plus the previous record's hash. `audit verify`
recomputes the chain and detects edits, deletions and reordering. With
`audit.fail_closed: true` (the default), a module never runs if its decision
cannot be written to the audit log.

## Reports

Every run writes JSON, Markdown and HTML reports to `reports/` by default.
`--json` prints the full report to stdout and `--no-report` disables file output.

## Layout

```
JAMBO-v02/
  jambo.py                 launcher
  jambo/                   framework package
    config.py              validated YAML configuration
    scope.py               include/exclude scope engine
    auth.py                policy, approvals and decisions
    owner.py               owner authority and emergency stop
    audit.py               hash-chained JSONL audit
    engine.py              bounded execution engine
    registry.py            validated module registry
    reporting.py           JSON/Markdown/HTML/terminal reports
    cli.py                 command-line interface
    models.py, utils.py    shared types and helpers
    modules/               built-in read-only modules
  configs/jambo.example.yaml
  tests/                   unittest suite
  ARCHITECTURE.md          design notes
```

## ARTEX-inspired roadmap

The ARTEX-CLI prototype had working system, project, scope, agent, tool, finding
and report views. Its advanced offensive modules, orchestration and integrations
were proposed — not working features. This roadmap records possible future
directions, not promises that those features are implemented.

| ARTEX idea | JAMBO treatment |
|---|---|
| Advanced recon, asset graph, tech fingerprinting | Extend the module registry; feed a shared asset model (planned) |
| Vulnerability research and CVE correlation | Add an intelligence module that correlates module output with advisories (planned) |
| Controlled proof-of-concept validation | `intrusive` impact class: lab-only, owner approval, evidence, controlled environment |
| Password auditing / offline hash checks | Local, supplied-hash-only module with no target logins (planned) |
| Web/API attack simulation | Controlled test cases, never arbitrary payloads; starts as passive header/config checks |
| Active Directory and privilege assessment | Read-only identity-configuration collection first; no changes to directory objects |
| Wireless auditing | Local interface observation; no injection or deauthentication |
| Red-team/blue-team simulation | Scenario runner that emits safe test events and measures detections |
| Multi-agent orchestration | Task-scoped agents with their own permissions, limits and cancellation |
| Digital forensics | Evidence hashing, metadata extraction and timeline already aligned with the audit chain |

The roadmap is a list of ideas, not implemented capabilities. Any future
validation feature would need to remain limited to explicitly authorized,
controlled environments and the same scope, impact, approval, owner, rate,
timeout, concurrency, emergency-stop and tamper-evident-audit controls.
Unrestricted exploitation, credential attacks, evasion and destructive
operations are out of scope.

## Safety boundary

JAMBO enforces authorization, scope validation, a shared rate limiter, bounded
ports, short banners, timeouts and an emergency stop. DNS/RDAP/certificate
transparency queries are limited to their relevant modules and in-scope
domains. The TCP module makes bounded connection checks and may send a minimal
HTTP `HEAD` request to identify a banner; it does not send arbitrary payloads
or credentials. Local defensive modules read host settings, logs and files;
the integrity module writes only its local baseline manifest. Owner-authorized
mode can reduce repeated prompts inside an approved engagement, but it does not
remove scope, impact, audit or execution limits.
