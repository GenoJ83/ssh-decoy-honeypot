# SSH Decoy Honeypot & Threat Telemetry Analyzer

[![CI](https://github.com/GenoJ83/ssh-decoy-honeypot/actions/workflows/ci.yml/badge.svg)](https://github.com/GenoJ83/ssh-decoy-honeypot/actions)
[![Release](https://img.shields.io/badge/release-v1.0.0-brightgreen)](https://github.com/GenoJ83/ssh-decoy-honeypot/releases/tag/v1.0.0)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A **zero-dependency, low-interaction SSH deception honeypot** and **telemetry analytics CLI** built for defensive security teams, blue-team labs, and SIEM pipelines. Safely captures SSH-2.0 client banners and authentication probes on an isolated TCP listener (`127.0.0.1` by default), classifies brute-force and password-spraying campaigns, and exports structured **JSONL** and **CEF** telemetry.

> **Defensive Use Only:** Listeners bind strictly to `127.0.0.1` by default and never expose a real shell or OS command execution. Deploy externally only on isolated, authorized deception sensors.

---

## Table of Contents

- [Architecture & Telemetry Flow](#architecture--telemetry-flow)
- [Key Capabilities](#key-capabilities)
- [Installation](#installation)
- [CLI Reference & Quickstart](#cli-reference--quickstart)
- [Captured Threat Report Output](#captured-threat-report-output)
- [Detection & Classification Matrix](#detection--classification-matrix)
- [Project Structure](#project-structure)
- [Testing & CI Quality Gates](#testing--ci-quality-gates)
- [Contributing & Security](#contributing--security)

---

## Architecture & Telemetry Flow

```mermaid
flowchart LR
    Probe["SSH Scanner / Brute-Force Probe"] -->|"TCP Handshake"| Listener["AsyncSshDecoyServer (127.0.0.1:2222)"]
    Listener -->|"SSH-2.0 Banner + Deny"| Probe
    Listener --> Event["SshProbeEvent + SHA-256 Fingerprint"]
    Event --> JSONL["JSONL Telemetry Log"]
    Event --> CEF["CEF v0 SIEM Feed"]
    JSONL --> Analyzer["SshTelemetryAnalyzer"]
    Analyzer --> Report["Per-IP Risk Score & ATT&CK Classification"]
```

---

## Key Capabilities

- **Asyncio Low-Interaction Decoy (`src/decoy/server.py`)**: Advertises a realistic `SSH-2.0-OpenSSH_8.9p1` banner, reads incoming client handshake/auth probes with bounded timeouts, logs structured telemetry, and denies access cleanly without invoking any shell.
- **Deterministic Session Fingerprinting (`src/core/events.py`)**: Computes SHA-256 fingerprints across source IP, client banner, and targeted username for cross-session correlation.
- **Automated Campaign Classification (`src/engine/analyzer.py`)**: Scores each source IP (`0–100`) and tags **Brute Force (`T1110.001`)**, **Password Spraying (`T1110.003`)**, and **Automated Scanner (`T1595`)** client strings (`libssh`, `paramiko`, `zgrab`, `masscan`).
- **SIEM-Ready Telemetry Exports**: Emits sorted **JSONL**, **Common Event Format (`CEF:0`)**, and terminal triage tables.
- **Built-In Self-Contained Lab Simulation**: Run `ssh-decoy simulate` to exercise live localhost TCP captures in CI or offline workshops.

---

## Installation

```bash
git clone https://github.com/GenoJ83/ssh-decoy-honeypot.git
cd ssh-decoy-honeypot

python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

---

## CLI Reference & Quickstart

```bash
# 1. Analyze sample SSH honeypot telemetry (RFC 5737 TEST-NET IPs)
python -m src.cli analyze --input examples/sample_ssh_events.jsonl

# 2. Export SIEM-compatible CEF events
python -m src.cli analyze --input examples/sample_ssh_events.jsonl --format cef

# 3. Run a self-contained localhost TCP decoy simulation
python -m src.cli simulate

# 4. Start the localhost SSH decoy listener for 30 seconds
python -m src.cli serve --host 127.0.0.1 --port 2222 --log captures.jsonl --duration 30
```

| Subcommand | Flags | Description |
|---|---|---|
| `analyze` | `--input`, `--format table\|json\|cef`, `--json` | Aggregate JSONL captures into per-IP risk scores & ATT&CK tags |
| `simulate` | `--json` | Spin up an ephemeral localhost listener and replay 3 synthetic probes |
| `serve` | `--host` (`127.0.0.1`), `--port` (`2222`), `--log`, `--duration` | Run the live asyncio SSH banner deception listener |

---

## Captured Threat Report Output

Running `python -m src.cli analyze --input examples/sample_ssh_events.jsonl`:

```text
SSH Decoy Threat Report (examples/sample_ssh_events.jsonl — 5 events, 2 IPs)
  [CRITICAL] 198.51.100.24   score=100 events= 4 users=4 -> PASSWORD_SPRAYING (T1110.003), BRUTE_FORCE (T1110.001), AUTOMATED_SCANNER (T1595)
  [LOW     ] 203.0.113.77    score= 22 events= 1 users=1 -> LOW_VOLUME_PROBE
```

---

## Detection & Classification Matrix

| Classification | MITRE ATT&CK | Trigger Condition |
|---|---|---|
| `BRUTE_FORCE` | `T1110.001` | Source IP exceeds configurable attempt threshold (`>= 4`) |
| `PASSWORD_SPRAYING` | `T1110.003` | Source IP probes `>= 3` distinct usernames |
| `AUTOMATED_SCANNER` | `T1595` | Client banner matches known automation libraries (`libssh`, `zgrab`, `paramiko`, `masscan`) |

---

## Project Structure

```text
ssh-decoy-honeypot/
├── .github/workflows/ci.yml           # Python 3.10–3.12 matrix (Ruff, Mypy strict, Pytest >=85% cov)
├── examples/sample_ssh_events.jsonl   # Sanitized RFC 5737 telemetry fixture
├── src/
│   ├── cli.py                         # `ssh-decoy` CLI (`serve`, `analyze`, `simulate`)
│   ├── core/events.py                 # SshProbeEvent model, SHA-256 fingerprinting & CEF export
│   ├── decoy/server.py                # Localhost-safe asyncio SSH-2.0 banner listener
│   └── engine/analyzer.py             # Per-IP risk scoring & ATT&CK campaign classifier
├── tests/test_ssh_decoy.py            # Unit, live asyncio socket & CLI E2E test suite
└── pyproject.toml
```

---

## Testing & CI Quality Gates

```bash
ruff check src/ tests/
mypy src/
PYTHONPATH=. pytest --cov=src --cov-report=term-missing --cov-fail-under=85 tests/
```

---

## Contributing & Security

- Contribution guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Responsible disclosure & scope: [SECURITY.md](SECURITY.md)
- License: [MIT License](LICENSE)

---

## Enterprise SIEM, ATT&CK & Policy Governance Modules

In addition to the core CLI, `ssh-decoy-honeypot` ships composable defensive modules under `src/`:

- **`src/siem/`**: Elastic Common Schema (`ECS 8.11`), RFC 5424 structured syslog (`format_rfc5424`), and sliding-window `AlertDeduplicator` to suppress scan storms.
- **`src/threat_intel/`**: IPv4/IPv6 `CidrAllowlist`, `classify_ip_scope()`, **MITRE ATT&CK Navigator v4.5** layer JSON generator (`build_attack_layer`), and `CompositeRiskScorer` (`P1`–`P4` SLA routing).
- **`src/policy/`**: Time-bounded auditable `WaiverRegistry` and SHA-256 `BaselineDiffGate` for failing CI only on net-new regressions.
- **`src/remediation/`**: Domain incident-response playbooks (`lookup_playbook`, `render_markdown_brief`).
- **`docs/`**: [STRIDE Threat Model](docs/THREAT_MODEL.md), [ADRs](docs/adr/ADR-001-zero-dependency-architecture.md), and [CHANGELOG.md](CHANGELOG.md).
