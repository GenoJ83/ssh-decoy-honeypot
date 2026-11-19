"""Domain-specific incident response playbook lookup and Markdown brief renderer for ssh-decoy-honeypot."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PlaybookStep:
    technique_id: str
    title: str
    action: str


PLAYBOOKS: dict[str, PlaybookStep] = {
    'T1110.001': PlaybookStep('T1110.001', 'Block Brute-Force Source IP', 'Add source IP to edge firewall drop-set and verify SSH key-only auth on real hosts.'),
    'T1110.003': PlaybookStep('T1110.003', 'Mitigate Password Spraying', 'Enable account lockout thresholds and audit targeted usernames across identity providers.'),
    'T1595': PlaybookStep('T1595', 'Track Automated Scanner Fingerprints', 'Correlate client SSH banner hashes with threat intel feeds and sensor telemetry.'),
}


def lookup_playbook(technique_id: str) -> PlaybookStep:
    tid = technique_id.upper()
    if tid in PLAYBOOKS:
        return PLAYBOOKS[tid]
    return PlaybookStep(tid, "Standard SOC Triage", "Verify source context, collect logs, and escalate to incident response team.")


def render_markdown_brief(title: str, techniques: list[str]) -> str:
    lines = [f"# Incident Response Brief: {title}", "", "## Recommended Containment & Remediation", ""]
    for tid in sorted(set(techniques)):
        step = lookup_playbook(tid)
        lines.append(f"- **{step.technique_id} — {step.title}**: {step.action}")
    return "\n".join(lines) + "\n"
