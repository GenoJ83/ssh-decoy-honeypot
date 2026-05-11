"""SSH honeypot telemetry aggregator and MITRE ATT&CK T1110 campaign classifier."""
from __future__ import annotations

import json
import pathlib
from collections import Counter, defaultdict
from typing import Any

from src.core.events import SshProbeEvent

KNOWN_SCANNER_TOKENS = ("zgrab", "masscan", "libssh", "paramiko", "go-ssh", "asyncssh", "scanner")


class SshTelemetryAnalyzer:
    """Aggregates SSH decoy JSONL logs into per-IP threat profiles and campaign verdicts."""

    @staticmethod
    def load_jsonl(path: str | pathlib.Path) -> list[SshProbeEvent]:
        events: list[SshProbeEvent] = []
        for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s:
                continue
            events.append(SshProbeEvent.from_dict(json.loads(s)))
        return events

    @staticmethod
    def analyze(events: list[SshProbeEvent], brute_threshold: int = 4) -> dict[str, Any]:
        by_ip: dict[str, list[SshProbeEvent]] = defaultdict(list)
        usernames: Counter[str] = Counter()
        banners: Counter[str] = Counter()

        for ev in events:
            by_ip[ev.source_ip].append(ev)
            if ev.username:
                usernames[ev.username] += 1
            if ev.client_banner:
                banners[ev.client_banner] += 1

        profiles: list[dict[str, Any]] = []
        for ip, evs in sorted(by_ip.items(), key=lambda kv: len(kv[1]), reverse=True):
            unique_users = sorted({e.username for e in evs if e.username})
            is_scanner = any(
                any(tok in e.client_banner.lower() for tok in KNOWN_SCANNER_TOKENS)
                for e in evs
            )
            tactics: list[str] = []
            if len(unique_users) >= 3:
                tactics.append("PASSWORD_SPRAYING (T1110.003)")
            if len(evs) >= brute_threshold:
                tactics.append("BRUTE_FORCE (T1110.001)")
            if is_scanner:
                tactics.append("AUTOMATED_SCANNER (T1595)")

            risk_score = min(100, len(evs) * 12 + len(unique_users) * 10 + (20 if is_scanner else 0))
            severity = "CRITICAL" if risk_score >= 80 else ("HIGH" if risk_score >= 55 else ("MEDIUM" if risk_score >= 30 else "LOW"))
            profiles.append({
                "source_ip": ip,
                "event_count": len(evs),
                "unique_usernames": unique_users,
                "severity": severity,
                "risk_score": risk_score,
                "classifications": tactics or ["LOW_VOLUME_PROBE"],
            })

        return {
            "total_events": len(events),
            "unique_source_ips": len(by_ip),
            "top_usernames": usernames.most_common(5),
            "top_banners": banners.most_common(5),
            "attacker_profiles": profiles,
            "high_risk_ips": [p["source_ip"] for p in profiles if p["severity"] in ("HIGH", "CRITICAL")],
        }
