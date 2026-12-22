"""Typed SSH honeypot probe telemetry models and CEF/JSONL serializers."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class SshProbeEvent:
    timestamp: str
    source_ip: str
    source_port: int
    client_banner: str
    username: str
    password_len: int
    event_type: str  # BANNER_PROBE, AUTH_ATTEMPT, DISCONNECT
    mitre_technique: str = "T1110"
    session_id: str = ""

    def fingerprint(self) -> str:
        raw = f"{self.source_ip}|{self.client_banner.strip()}|{self.username}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint()
        return d

    def to_jsonl(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    def to_cef(self, severity: int = 6) -> str:
        banner_clean = self.client_banner.replace("|", "_").replace("\n", " ").strip()
        return (
            f"CEF:0|RoadwiseSec|SshDecoyHoneypot|1.0.0|{self.event_type}|"
            f"SSH Decoy Probe ({self.mitre_technique})|{severity}|"
            f"src={self.source_ip} spt={self.source_port} suser={self.username} "
            f"cs1Label=ClientBanner cs1={banner_clean} cs2Label=Fingerprint cs2={self.fingerprint()}"
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SshProbeEvent:
        return cls(
            timestamp=str(data["timestamp"]),
            source_ip=str(data["source_ip"]),
            source_port=int(data.get("source_port", 0)),
            client_banner=str(data.get("client_banner", "")),
            username=str(data.get("username", "")),
            password_len=int(data.get("password_len", 0)),
            event_type=str(data.get("event_type", "AUTH_ATTEMPT")),
            mitre_technique=str(data.get("mitre_technique", "T1110")),
            session_id=str(data.get("session_id", "")),
        )
