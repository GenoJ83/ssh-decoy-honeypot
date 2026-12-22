"""Comprehensive unit, live asyncio socket, and CLI tests for ssh-decoy-honeypot."""
from __future__ import annotations

import asyncio
import json
import subprocess
import sys

from src.core.events import SshProbeEvent
from src.decoy.server import AsyncSshDecoyServer
from src.engine.analyzer import SshTelemetryAnalyzer


def test_event_fingerprint_jsonl_and_cef():
    ev = SshProbeEvent("2026-12-20T00:00:00Z", "198.51.100.1", 55000, "SSH-2.0-Paramiko", "root", 8, "AUTH_ATTEMPT")
    assert len(ev.fingerprint()) == 12
    reloaded = SshProbeEvent.from_dict(json.loads(ev.to_jsonl()))
    assert reloaded.username == "root"
    cef = ev.to_cef()
    assert cef.startswith("CEF:0|RoadwiseSec|SshDecoyHoneypot|1.0.0|AUTH_ATTEMPT")


def test_analyzer_classifies_brute_force_and_spray():
    events = SshTelemetryAnalyzer.load_jsonl("examples/sample_ssh_events.jsonl")
    rep = SshTelemetryAnalyzer.analyze(events)
    assert rep["total_events"] == 5
    assert "198.51.100.24" in rep["high_risk_ips"]
    top = rep["attacker_profiles"][0]
    assert "PASSWORD_SPRAYING (T1110.003)" in top["classifications"]
    assert "BRUTE_FORCE (T1110.001)" in top["classifications"]
    assert "AUTOMATED_SCANNER (T1595)" in top["classifications"]


def test_live_localhost_asyncio_decoy_captures_probe(tmp_path):
    log_file = tmp_path / "capture.jsonl"

    async def _run() -> list[SshProbeEvent]:
        srv = AsyncSshDecoyServer(host="127.0.0.1", port=0, log_path=log_file)
        port = await srv.start()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            banner = (await r.readline()).decode("utf-8")
            assert banner.startswith("SSH-2.0-")
            w.write(b"SSH-2.0-zgrab2\r\nAUTH root demo123\r\n")
            await w.drain()
            reply = (await r.readline()).decode("utf-8")
            assert "Permission denied" in reply
            w.close()
            await w.wait_closed()
            await asyncio.sleep(0.05)
        finally:
            await srv.stop()
        return srv.captured_events

    captured = asyncio.run(_run())
    assert len(captured) == 1
    assert captured[0].username == "root"
    assert log_file.exists() and "zgrab2" in log_file.read_text(encoding="utf-8")


def test_cli_analyze_cef_json_and_simulate():
    p_json = subprocess.run(
        [sys.executable, "-m", "src.cli", "analyze", "--input", "examples/sample_ssh_events.jsonl", "--json"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(p_json.stdout)["unique_source_ips"] == 2

    p_cef = subprocess.run(
        [sys.executable, "-m", "src.cli", "analyze", "--input", "examples/sample_ssh_events.jsonl", "--format", "cef"],
        capture_output=True, text=True, check=True,
    )
    assert p_cef.stdout.count("CEF:0|") == 5

    p_sim = subprocess.run(
        [sys.executable, "-m", "src.cli", "simulate", "--json"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(p_sim.stdout)["captured_count"] == 3


def test_cli_inprocess_coverage(tmp_path):
    from src.cli import main as cli_main

    assert cli_main(["analyze", "--input", "examples/sample_ssh_events.jsonl"]) == 0
    assert cli_main(["analyze", "--input", "examples/sample_ssh_events.jsonl", "--json"]) == 0
    assert cli_main(["analyze", "--input", "examples/sample_ssh_events.jsonl", "--format", "cef"]) == 0
    assert cli_main(["simulate"]) == 0
    assert cli_main(["simulate", "--json"]) == 0
    assert cli_main(["serve", "--host", "127.0.0.1", "--port", "0", "--log", str(tmp_path / "s.jsonl"), "--duration", "0.05"]) == 0
