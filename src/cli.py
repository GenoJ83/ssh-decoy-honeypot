"""CLI entrypoint (`ssh-decoy`) for running, simulating, and analyzing the SSH deception honeypot."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys

from src import __version__
from src.decoy.server import AsyncSshDecoyServer
from src.engine.analyzer import SshTelemetryAnalyzer


async def _run_simulation() -> list[dict[str, object]]:
    srv = AsyncSshDecoyServer(host="127.0.0.1", port=0)
    port = await srv.start()
    probes = [
        ("SSH-2.0-libssh_0.9.6", "AUTH root winter2026"),
        ("SSH-2.0-Paramiko_3.4.0", "AUTH admin password123"),
        ("SSH-2.0-Go-SSH-Scanner", "AUTH ubuntu ubuntu"),
    ]
    try:
        for banner, auth_line in probes:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            await reader.readline()
            writer.write(f"{banner}\r\n{auth_line}\r\n".encode("utf-8"))
            await writer.drain()
            await reader.readline()
            writer.close()
            await writer.wait_closed()
        await asyncio.sleep(0.05)
    finally:
        await srv.stop()
    return [e.to_dict() for e in srv.captured_events]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ssh-decoy", description="Defensive SSH Banner & Auth Deception Honeypot")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_an = sub.add_parser("analyze", help="Analyze captured SSH honeypot JSONL telemetry")
    p_an.add_argument("--input", "-i", required=True, help="Path to JSONL telemetry log")
    p_an.add_argument("--format", choices=["table", "json", "cef"], default="table")
    p_an.add_argument("--json", action="store_true")

    p_sim = sub.add_parser("simulate", help="Run a self-contained localhost honeypot probe simulation")
    p_sim.add_argument("--json", action="store_true")

    p_srv = sub.add_parser("serve", help="Start localhost-safe SSH decoy listener")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=2222)
    p_srv.add_argument("--log", default="ssh_honeypot.jsonl")
    p_srv.add_argument("--duration", type=float, default=0.0, help="Auto-stop after N seconds (0 = indefinite)")

    args = parser.parse_args(argv)

    if args.command == "analyze":
        events = SshTelemetryAnalyzer.load_jsonl(args.input)
        fmt = "json" if args.json else args.format
        if fmt == "cef":
            for ev in events:
                print(ev.to_cef())
            return 0
        report = SshTelemetryAnalyzer.analyze(events)
        if fmt == "json":
            print(json.dumps(report, indent=2))
        else:
            print(f"SSH Decoy Threat Report ({args.input} — {report['total_events']} events, {report['unique_source_ips']} IPs)")
            for p in report["attacker_profiles"]:
                tags = ", ".join(p["classifications"])
                print(f"  [{p['severity']:8s}] {p['source_ip']:15s} score={p['risk_score']:3d} events={p['event_count']:2d} users={len(p['unique_usernames'])} -> {tags}")
        return 0

    if args.command == "simulate":
        captured = asyncio.run(_run_simulation())
        if args.json:
            print(json.dumps({"captured_count": len(captured), "events": captured}, indent=2))
        else:
            print(f"Simulated {len(captured)} localhost SSH decoy sessions:")
            for item in captured:
                print(f"  [{item['event_type']}] user={item['username']} banner={item['client_banner']} fp={item['fingerprint']}")
        return 0

    async def _serve() -> None:
        srv = AsyncSshDecoyServer(host=args.host, port=args.port, log_path=args.log)
        port = await srv.start()
        print(f"SSH decoy listening safely on {args.host}:{port} (logging -> {args.log})")
        try:
            if args.duration > 0:
                await asyncio.sleep(args.duration)
            else:
                await asyncio.Event().wait()
        finally:
            await srv.stop()

    asyncio.run(_serve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
