"""Localhost-safe asyncio SSH-2.0 banner & handshake probe deception listener."""
from __future__ import annotations

import asyncio
import datetime
import pathlib
import uuid
from typing import Callable

from src.core.events import SshProbeEvent

DEFAULT_SERVER_BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"


class AsyncSshDecoyServer:
    """Low-interaction SSH TCP deception server that logs client banners without shell access."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 2222,
        server_banner: str = DEFAULT_SERVER_BANNER,
        log_path: str | pathlib.Path | None = None,
        on_event: Callable[[SshProbeEvent], None] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.server_banner = server_banner
        self.log_path = pathlib.Path(log_path) if log_path else None
        self.on_event = on_event
        self.captured_events: list[SshProbeEvent] = []
        self._server: asyncio.AbstractServer | None = None

    def _record(self, event: SshProbeEvent) -> None:
        self.captured_events.append(event)
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(event.to_jsonl() + "\n")
        if self.on_event is not None:
            self.on_event(event)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        sid = uuid.uuid4().hex[:10]
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        try:
            writer.write((self.server_banner + "\r\n").encode("utf-8"))
            await writer.drain()
            raw = await asyncio.wait_for(reader.readline(), timeout=2.0)
            banner = raw.decode("utf-8", errors="replace").strip()[:160]
            # Optional simulated AUTH line for lab/CI harness: "AUTH <user> <pass_len>"
            username = ""
            pwd_len = 0
            ev_type = "BANNER_PROBE"
            tech = "T1595"
            if banner.startswith("SSH-"):
                try:
                    second = await asyncio.wait_for(reader.readline(), timeout=0.4)
                    line2 = second.decode("utf-8", errors="replace").strip()
                    if line2.startswith("AUTH "):
                        parts = line2.split()
                        username = parts[1] if len(parts) > 1 else "root"
                        pwd_len = len(parts[2]) if len(parts) > 2 else 0
                        ev_type = "AUTH_ATTEMPT"
                        tech = "T1110"
                except asyncio.TimeoutError:
                    pass
            self._record(
                SshProbeEvent(
                    timestamp=now,
                    source_ip=src_ip,
                    source_port=src_port,
                    client_banner=banner or "<empty>",
                    username=username,
                    password_len=pwd_len,
                    event_type=ev_type,
                    mitre_technique=tech,
                    session_id=sid,
                )
            )
            writer.write(b"Permission denied (publickey,password).\r\n")
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sockets = self._server.sockets
        if sockets:
            self.port = int(sockets[0].getsockname()[1])
        return self.port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
