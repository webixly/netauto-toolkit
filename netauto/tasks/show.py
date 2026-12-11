"""Run a read-only show command on many devices at once."""

from __future__ import annotations

from netauto.connection import connect
from netauto.credentials import Credentials
from netauto.inventory import Device


def ensure_show_command(command: str) -> str:
    cmd = command.strip()
    first = cmd.split()[0].lower() if cmd else ""
    if first not in {"show", "sh", "sho"}:
        raise ValueError("Only 'show' commands are allowed here (read-only by design)")
    return cmd


def run_show(device: Device, creds: Credentials, command: str) -> str:
    command = ensure_show_command(command)
    with connect(device, creds) as conn:
        return conn.send_command(command)
