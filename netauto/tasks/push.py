"""Send a list of configuration commands to a device (or just preview them)."""

from __future__ import annotations

from netauto.connection import connect
from netauto.credentials import Credentials
from netauto.inventory import Device


def push_config(
    device: Device, creds: Credentials | None, commands: list[str], dry_run: bool = False
) -> str:
    if dry_run:
        return "\n".join(commands)
    if creds is None:
        raise RuntimeError("Credentials are required outside dry-run mode")
    with connect(device, creds) as conn:
        output = conn.send_config_set(commands)
        output += conn.save_config()
    return output
