"""Back up running configurations to backups/<device>/<timestamp>.cfg."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from netauto.connection import connect
from netauto.credentials import Credentials
from netauto.inventory import Device


def save_backup(
    device_name: str, config: str, out_dir: str | Path, now: datetime | None = None
) -> Path:
    now = now or datetime.now()
    folder = Path(out_dir) / device_name
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{now:%Y%m%d-%H%M%S}.cfg"
    path.write_text(config, encoding="utf-8")
    return path


def backup_device(device: Device, creds: Credentials, out_dir: str | Path) -> Path:
    with connect(device, creds) as conn:
        config = conn.send_command("show running-config")
    return save_backup(device.name, config, out_dir)
