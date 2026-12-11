"""Load and filter the device inventory (inventory/hosts.yaml)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Device:
    name: str
    host: str
    device_type: str = "cisco_ios"
    port: int = 22
    role: str = ""
    site: str = ""


def load_inventory(path: str | Path) -> list[Device]:
    """Read the YAML inventory and merge each device with the `defaults` block."""
    path = Path(path)
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    defaults = data.get("defaults") or {}

    devices: list[Device] = []
    for name, attrs in (data.get("devices") or {}).items():
        merged = {**defaults, **(attrs or {})}
        if "host" not in merged:
            raise ValueError(f"Device '{name}' has no 'host' in {path}")
        devices.append(
            Device(
                name=str(name),
                host=str(merged["host"]),
                device_type=str(merged.get("device_type", "cisco_ios")),
                port=int(merged.get("port", 22)),
                role=str(merged.get("role", "")),
                site=str(merged.get("site", "")),
            )
        )
    return devices


def filter_devices(
    devices: Iterable[Device],
    names: Iterable[str] | None = None,
    roles: Iterable[str] | None = None,
) -> list[Device]:
    """Keep only the devices matching the given names and/or roles."""
    result = list(devices)
    if names:
        wanted = set(names)
        unknown = wanted - {d.name for d in result}
        if unknown:
            raise ValueError(f"Unknown device(s): {', '.join(sorted(unknown))}")
        result = [d for d in result if d.name in wanted]
    if roles:
        wanted_roles = set(roles)
        result = [d for d in result if d.role in wanted_roles]
    return result
