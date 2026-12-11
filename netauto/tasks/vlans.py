"""Deploy VLANs described in data/vlans.yaml, rendered through a Jinja2 template."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from netauto.credentials import Credentials
from netauto.inventory import Device
from netauto.tasks.push import push_config

RESERVED_VLANS = {1, 1002, 1003, 1004, 1005}
VLAN_NAME = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def validate_vlans(vlans: list[dict[str, Any]]) -> None:
    seen: set[int] = set()
    for vlan in vlans:
        vid = int(vlan["id"])
        name = str(vlan["name"])
        if not 2 <= vid <= 4094 or vid in RESERVED_VLANS:
            raise ValueError(f"VLAN {vid}: id must be 2-4094 and not reserved (1, 1002-1005)")
        if vid in seen:
            raise ValueError(f"VLAN {vid} is defined twice")
        if not VLAN_NAME.match(name):
            raise ValueError(f"VLAN {vid}: invalid name '{name}' (letters, digits, - and _)")
        seen.add(vid)


def load_vlans(path: str | Path) -> dict[str, Any]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    data["vlans"] = data.get("vlans") or []
    validate_vlans(data["vlans"])
    return data


def render_vlan_config(vlans: list[dict[str, Any]], template_dir: str | Path) -> list[str]:
    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    text = env.get_template("vlans.j2").render(vlans=vlans)
    return [line.rstrip() for line in text.splitlines() if line.strip()]


def deploy_vlans(
    device: Device, creds: Credentials | None, commands: list[str], dry_run: bool = False
) -> str:
    return push_config(device, creds, commands, dry_run)
