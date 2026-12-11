"""Management whitelist: only the allowed IP addresses can open SSH sessions to a device.

It builds a standard ACL from data/whitelist.yaml and applies it to the VTY lines with
`access-class <ACL> in`. Every other source is denied (and logged).

Lockout protection: the machine running netauto (`automation_host`) must be covered by one
of the allowed entries, otherwise the deployment is refused.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

ACL_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
VTY_LINES = re.compile(r"^\d{1,2}( \d{1,2})?$")


def _network(value: Any) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid address '{value}' in whitelist") from exc
    if net.version != 4:
        raise ValueError(f"Only IPv4 is supported for now: '{value}'")
    return net


def _acl_match(net: ipaddress.IPv4Network) -> str:
    """Cisco standard ACL syntax: 'host X' or 'network wildcard'."""
    if net.prefixlen == 32:
        return f"host {net.network_address}"
    return f"{net.network_address} {net.hostmask}"


def load_whitelist(path: str | Path) -> dict[str, Any]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}

    acl_name = str(data.get("acl_name", "MGMT-WHITELIST"))
    if not ACL_NAME.match(acl_name):
        raise ValueError(f"Invalid ACL name '{acl_name}'")

    vty_lines = str(data.get("vty_lines", "0 4"))
    if not VTY_LINES.match(vty_lines):
        raise ValueError(f"Invalid vty_lines '{vty_lines}' (example: '0 4' or '0 15')")

    entries = []
    for item in data.get("allowed") or []:
        net = _network(item["address"])
        description = re.sub(r"\s+", " ", str(item.get("description", ""))).strip()[:90]
        entries.append({"network": net, "match": _acl_match(net), "description": description})
    if not entries:
        raise ValueError("The whitelist is empty: every SSH connection would be refused")

    if "automation_host" not in data:
        raise ValueError("Set 'automation_host' (the IP of the machine running netauto)")
    host = ipaddress.ip_address(str(data["automation_host"]))
    if not any(host in e["network"] for e in entries):
        raise ValueError(
            f"automation_host {host} is not in the whitelist: deploying would lock you out"
        )

    return {
        "acl_name": acl_name,
        "vty_lines": vty_lines,
        "log_denied": bool(data.get("log_denied", True)),
        "apply_to_roles": data.get("apply_to_roles"),
        "entries": entries,
    }


def render_whitelist_config(whitelist: dict[str, Any], template_dir: str | Path) -> list[str]:
    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    text = env.get_template("whitelist.j2").render(**whitelist)
    return [line.rstrip() for line in text.splitlines() if line.strip()]
