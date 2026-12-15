"""Port security: only the allowed devices (MAC addresses) can use a switch port.

For each switch port listed in data/port_security.yaml, netauto configures Cisco
port-security with the allowed MAC addresses. If any other device is plugged in, the
switch reacts with the chosen violation mode:

    shutdown  the port is turned off (err-disabled) - default, the most secure
    restrict  the traffic of the unknown device is dropped and the violation is logged
    protect   the traffic is dropped silently

Unused ports can also be shut down, so nobody can plug into a free socket.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

VIOLATION_MODES = ("shutdown", "restrict", "protect")
MAC_HEX = re.compile(r"^[0-9a-f]{12}$")
INTERFACE = re.compile(r"^[A-Za-z][A-Za-z-]*\d+(/\d+)*(\.\d+)?( ?- ?\d+)?$")


def normalize_mac(value: Any) -> str:
    """Accept aa:bb:cc:dd:ee:ff, aa-bb-..., aabb.ccdd.eeff and return Cisco format."""
    raw = re.sub(r"[.:\-\s]", "", str(value)).lower()
    if not MAC_HEX.match(raw):
        raise ValueError(f"Invalid MAC address '{value}'")
    if int(raw[:2], 16) & 1:
        raise ValueError(f"'{value}' is a multicast MAC, not a device address")
    return f"{raw[0:4]}.{raw[4:8]}.{raw[8:12]}"


def _interface(name: Any) -> str:
    name = str(name).strip()
    if not INTERFACE.match(name):
        raise ValueError(f"Invalid interface name '{name}'")
    return name


def load_port_security(path: str | Path) -> dict[str, Any]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}

    violation = str(data.get("violation", "shutdown")).lower()
    if violation not in VIOLATION_MODES:
        raise ValueError(f"violation must be one of {', '.join(VIOLATION_MODES)}")

    recovery = int(data.get("errdisable_recovery", 0))
    if recovery and not 30 <= recovery <= 86400:
        raise ValueError("errdisable_recovery must be 0 (off) or 30-86400 seconds")

    switches: dict[str, dict[str, Any]] = {}
    seen_macs: dict[str, str] = {}
    for switch, cfg in (data.get("switches") or {}).items():
        cfg = cfg or {}
        ports = []
        for iface, port in (cfg.get("ports") or {}).items():
            port = port or {}
            macs = [normalize_mac(m) for m in port.get("allowed_macs") or []]
            if not macs:
                raise ValueError(f"{switch} {iface}: 'allowed_macs' is empty")
            for mac in macs:
                where = f"{switch} {iface}"
                if mac in seen_macs:
                    raise ValueError(f"MAC {mac} is listed twice ({seen_macs[mac]} and {where})")
                seen_macs[mac] = where
            maximum = int(port.get("maximum", len(macs)))
            if not 1 <= maximum <= 132 or maximum < len(macs):
                raise ValueError(f"{switch} {iface}: maximum must be >= number of allowed MACs")
            vlan = port.get("vlan")
            if vlan is not None and not 1 <= int(vlan) <= 4094:
                raise ValueError(f"{switch} {iface}: invalid VLAN {vlan}")
            description = re.sub(r"\s+", " ", str(port.get("description", ""))).strip()[:80]
            ports.append({
                "interface": _interface(iface),
                "description": description,
                "vlan": int(vlan) if vlan is not None else None,
                "maximum": maximum,
                "macs": macs,
            })
        unused = [_interface(i) for i in cfg.get("unused_ports") or []]
        switches[str(switch)] = {"ports": ports, "unused_ports": unused}

    if not switches:
        raise ValueError("No switch defined under 'switches'")

    return {
        "violation": violation,
        "errdisable_recovery": recovery,
        "switches": switches,
    }


def render_port_security(
    data: dict[str, Any], switch: str, template_dir: str | Path
) -> list[str]:
    if switch not in data["switches"]:
        raise ValueError(f"{switch} has no port-security definition")
    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    text = env.get_template("port_security.j2").render(
        violation=data["violation"],
        errdisable_recovery=data["errdisable_recovery"],
        **data["switches"][switch],
    )
    return [line.rstrip() for line in text.splitlines() if line.strip()]
