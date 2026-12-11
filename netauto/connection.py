"""SSH connections to devices through Netmiko."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from netauto.credentials import Credentials
from netauto.inventory import Device


def netmiko_params(device: Device, creds: Credentials) -> dict[str, Any]:
    params: dict[str, Any] = {
        "device_type": device.device_type,
        "host": device.host,
        "port": device.port,
        "username": creds.username,
        "password": creds.password,
        "conn_timeout": 15,
    }
    if creds.secret:
        params["secret"] = creds.secret
    return params


@contextmanager
def connect(device: Device, creds: Credentials) -> Iterator[Any]:
    """Open an SSH session, enter enable mode if a secret is set, always disconnect."""
    # Imported here so offline commands (dry-run, offline audit) work without a device.
    from netmiko import ConnectHandler

    conn = ConnectHandler(**netmiko_params(device, creds))
    try:
        if creds.secret and not conn.check_enable_mode():
            conn.enable()
        yield conn
    finally:
        conn.disconnect()
