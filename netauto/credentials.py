"""Credentials come from environment variables (or a local .env file), never from the repo."""

from __future__ import annotations

import os
from dataclasses import dataclass
from getpass import getpass


@dataclass(frozen=True)
class Credentials:
    username: str
    password: str
    secret: str = ""


def load_credentials(interactive: bool = True) -> Credentials:
    try:
        from dotenv import load_dotenv

        load_dotenv()
    except ImportError:  # python-dotenv is optional at runtime
        pass

    username = os.getenv("NETAUTO_USERNAME", "")
    password = os.getenv("NETAUTO_PASSWORD", "")
    secret = os.getenv("NETAUTO_SECRET", "")

    if interactive:
        if not username:
            username = input("Username: ")
        if not password:
            password = getpass("Password: ")

    if not username or not password:
        raise RuntimeError("Set NETAUTO_USERNAME and NETAUTO_PASSWORD (see .env.example)")
    return Credentials(username=username, password=password, secret=secret)
