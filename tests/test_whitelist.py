import pytest

from netauto.cli import main
from netauto.tasks.whitelist import load_whitelist, render_whitelist_config


def write(tmp_path, body: str):
    path = tmp_path / "whitelist.yaml"
    path.write_text(body)
    return path


def test_render_project_whitelist(root):
    data = load_whitelist(root / "data/whitelist.yaml")
    commands = render_whitelist_config(data, root / "templates")
    assert commands == [
        "no ip access-list standard MGMT-WHITELIST",
        "ip access-list standard MGMT-WHITELIST",
        " remark Management network",
        " permit 192.168.100.0 0.0.0.255",
        " remark NOC admin PC",
        " permit host 10.10.10.5",
        " deny any log",
        "line vty 0 4",
        " access-class MGMT-WHITELIST in",
    ]


def test_refuses_to_lock_you_out(tmp_path):
    path = write(tmp_path, "automation_host: 172.16.0.9\nallowed:\n  - address: 10.0.0.0/24\n")
    with pytest.raises(ValueError, match="lock you out"):
        load_whitelist(path)


def test_empty_whitelist_refused(tmp_path):
    path = write(tmp_path, "automation_host: 10.0.0.1\nallowed: []\n")
    with pytest.raises(ValueError, match="empty"):
        load_whitelist(path)


@pytest.mark.parametrize("address", ["10.0.0.300", "not-an-ip", "2001:db8::/32"])
def test_bad_addresses_refused(tmp_path, address):
    path = write(tmp_path, f"automation_host: 10.0.0.1\nallowed:\n  - address: '{address}'\n")
    with pytest.raises(ValueError):
        load_whitelist(path)


def test_host_bits_are_normalised(tmp_path, root):
    path = write(tmp_path, "automation_host: 10.0.0.7\nlog_denied: false\n"
                           "allowed:\n  - address: 10.0.0.7/24\n")
    commands = render_whitelist_config(load_whitelist(path), root / "templates")
    assert " permit 10.0.0.0 0.0.0.255" in commands
    assert " deny any" in commands


def test_cli_dry_run(root):
    code = main([
        "-i", str(root / "inventory/hosts.yaml"),
        "whitelist", "--dry-run",
        "--file", str(root / "data/whitelist.yaml"),
        "--templates", str(root / "templates"),
    ])
    assert code == 0
