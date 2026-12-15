import pytest

from netauto.cli import main
from netauto.tasks.portsec import load_port_security, normalize_mac, render_port_security


def write(tmp_path, body: str):
    path = tmp_path / "port_security.yaml"
    path.write_text(body)
    return path


@pytest.mark.parametrize(
    "value",
    ["00:50:79:66:68:01", "00-50-79-66-68-01", "0050.7966.6801", "005079666801",
     "00:50:79:66:68:01".upper()],
)
def test_normalize_mac_formats(value):
    assert normalize_mac(value) == "0050.7966.6801"


@pytest.mark.parametrize("value", ["0050.7966.68", "zz:50:79:66:68:01", "01:00:5e:00:00:01"])
def test_bad_macs_refused(value):
    with pytest.raises(ValueError):
        normalize_mac(value)


def test_render_project_file(root):
    data = load_port_security(root / "data/port_security.yaml")
    commands = render_port_security(data, "access-sw2", root / "templates")
    assert commands == [
        "interface GigabitEthernet0/1",
        " description PRINTER",
        " switchport mode access",
        " switchport access vlan 20",
        " switchport port-security maximum 1",
        " switchport port-security violation shutdown",
        " switchport port-security mac-address 0050.7966.6810",
        " switchport port-security",
    ]


def test_unused_ports_are_shut_down(root):
    data = load_port_security(root / "data/port_security.yaml")
    commands = render_port_security(data, "access-sw1", root / "templates")
    assert "interface range GigabitEthernet1/0 - 3" in commands
    assert " shutdown" in commands


def test_recovery_and_restrict(tmp_path, root):
    path = write(tmp_path, """
violation: restrict
errdisable_recovery: 300
switches:
  sw1:
    ports:
      Gi0/1:
        allowed_macs: [aa:bb:cc:dd:ee:00]
""")
    commands = render_port_security(load_port_security(path), "sw1", root / "templates")
    assert " switchport port-security violation restrict" in commands
    assert "errdisable recovery interval 300" in commands
    assert " switchport access vlan" not in "\n".join(commands)


@pytest.mark.parametrize(
    "body, message",
    [
        ("violation: explode\nswitches:\n  sw1:\n    ports:\n      Gi0/1:\n"
         "        allowed_macs: [aabb.ccdd.ee00]\n", "violation"),
        ("switches:\n  sw1:\n    ports:\n      Gi0/1:\n        allowed_macs: []\n", "empty"),
        ("switches:\n  sw1:\n    ports:\n      Gi0/1:\n        maximum: 1\n"
         "        allowed_macs: [aabb.ccdd.ee00, aabb.ccdd.ee02]\n", "maximum"),
        ("switches:\n  sw1:\n    ports:\n      Gi0/1:\n        allowed_macs: [aabb.ccdd.ee00]\n"
         "      Gi0/2:\n        allowed_macs: [aa:bb:cc:dd:ee:00]\n", "twice"),
        ("switches:\n  sw1:\n    ports:\n      'Gi0/1; reload':\n"
         "        allowed_macs: [aabb.ccdd.ee00]\n", "interface"),
        ("errdisable_recovery: 5\nswitches:\n  sw1:\n    ports:\n      Gi0/1:\n"
         "        allowed_macs: [aabb.ccdd.ee00]\n", "30-86400"),
        ("switches: {}\n", "No switch"),
    ],
)
def test_invalid_files_refused(tmp_path, body, message):
    with pytest.raises(ValueError, match=message):
        load_port_security(write(tmp_path, body))


def test_cli_dry_run(root):
    code = main([
        "-i", str(root / "inventory/hosts.yaml"),
        "portsec", "--dry-run",
        "--file", str(root / "data/port_security.yaml"),
        "--templates", str(root / "templates"),
    ])
    assert code == 0


def test_cli_unknown_switch(root, tmp_path):
    path = write(tmp_path, "switches:\n  ghost-sw:\n    ports:\n      Gi0/1:\n"
                           "        allowed_macs: [aabb.ccdd.ee00]\n")
    code = main(["-i", str(root / "inventory/hosts.yaml"), "portsec", "--dry-run",
                 "--file", str(path), "--templates", str(root / "templates")])
    assert code == 2
