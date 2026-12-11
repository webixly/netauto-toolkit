import pytest

from netauto.inventory import filter_devices, load_inventory


def test_load_inventory_applies_defaults(root):
    devices = load_inventory(root / "inventory/hosts.yaml")
    assert len(devices) == 4
    core = next(d for d in devices if d.name == "core-sw1")
    assert core.host == "192.168.100.11"
    assert core.device_type == "cisco_ios"
    assert core.site == "lab-alger"


def test_filter_by_role(root):
    devices = load_inventory(root / "inventory/hosts.yaml")
    access = filter_devices(devices, roles=["access"])
    assert {d.name for d in access} == {"access-sw1", "access-sw2"}


def test_filter_unknown_device_raises(root):
    devices = load_inventory(root / "inventory/hosts.yaml")
    with pytest.raises(ValueError, match="Unknown device"):
        filter_devices(devices, names=["does-not-exist"])


def test_missing_host_raises(tmp_path):
    bad = tmp_path / "hosts.yaml"
    bad.write_text("devices:\n  sw1:\n    role: access\n")
    with pytest.raises(ValueError, match="no 'host'"):
        load_inventory(bad)
