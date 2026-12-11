import pytest

from netauto.inventory import Device
from netauto.tasks.vlans import deploy_vlans, load_vlans, render_vlan_config, validate_vlans


def test_render_vlan_config(root):
    commands = render_vlan_config([{"id": 10, "name": "ADMIN"}], root / "templates")
    assert commands == ["vlan 10", " name ADMIN"]


def test_load_project_vlans(root):
    data = load_vlans(root / "data/vlans.yaml")
    assert [v["id"] for v in data["vlans"]] == [10, 20, 30, 40, 99]
    assert data["apply_to_roles"] == ["core", "access"]


@pytest.mark.parametrize(
    "vlans, message",
    [
        ([{"id": 1, "name": "DEFAULT"}], "reserved"),
        ([{"id": 5000, "name": "TOO_BIG"}], "2-4094"),
        ([{"id": 10, "name": "A"}, {"id": 10, "name": "B"}], "twice"),
        ([{"id": 10, "name": "has space"}], "invalid name"),
    ],
)
def test_validate_rejects_bad_vlans(vlans, message):
    with pytest.raises(ValueError, match=message):
        validate_vlans(vlans)


def test_dry_run_sends_nothing():
    device = Device(name="sw1", host="10.0.0.1")
    output = deploy_vlans(device, None, ["vlan 10", " name ADMIN"], dry_run=True)
    assert output == "vlan 10\n name ADMIN"
