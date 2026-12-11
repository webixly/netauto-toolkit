from datetime import datetime

import pytest

from netauto.inventory import Device
from netauto.runner import run_on_devices
from netauto.tasks.backup import save_backup
from netauto.tasks.show import ensure_show_command


def test_save_backup(tmp_path):
    path = save_backup("sw1", "hostname sw1\n", tmp_path, now=datetime(2026, 5, 1, 8, 30, 0))
    assert path == tmp_path / "sw1" / "20260501-083000.cfg"
    assert path.read_text() == "hostname sw1\n"


@pytest.mark.parametrize("cmd", ["show version", "sh ip int brief", "  show run  "])
def test_show_commands_allowed(cmd):
    assert ensure_show_command(cmd) == cmd.strip()


@pytest.mark.parametrize("cmd", ["reload", "conf t", "write erase", ""])
def test_non_show_commands_blocked(cmd):
    with pytest.raises(ValueError):
        ensure_show_command(cmd)


def test_runner_isolates_failures():
    devices = [Device("a", "1.1.1.1"), Device("b", "2.2.2.2")]

    def task(device):
        if device.name == "b":
            raise ConnectionError("timeout")
        return "ok"

    results = run_on_devices(devices, task)
    assert [(r.device, r.ok) for r in results] == [("a", True), ("b", False)]
    assert "timeout" in results[1].error
