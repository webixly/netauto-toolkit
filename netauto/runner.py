"""Run one task on many devices in parallel; one failing device never stops the others."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any

from netauto.inventory import Device


@dataclass
class Result:
    device: str
    ok: bool
    output: Any = None
    error: str = ""


def run_on_devices(
    devices: Sequence[Device],
    task: Callable[[Device], Any],
    workers: int = 10,
) -> list[Result]:
    if not devices:
        return []
    results: list[Result] = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(devices)))) as pool:
        futures = {pool.submit(task, device): device for device in devices}
        for future in as_completed(futures):
            device = futures[future]
            try:
                results.append(Result(device.name, True, future.result()))
            except Exception as exc:  # noqa: BLE001 - report every failure per device
                results.append(Result(device.name, False, error=f"{type(exc).__name__}: {exc}"))
    return sorted(results, key=lambda r: r.device)
