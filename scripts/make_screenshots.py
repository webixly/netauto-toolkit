"""Regenerate the README screenshots from real runs of the tool.

    pip install playwright && playwright install chromium
    python scripts/make_screenshots.py

Each command is run for real (offline mode, no device needed), recorded with rich,
exported to SVG, then rendered to PNG in docs/screenshots/.
"""

from __future__ import annotations

import os
import re
import shlex
import sys
from pathlib import Path

from rich.console import Console
from rich.terminal_theme import TerminalTheme
from rich.text import Text

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "screenshots"
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)
os.environ["FORCE_COLOR"] = "1"

from netauto import cli, ui  # noqa: E402

THEME = TerminalTheme(
    (13, 17, 23),
    (230, 237, 243),
    [(72, 79, 88), (255, 123, 114), (63, 185, 80), (210, 153, 34),
     (88, 166, 255), (188, 140, 255), (57, 197, 207), (177, 186, 196)],
    [(110, 118, 129), (255, 161, 152), (86, 211, 100), (227, 179, 65),
     (121, 192, 255), (210, 168, 255), (86, 212, 221), (240, 246, 252)],
)

SHOTS = [
    ("help", "netauto", 92),
    ("inventory", "netauto inventory", 92),
    ("vlans", "netauto vlans --dry-run", 92),
    ("whitelist", "netauto whitelist --dry-run", 92),
    ("portsec", "netauto -d access-sw2 portsec --dry-run", 92),
    ("audit", "netauto audit --offline lab/sample_configs", 104),
]


def record(command: str, width: int) -> str:
    console = Console(record=True, width=width, force_terminal=True, color_system="truecolor",
                      highlight=False)
    ui.console = cli.console = console
    console.print(Text.assemble(("$ ", "bold green"), (command, "bold white")))
    console.print()
    argv = shlex.split(command)[1:]
    if not argv:
        ui.banner()
        console.print(Text.from_ansi(cli.build_parser().format_help()))
    else:
        cli.main(argv)
    for report in (ROOT / "reports").glob("compliance-*.md"):
        report.unlink()
    svg = console.export_svg(title=command, theme=THEME)
    svg = re.sub(r"@font-face\s*{[^}]*}", "", svg)  # use a local font, no web download
    return svg.replace("Fira Code", "DejaVu Sans Mono")


def to_png(svg: str, path: Path) -> None:
    from playwright.sync_api import sync_playwright

    html = f"<html><body style='margin:0;background:transparent'>{svg}</body></html>"
    with sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception:  # no bundled chromium: use the installed Google Chrome
            browser = p.chromium.launch(channel="chrome")
        page = browser.new_page(device_scale_factor=2)
        page.set_content(html)
        page.locator("svg").screenshot(path=str(path), omit_background=True)
        browser.close()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, command, width in SHOTS:
        svg = record(command, width)
        to_png(svg, OUT / f"{name}.png")
        print(f"docs/screenshots/{name}.png")


if __name__ == "__main__":
    main()
