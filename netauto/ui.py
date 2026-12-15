"""Terminal user interface helpers (rich)."""

from __future__ import annotations

from collections.abc import Iterable

from rich import box
from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from netauto import __version__

console = Console(highlight=False)

LOGO = [
    "███╗   ██╗███████╗████████╗ █████╗ ██╗   ██╗████████╗ ██████╗ ",
    "████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██║   ██║╚══██╔══╝██╔═══██╗",
    "██╔██╗ ██║█████╗     ██║   ███████║██║   ██║   ██║   ██║   ██║",
    "██║╚██╗██║██╔══╝     ██║   ██╔══██║██║   ██║   ██║   ██║   ██║",
    "██║ ╚████║███████╗   ██║   ██║  ██║╚██████╔╝   ██║   ╚██████╔╝",
    "╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝    ╚═╝    ╚═════╝ ",
]
GRADIENT = ["#38bdf8", "#22d3ee", "#2dd4bf", "#34d399", "#4ade80", "#a3e635"]


def banner() -> None:
    logo = Text()
    for line, color in zip(LOGO, GRADIENT, strict=True):
        logo.append(line + "\n", style=f"bold {color}")
    subtitle = Text.assemble(
        ("Network automation toolkit for Cisco IOS", "bold white"),
        ("  ·  ", "dim"),
        (f"v{__version__}", "cyan"),
    )
    tagline = Text("backups · VLANs · SSH whitelist · port security · audits", style="dim")
    console.print(
        Panel(
            Group(Align.center(logo), Align.center(subtitle), Align.center(tagline)),
            border_style="#334155",
            padding=(1, 4),
            width=80,
        )
    )


def header(command: str, detail: str = "") -> None:
    title = Text.assemble(("netauto", "bold cyan"), (" › ", "dim"), (command, "bold white"))
    if detail:
        title.append(f"  {detail}", style="dim")
    console.print(Rule(title, style="#334155", align="left"))


def cisco_commands(commands: Iterable[str]) -> Text:
    """Color IOS config lines so a preview is easy to read."""
    text = Text()
    for line in commands:
        word = line.strip().split()[0] if line.strip() else ""
        if word in {"permit"}:
            style = "green"
        elif word in {"deny", "no"}:
            style = "red"
        elif word == "remark":
            style = "dim italic"
        elif line.startswith(" "):
            style = "white"
        else:
            style = "bold cyan"
        text.append(line + "\n", style=style)
    text.rstrip()
    return text


def preview(commands: list[str], title: str) -> None:
    console.print(
        Panel(
            cisco_commands(commands),
            title=f"[bold]{title}[/bold]",
            subtitle=f"[dim]{len(commands)} lines[/dim]",
            border_style="cyan",
            padding=(1, 2),
            expand=False,
        )
    )


def dry_run_notice() -> None:
    console.print(
        Panel(
            "[bold yellow]DRY RUN[/bold yellow] [yellow]· nothing is sent to the devices[/yellow]",
            border_style="yellow",
            expand=False,
        )
    )


def score_bar(pct: int, width: int = 20) -> Text:
    filled = round(pct * width / 100)
    color = "green" if pct == 100 else "yellow" if pct >= 70 else "red"
    bar = Text("█" * filled, style=color)
    bar.append("░" * (width - filled), style="#334155")
    bar.append(f" {pct:>3}%", style=f"bold {color}")
    return bar


def summary(ok: int, failed: int, seconds: float, extra: str = "") -> None:
    parts = [f"[green]✔ {ok} succeeded[/green]"]
    parts.append(f"[red]✘ {failed} failed[/red]" if failed else "[dim]✘ 0 failed[/dim]")
    parts.append(f"[dim]⏱ {seconds:.1f}s[/dim]")
    if extra:
        parts.append(extra)
    console.print("   ".join(parts))
    console.print()


def table(title: str | None = None) -> Table:
    return Table(
        title=title,
        title_style="bold",
        title_justify="left",
        box=box.ROUNDED,
        border_style="#334155",
        header_style="bold #94a3b8",
        pad_edge=True,
    )


def error(message: str) -> None:
    console.print(f"[bold red]✘ Error:[/bold red] {message}")
