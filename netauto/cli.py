"""Command line interface: `netauto <command>`."""

from __future__ import annotations

import argparse
import sys
import time
from collections import Counter
from pathlib import Path

from rich.panel import Panel
from rich.text import Text
from rich_argparse import RawDescriptionRichHelpFormatter, RichHelpFormatter

from netauto import __version__, ui
from netauto.credentials import load_credentials
from netauto.inventory import Device, filter_devices, load_inventory
from netauto.runner import Result, run_on_devices
from netauto.tasks import backup, compliance, portsec, push, show, vlans, whitelist

console = ui.console
SEVERITY_STYLE = {"high": "bold red", "medium": "yellow", "low": "dim"}


# --------------------------------------------------------------------------- helpers

def _devices(args: argparse.Namespace, default_roles: list[str] | None = None) -> list[Device]:
    devices = load_inventory(args.inventory)
    roles = [args.role] if args.role else default_roles
    selected = filter_devices(devices, names=args.device, roles=roles)
    if not selected:
        raise ValueError("No device matches the selection")
    return selected


def _run(devices: list[Device], task, workers: int, label: str) -> tuple[list[Result], float]:
    start = time.perf_counter()
    with console.status(f"[cyan]{label} on {len(devices)} device(s)…[/cyan]", spinner="dots"):
        results = run_on_devices(devices, task, workers)
    return results, time.perf_counter() - start


def _results_table(results: list[Result], devices: list[Device], detail_header: str) -> None:
    hosts = {d.name: d.host for d in devices}
    table = ui.table()
    table.add_column("Device", style="bold cyan")
    table.add_column("Host", style="dim")
    table.add_column("Status")
    table.add_column(detail_header, overflow="fold")
    for r in results:
        status = "[green]✔ OK[/green]" if r.ok else "[red]✘ FAILED[/red]"
        details = str(r.output) if r.ok else f"[red]{r.error}[/red]"
        table.add_row(r.device, hosts.get(r.device, ""), status, details)
    console.print(table)


def _finish(results: list[Result], seconds: float) -> int:
    failed = sum(not r.ok for r in results)
    ui.summary(len(results) - failed, failed, seconds)
    return 0 if failed == 0 else 1


def _targets_table(devices: list[Device], n_lines: int) -> None:
    table = ui.table("Target devices")
    table.add_column("Device", style="bold cyan")
    table.add_column("Host", style="dim")
    table.add_column("Role")
    table.add_column("Action")
    for d in devices:
        table.add_row(d.name, d.host, d.role, f"[yellow]would apply {n_lines} lines[/yellow]")
    console.print(table)


def _push(args, devices, commands, title: str) -> int:
    ui.preview(commands, title)
    if args.dry_run:
        ui.dry_run_notice()
        _targets_table(devices, len(commands))
        console.print(
            f"[dim]Run again without --dry-run to apply on {len(devices)} device(s).[/dim]\n"
        )
        return 0
    creds = load_credentials()
    results, seconds = _run(
        devices, lambda d: push.push_config(d, creds, commands), args.workers, "Applying"
    )
    for r in results:
        if r.ok:
            r.output = f"{len(commands)} lines applied, config saved"
    _results_table(results, devices, "Result")
    return _finish(results, seconds)


# --------------------------------------------------------------------------- commands

def cmd_inventory(args: argparse.Namespace) -> int:
    devices = filter_devices(load_inventory(args.inventory), args.device,
                             [args.role] if args.role else None)
    ui.header("inventory", str(args.inventory))
    table = ui.table()
    for col, style in (("Device", "bold cyan"), ("Host", ""), ("Platform", "dim"),
                       ("Role", "magenta"), ("Site", "dim")):
        table.add_column(col, style=style)
    for d in devices:
        table.add_row(d.name, d.host, d.device_type, d.role, d.site)
    console.print(table)
    roles = Counter(d.role or "-" for d in devices)
    by_role = "  ".join(f"[magenta]{role}[/magenta] {n}" for role, n in sorted(roles.items()))
    console.print(f"[bold]{len(devices)}[/bold] devices   {by_role}\n")
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    devices = _devices(args)
    ui.header("backup", f"→ {args.output}/")
    creds = load_credentials()
    results, seconds = _run(
        devices, lambda d: backup.backup_device(d, creds, args.output), args.workers, "Backing up"
    )
    _results_table(results, devices, "Saved to")
    return _finish(results, seconds)


def cmd_vlans(args: argparse.Namespace) -> int:
    data = vlans.load_vlans(args.file)
    devices = _devices(args, default_roles=data.get("apply_to_roles"))
    ui.header("vlans", f"{len(data['vlans'])} VLANs from {args.file}")
    commands = vlans.render_vlan_config(data["vlans"], args.templates)
    return _push(args, devices, commands, "VLAN configuration")


def cmd_whitelist(args: argparse.Namespace) -> int:
    data = whitelist.load_whitelist(args.file)
    devices = _devices(args, default_roles=data.get("apply_to_roles"))
    ui.header("whitelist", f"ACL {data['acl_name']} from {args.file}")

    table = ui.table("Allowed to open SSH sessions")
    table.add_column("Source", style="bold green")
    table.add_column("ACL entry", style="dim")
    table.add_column("Description")
    for e in data["entries"]:
        table.add_row(str(e["network"]), e["match"], e["description"])
    table.add_row("[red]any other[/red]", "deny any" + (" log" if data["log_denied"] else ""),
                  "[red]refused[/red]" + (" and logged" if data["log_denied"] else ""))
    console.print(table)
    console.print(
        "[green]✔[/green] [dim]Lockout check passed: the automation host is allowed.[/dim]\n"
    )

    commands = whitelist.render_whitelist_config(data, args.templates)
    return _push(args, devices, commands, "Whitelist configuration")


def cmd_portsec(args: argparse.Namespace) -> int:
    data = portsec.load_port_security(args.file)
    names = list(data["switches"])
    inventory = {d.name for d in load_inventory(args.inventory)}
    missing = [n for n in names if n not in inventory]
    if missing:
        raise ValueError(f"Not in the inventory: {', '.join(missing)}")
    devices = filter_devices(load_inventory(args.inventory), args.device or names,
                             [args.role] if args.role else None)
    devices = [d for d in devices if d.name in data["switches"]]
    if not devices:
        raise ValueError("No switch with a port-security definition matches the selection")

    if args.status:
        ui.header("portsec", "status · show port-security")
        creds = load_credentials()
        results, seconds = _run(
            devices, lambda d: show.run_show(d, creds, "show port-security"),
            args.workers, "Reading port-security"
        )
        for r in results:
            body = str(r.output).rstrip() if r.ok else f"[red]✘ {r.error}[/red]"
            console.print(Panel(body, title=f"[bold cyan]{r.device}[/]", title_align="left",
                                border_style="#334155"))
        return _finish(results, seconds)

    mode = data["violation"]
    ui.header("portsec", f"violation {mode} · {args.file}")

    table = ui.table("Allowed devices per port")
    table.add_column("Switch", style="bold cyan")
    table.add_column("Port")
    table.add_column("VLAN", justify="right")
    table.add_column("Allowed MAC addresses", style="green")
    table.add_column("Description", style="dim")
    for d in devices:
        cfg = data["switches"][d.name]
        for p in cfg["ports"]:
            table.add_row(d.name, p["interface"], str(p["vlan"] or "-"),
                          "\n".join(p["macs"]), p["description"])
        for iface in cfg["unused_ports"]:
            table.add_row(d.name, iface, "-", "[red]none · port shut down[/red]", "unused")
    console.print(table)

    if mode == "shutdown":
        after = (f"re-enabled automatically after {data['errdisable_recovery']}s"
                 if data["errdisable_recovery"] else "stays down until an admin re-enables it")
        reaction = f"[bold red]the port is shut down (err-disabled)[/bold red] and {after}"
    elif mode == "restrict":
        reaction = "[yellow]its traffic is dropped and the violation is logged[/yellow]"
    else:
        reaction = "[yellow]its traffic is dropped silently[/yellow]"
    console.print(f"[bold]Unknown device plugged in[/bold] → {reaction}.\n")

    commands = {d.name: portsec.render_port_security(data, d.name, args.templates)
                for d in devices}
    for d in devices:
        ui.preview(commands[d.name], f"{d.name} · port-security")

    if args.dry_run:
        ui.dry_run_notice()
        console.print(
            f"[dim]Run again without --dry-run to apply on {len(devices)} switch(es).[/dim]\n"
        )
        return 0

    creds = load_credentials()
    results, seconds = _run(
        devices, lambda d: push.push_config(d, creds, commands[d.name]), args.workers, "Applying"
    )
    for r in results:
        if r.ok:
            r.output = f"{len(commands[r.device])} lines applied, config saved"
    _results_table(results, devices, "Result")
    return _finish(results, seconds)


def cmd_audit(args: argparse.Namespace) -> int:
    rules = compliance.load_rules(args.rules)
    source = f"offline · {args.offline}" if args.offline else "live devices"
    ui.header("audit", f"{len(rules)} rules · {source}")

    errors: list[str] = []
    start = time.perf_counter()
    if args.offline:
        files = sorted(Path(args.offline).glob("*.cfg"))
        if not files:
            raise ValueError(f"No .cfg files found in {args.offline}")
        by_device = {f.stem: compliance.audit_file(f, rules) for f in files}
    else:
        devices = _devices(args)
        creds = load_credentials()
        results, _ = _run(devices, lambda d: compliance.audit_device(d, creds, rules),
                          args.workers, "Auditing")
        by_device = {r.device: r.output for r in results if r.ok}
        errors = [f"{r.device}: {r.error}" for r in results if not r.ok]
    seconds = time.perf_counter() - start

    table = ui.table("Compliance score per device")
    table.add_column("Device", style="bold cyan")
    table.add_column("Score")
    table.add_column("Passed", justify="right")
    table.add_column("Failed rules", overflow="fold")
    for device, res in sorted(by_device.items()):
        failed = [r.rule for r in res if not r.passed]
        names = Text()
        for i, rule in enumerate(failed):
            names.append(rule.name, style=SEVERITY_STYLE.get(rule.severity, ""))
            if i < len(failed) - 1:
                names.append(", ", style="dim")
        table.add_row(device, ui.score_bar(compliance.score(res)),
                      f"{len(res) - len(failed)}/{len(res)}", names if failed else Text("—", "dim"))
    console.print(table)

    findings = Counter()
    for res in by_device.values():
        for r in res:
            if not r.passed:
                findings[r.rule] += 1
    if findings:
        order = {"high": 0, "medium": 1, "low": 2}
        ftable = ui.table("Findings")
        ftable.add_column("Severity")
        ftable.add_column("Rule", style="bold")
        ftable.add_column("Description")
        ftable.add_column("Devices", justify="right")
        for rule, n in sorted(findings.items(), key=lambda kv: (order.get(kv[0].severity, 3),
                                                                kv[0].name)):
            sev = rule.severity
            ftable.add_row(f"[{SEVERITY_STYLE.get(sev, '')}]● {sev.upper()}[/]", rule.name,
                           rule.description, str(n))
        console.print(ftable)

    for err in errors:
        console.print(f"[red]✘ Unreachable:[/red] {err}")

    if by_device:
        report = compliance.write_report(by_device, args.report)
        avg = round(sum(compliance.score(r) for r in by_device.values()) / len(by_device))
        compliant = sum(all(r.passed for r in res) for res in by_device.values())
        console.print(Panel(
            f"[bold]{compliant}/{len(by_device)}[/bold] devices compliant   "
            f"average score [bold]{avg}%[/bold]   "
            f"[dim]⏱ {seconds:.1f}s[/dim]\n[dim]Report:[/dim] {report}",
            border_style="green" if compliant == len(by_device) else "red",
            expand=False,
        ))
        console.print()

    all_pass = all(r.passed for res in by_device.values() for r in res)
    return 0 if all_pass and not errors else 1


def cmd_show(args: argparse.Namespace) -> int:
    command = show.ensure_show_command(args.cmd)
    devices = _devices(args)
    ui.header("show", command)
    creds = load_credentials()
    results, seconds = _run(devices, lambda d: show.run_show(d, creds, command),
                            args.workers, "Running")
    for r in results:
        if r.ok:
            console.print(Panel(str(r.output).rstrip(), title=f"[bold cyan]{r.device}[/]",
                                title_align="left", border_style="#334155"))
        else:
            console.print(f"[bold cyan]{r.device}[/] [red]✘ {r.error}[/red]")
    return _finish(results, seconds)


# --------------------------------------------------------------------------- parser

EPILOG = """
[bold]Examples[/bold]
  [cyan]netauto inventory[/cyan]
  [cyan]netauto vlans --dry-run[/cyan]
  [cyan]netauto whitelist --dry-run[/cyan]
  [cyan]netauto portsec --dry-run[/cyan]
  [cyan]netauto audit --offline lab/sample_configs[/cyan]
  [cyan]netauto -r access backup[/cyan]
  [cyan]netauto -d core-sw1 show "show ip interface brief"[/cyan]
"""


def build_parser() -> argparse.ArgumentParser:
    RichHelpFormatter.styles["argparse.groups"] = "bold #38bdf8"
    parser = argparse.ArgumentParser(
        prog="netauto",
        description="Automate Cisco network operations: backups, VLANs, SSH whitelist, audits.",
        epilog=EPILOG,
        formatter_class=RawDescriptionRichHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-i", "--inventory", default="inventory/hosts.yaml",
                        help="inventory file (default: %(default)s)")
    parser.add_argument("-d", "--device", action="append", help="limit to a device (repeatable)")
    parser.add_argument("-r", "--role", help="limit to a role: router, core, access…")
    parser.add_argument("-w", "--workers", type=int, default=10,
                        help="parallel SSH sessions (default: %(default)s)")

    sub = parser.add_subparsers(dest="command", title="commands", metavar="<command>")

    def add(name: str, help_text: str):
        return sub.add_parser(name, help=help_text, description=help_text,
                              formatter_class=RichHelpFormatter)

    p = add("inventory", "list the devices in the inventory")
    p.set_defaults(func=cmd_inventory)

    p = add("backup", "save the running-config of each device")
    p.add_argument("-o", "--output", default="backups")
    p.set_defaults(func=cmd_backup)

    p = add("vlans", "deploy the VLANs from data/vlans.yaml")
    p.add_argument("--file", default="data/vlans.yaml")
    p.add_argument("--templates", default="templates")
    p.add_argument("--dry-run", action="store_true", help="preview the commands only")
    p.set_defaults(func=cmd_vlans)

    p = add("whitelist", "allow SSH only from the IPs in data/whitelist.yaml")
    p.add_argument("--file", default="data/whitelist.yaml")
    p.add_argument("--templates", default="templates")
    p.add_argument("--dry-run", action="store_true", help="preview the commands only")
    p.set_defaults(func=cmd_whitelist)

    p = add("portsec", "allow only known devices (MAC) on switch ports, shut the port otherwise")
    p.add_argument("--file", default="data/port_security.yaml")
    p.add_argument("--templates", default="templates")
    p.add_argument("--dry-run", action="store_true", help="preview the commands only")
    p.add_argument("--status", action="store_true",
                   help="show the current port-security state and violations")
    p.set_defaults(func=cmd_portsec)

    p = add("audit", "check configs against the security rules")
    p.add_argument("--rules", default="compliance/rules.yaml")
    p.add_argument("--offline", metavar="DIR", help="audit saved .cfg files instead of devices")
    p.add_argument("--report", default="reports", help="folder for the Markdown report")
    p.set_defaults(func=cmd_audit)

    p = add("show", "run a read-only show command on many devices")
    p.add_argument("cmd", help='e.g. "show ip interface brief"')
    p.set_defaults(func=cmd_show)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        ui.banner()
        parser.print_help()
        return 0
    try:
        return args.func(args)
    except (ValueError, RuntimeError, FileNotFoundError) as exc:
        ui.error(str(exc))
        return 2
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted[/yellow]")
        return 130


if __name__ == "__main__":
    sys.exit(main())
