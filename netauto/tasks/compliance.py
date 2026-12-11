"""Security compliance audit: check configs against the rules in compliance/rules.yaml."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import yaml

from netauto.connection import connect
from netauto.credentials import Credentials
from netauto.inventory import Device

KINDS = ("must_contain", "must_not_contain", "must_match", "must_not_match")


@dataclass(frozen=True)
class Rule:
    name: str
    description: str
    kind: str
    pattern: str
    severity: str = "medium"


@dataclass(frozen=True)
class RuleResult:
    rule: Rule
    passed: bool


def load_rules(path: str | Path) -> list[Rule]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    rules: list[Rule] = []
    for item in data.get("rules") or []:
        kinds = [k for k in KINDS if k in item]
        if len(kinds) != 1:
            raise ValueError(f"Rule '{item.get('name')}' needs exactly one of {', '.join(KINDS)}")
        kind = kinds[0]
        pattern = str(item[kind])
        if kind.endswith("match"):
            re.compile(pattern)  # fail early on a bad regex
        rules.append(
            Rule(
                name=item["name"],
                description=item.get("description", ""),
                kind=kind,
                pattern=pattern,
                severity=item.get("severity", "medium"),
            )
        )
    return rules


def check_config(config: str, rules: list[Rule]) -> list[RuleResult]:
    lines = {line.strip() for line in config.splitlines()}
    results: list[RuleResult] = []
    for rule in rules:
        if rule.kind in ("must_contain", "must_not_contain"):
            found = rule.pattern.strip() in lines
        else:
            found = re.search(rule.pattern, config, re.MULTILINE) is not None
        passed = found if rule.kind in ("must_contain", "must_match") else not found
        results.append(RuleResult(rule, passed))
    return results


def score(results: list[RuleResult]) -> int:
    if not results:
        return 100
    return round(100 * sum(r.passed for r in results) / len(results))


def audit_device(device: Device, creds: Credentials, rules: list[Rule]) -> list[RuleResult]:
    with connect(device, creds) as conn:
        config = conn.send_command("show running-config")
    return check_config(config, rules)


def audit_file(path: str | Path, rules: list[Rule]) -> list[RuleResult]:
    return check_config(Path(path).read_text(encoding="utf-8"), rules)


def write_report(
    results: dict[str, list[RuleResult]], out_dir: str | Path, now: datetime | None = None
) -> Path:
    now = now or datetime.now()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"compliance-{now:%Y%m%d-%H%M%S}.md"

    lines = [f"# Compliance report - {now:%Y-%m-%d %H:%M}", "", "| Device | Score | Failed rules |",
             "|---|---|---|"]
    for device, device_results in sorted(results.items()):
        failed = [r.rule.name for r in device_results if not r.passed]
        lines.append(f"| {device} | {score(device_results)}% | {', '.join(failed) or '-'} |")

    for device, device_results in sorted(results.items()):
        lines += ["", f"## {device}", "", "| Rule | Severity | Result | Description |",
                  "|---|---|---|---|"]
        for r in device_results:
            status = "PASS" if r.passed else "FAIL"
            lines.append(f"| {r.rule.name} | {r.rule.severity} | {status} | {r.rule.description} |")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
