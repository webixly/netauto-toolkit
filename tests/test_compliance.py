from datetime import datetime

import pytest

from netauto.tasks.compliance import audit_file, load_rules, score, write_report


@pytest.fixture
def rules(root):
    return load_rules(root / "compliance/rules.yaml")


def test_hardened_config_passes_everything(root, rules):
    results = audit_file(root / "lab/sample_configs/core-sw1.cfg", rules)
    assert all(r.passed for r in results), [r.rule.name for r in results if not r.passed]
    assert score(results) == 100


def test_weak_config_fails_expected_rules(root, rules):
    results = audit_file(root / "lab/sample_configs/access-sw1.cfg", rules)
    failed = {r.rule.name for r in results if not r.passed}
    assert failed == {
        "ssh-version-2",
        "no-telnet",
        "vty-whitelist",
        "enable-secret",
        "no-plaintext-users",
        "password-encryption",
        "no-http-server",
        "remote-logging",
        "login-banner",
    }
    assert score(results) == 10


def test_rule_needs_exactly_one_check(tmp_path):
    bad = tmp_path / "rules.yaml"
    bad.write_text("rules:\n  - name: broken\n    must_contain: a\n    must_match: b\n")
    with pytest.raises(ValueError, match="exactly one"):
        load_rules(bad)


def test_write_report(root, rules, tmp_path):
    results = {"core-sw1": audit_file(root / "lab/sample_configs/core-sw1.cfg", rules)}
    path = write_report(results, tmp_path, now=datetime(2026, 1, 1, 9, 0, 0))
    text = path.read_text()
    assert path.name == "compliance-20260101-090000.md"
    assert "| core-sw1 | 100% | - |" in text
