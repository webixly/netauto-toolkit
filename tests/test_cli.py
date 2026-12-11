from netauto.cli import main


def test_inventory_command(root):
    assert main(["-i", str(root / "inventory/hosts.yaml"), "inventory"]) == 0


def test_vlans_dry_run(root):
    code = main([
        "-i", str(root / "inventory/hosts.yaml"),
        "vlans", "--dry-run",
        "--file", str(root / "data/vlans.yaml"),
        "--templates", str(root / "templates"),
    ])
    assert code == 0


def test_offline_audit_reports_failures(root, tmp_path):
    code = main([
        "audit",
        "--rules", str(root / "compliance/rules.yaml"),
        "--offline", str(root / "lab/sample_configs"),
        "--report", str(tmp_path),
    ])
    assert code == 1  # access-sw1 is not compliant
    assert len(list(tmp_path.glob("compliance-*.md"))) == 1


def test_show_blocks_config_commands(root):
    assert main(["-i", str(root / "inventory/hosts.yaml"), "show", "reload"]) == 2
