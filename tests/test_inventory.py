import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

from inventory.checks import RULES, run_checks
from inventory.discover import discover
from inventory.report import csv_text, markdown

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = json.loads((ROOT / "samples" / "inventory.sample.json").read_text())["identities"]
AS_OF = date(2026, 12, 15)


def base(**kw):
    d = dict(id="x", agent="a", kind="service_account", owner="o@corp.example", environment="prod", created="2026-12-01",
             last_used="2026-12-14", expires="2027-06-01", scopes=["read"], fingerprint="fp-1")
    d.update(kw)
    return d


def rules_for(ident, others=()):
    return sorted(f.rule for f in run_checks([ident, *others], AS_OF) if f.identity == ident["id"])


def test_clean_identity_has_no_findings():
    assert rules_for(base()) == []


@pytest.mark.parametrize("change,rule", [
    ({"owner": None}, "AII-001"), ({"owner": ""}, "AII-001"),
    ({"expires": None}, "AII-002"),
    ({"last_used": "2026-10-16"}, "AII-003"),
    ({"scopes": ["*"]}, "AII-005"), ({"scopes": ["admin"]}, "AII-005"), ({"scopes": ["files:*"]}, "AII-005"),
    ({"scopes": ["db.admin"]}, "AII-005"),
    ({"kind": "user_token"}, "AII-006"),
    ({"expires": "2026-12-01", "last_used": "2026-12-14"}, "AII-007"),
    ({"created": "2026-06-01"}, "AII-008"),
    ({"last_used": None, "created": "2026-10-01"}, "AII-009"),
])
def test_each_rule_fires(change, rule):
    assert rule in rules_for(base(**change))


@pytest.mark.parametrize("change,rule", [
    ({"last_used": "2026-10-17"}, "AII-003"),      # 59 days
    ({"created": "2026-06-18"}, "AII-008"),        # 180 days exactly
    ({"scopes": ["read", "write"]}, "AII-005"),
    ({"last_used": None, "created": "2026-11-20"}, "AII-009"),  # 25 days old
    ({"expires": "2026-12-14", "last_used": "2026-12-14"}, "AII-007"),  # used on the day it expired
])
def test_rules_do_not_fire_at_the_edge(change, rule):
    assert rule not in rules_for(base(**change))


def test_shared_credential_needs_two_different_agents():
    a, b = base(id="a", agent="one"), base(id="b", agent="two")
    assert "AII-004" in rules_for(a, [b]) and "AII-004" in rules_for(b, [a])
    same_agent = base(id="c", agent="one")
    assert "AII-004" not in rules_for(a, [same_agent])
    assert "AII-004" not in rules_for(base(fingerprint="fp-2"), [a])


def test_sample_covers_every_rule_and_has_clean_rows():
    found = {f.rule for f in run_checks(SAMPLE, AS_OF)}
    assert found == set(RULES)
    clean = [i["id"] for i in SAMPLE if not any(f.identity == i["id"] for f in run_checks(SAMPLE, AS_OF))]
    assert len(clean) >= 2


def test_committed_examples_are_current():
    f = run_checks(SAMPLE, AS_OF)
    assert (ROOT / "examples" / "report.md").read_text() == markdown(SAMPLE, f, AS_OF)
    assert (ROOT / "examples" / "inventory.csv").read_text() == csv_text(SAMPLE, f)


def test_discover_hashes_values_and_never_returns_them(tmp_path):
    secret = "sample-secret-value-0123456789"
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {
        "notes": {"command": "npx", "env": {"API_TOKEN": secret, "MODE": "fast"}},
        "ref": {"command": "npx", "env": {"API_TOKEN": "${TOKEN}"}}}}))
    (tmp_path / "other.json").write_text("{}")
    (tmp_path / "bad_mcp.json").write_text("{nope")
    stubs = discover(str(tmp_path))
    assert [s["id"] for s in stubs] == ["found-notes-api_token"]
    assert secret not in json.dumps(stubs) and len(stubs[0]["fingerprint"]) == 12
    assert stubs[0]["owner"] is None
    again = discover(str(tmp_path))
    assert again == stubs


def test_discovered_stubs_flow_into_checks(tmp_path):
    (tmp_path / "a_mcp.json").write_text(json.dumps({"mcpServers": {
        "one": {"env": {"KEY": "value-number-one-123"}}, "two": {"env": {"KEY": "value-number-one-123"}}}}))
    f = run_checks(discover(str(tmp_path)), AS_OF)
    assert {x.rule for x in f} >= {"AII-001", "AII-002", "AII-004"}


def test_cli_exit_code_and_csv():
    r = subprocess.run([sys.executable, "-m", "inventory", "report", "samples/inventory.sample.json", "--as-of", "2026-12-15", "--csv"],
                       cwd=ROOT, capture_output=True, text=True, timeout=20)
    assert r.returncode == 1 and r.stdout.startswith("identity,agent")


def test_every_rule_in_readme():
    t = (ROOT / "README.md").read_text()
    assert all(r in t for r in RULES)


def test_no_em_dashes():
    bad = chr(0x2014)
    for f in list(ROOT.glob("*.md")) + list(ROOT.glob("inventory/*.py")) + list(ROOT.glob("tests/*.py")) + list(ROOT.glob("examples/*")):
        assert bad not in f.read_text(), f.name


def test_readme_credit_and_limits():
    t = (ROOT / "README.md").read_text()
    assert "Built with Claude Code." in t and "reviewed by Andrew" not in t and "Known limits" in t
