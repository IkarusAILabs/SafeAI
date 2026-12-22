from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_all_rules_are_documented():
    """Ensure every declared security rule is documented."""
    rules_path = ROOT / "safeai" / "rules" / "base_rules.yaml"
    reference_path = ROOT / "docs" / "reference" / "RULES_REFERENCE.md"

    rules = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    reference = reference_path.read_text(encoding="utf-8")

    rule_ids = {rule["id"] for rule in rules}

    missing = sorted(
        rule_id for rule_id in rule_ids
        if f"`{rule_id}`" not in reference
    )

    assert not missing, (
        f"Undocumented rules in RULES_REFERENCE.md: {', '.join(missing)}"
    )
