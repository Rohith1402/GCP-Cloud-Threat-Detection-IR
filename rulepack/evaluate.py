"""
A small Sigma evaluator, enough for the rules in rulepack/sigma.

Supports: field: value (case-insensitive equality), the modifiers
contains, startswith and endswith, lists of values (OR), lists of maps (OR),
null values, and conditions made of selection names with and / or / not
and parentheses. Anything else raises ValueError, so a rule that uses an
unsupported feature fails the tests instead of being silently skipped.
"""
import re
from pathlib import Path

import yaml

SIGMA_DIR = Path(__file__).resolve().parent / "sigma"
MODIFIERS = {"contains", "startswith", "endswith"}


def load_rules(sigma_dir=SIGMA_DIR):
    rules = {}
    for path in sorted(Path(sigma_dir).glob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        rule["_file"] = path.name
        rules[rule_id_from_file(path.name)] = rule
    return rules


def rule_id_from_file(name):
    """gcp_iam_007_privileged_role_granted.yml -> GCP-IAM-007"""
    parts = name.split("_")
    return f"{parts[0]}-{parts[1]}-{parts[2]}".upper()


def _value_matches(actual, expected, modifier):
    if expected is None:
        return actual is None
    if actual is None:
        return False
    actual, expected = str(actual).lower(), str(expected).lower()
    if modifier is None:
        return actual == expected
    if modifier == "contains":
        return expected in actual
    if modifier == "startswith":
        return actual.startswith(expected)
    return actual.endswith(expected)


def _field_matches(record, key, expected):
    field, *mods = key.split("|")
    if len(mods) > 1 or (mods and mods[0] not in MODIFIERS):
        raise ValueError(f"unsupported modifier in {key!r}")
    modifier = mods[0] if mods else None
    values = expected if isinstance(expected, list) else [expected]
    return any(_value_matches(record.get(field), v, modifier) for v in values)


def _selection_matches(record, selection):
    if isinstance(selection, list):
        return any(_selection_matches(record, item) for item in selection)
    if isinstance(selection, dict):
        return all(_field_matches(record, k, v) for k, v in selection.items())
    raise ValueError("unsupported selection")


TOKEN = re.compile(r"\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z_][A-Za-z0-9_]*")


def _condition_matches(record, detection):
    condition = detection["condition"]
    names = {k for k in detection if k != "condition"}
    parts = []
    for token in TOKEN.findall(condition):
        if token in ("(", ")", "and", "or", "not"):
            parts.append(token)
        elif token in names:
            parts.append(str(_selection_matches(record, detection[token])))
        else:
            raise ValueError(f"unsupported condition token {token!r}")
    if "".join(TOKEN.findall(condition)) != re.sub(r"\s+", "", condition):
        raise ValueError(f"unsupported condition {condition!r}")
    return eval(" ".join(parts), {"__builtins__": {}}, {})  # only True/False/and/or/not/()


def rule_matches(rule, recs):
    return any(_condition_matches(r, rule["detection"]) for r in recs)


def matching_rules(rules, recs):
    return sorted(rule_id for rule_id, rule in rules.items() if rule_matches(rule, recs))
