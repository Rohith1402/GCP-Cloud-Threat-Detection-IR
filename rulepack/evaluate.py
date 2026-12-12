"""
A small Sigma evaluator, enough for the rules in rulepack/sigma.

Supports: field: value (case-insensitive equality), the modifiers
contains, startswith and endswith (optionally with |all), lists of values
(OR), lists of maps (OR), null values, and conditions made of selection
names with and / or / not and parentheses. Correlation rules of type
event_count, value_count and temporal_ordered are evaluated on timed
events, grouped by the group-by field. Anything else raises ValueError, so
a rule that uses an unsupported feature fails the tests instead of being
silently skipped.
"""
import re
from datetime import timedelta
from pathlib import Path

import yaml

SIGMA_DIR = Path(__file__).resolve().parent / "sigma"
HELPERS_DIR = SIGMA_DIR / "helpers"
CORRELATIONS_DIR = Path(__file__).resolve().parent / "correlations"
MODIFIERS = {"contains", "startswith", "endswith"}


def load_rules(sigma_dir=SIGMA_DIR):
    rules = {}
    for path in sorted(Path(sigma_dir).glob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        rule["_file"] = path.name
        rules[rule_id_from_file(path.name)] = rule
    return rules


def rule_id_from_file(name):
    """gcp_iam_007_privileged_role_granted.yml -> GCP-IAM-007, corr_001_x.yml -> CORR-001"""
    parts = name.split("_")
    if parts[0] in ("corr", "behav"):
        return f"{parts[0]}-{parts[1]}".upper()
    return f"{parts[0]}-{parts[1]}-{parts[2]}".upper()


def load_named_rules():
    """Every detection rule that has a name (standalone rules and helpers), by name."""
    named = {}
    for path in sorted(SIGMA_DIR.glob("*.yml")) + sorted(HELPERS_DIR.glob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        if rule.get("name"):
            named[rule["name"]] = rule
    return named


def load_correlations(correlations_dir=CORRELATIONS_DIR):
    found = {}
    for path in sorted(Path(correlations_dir).glob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        rule["_file"] = path.name
        found[rule_id_from_file(path.name)] = rule
    return found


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
    match_all = "all" in mods
    mods = [m for m in mods if m != "all"]
    if len(mods) > 1 or (mods and mods[0] not in MODIFIERS):
        raise ValueError(f"unsupported modifier in {key!r}")
    modifier = mods[0] if mods else None
    values = expected if isinstance(expected, list) else [expected]
    combine = all if match_all else any
    return combine(_value_matches(record.get(field), v, modifier) for v in values)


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


UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


def timespan(text):
    number, unit = int(str(text)[:-1]), str(text)[-1]
    if unit not in UNITS:
        raise ValueError(f"unsupported timespan {text!r}")
    return timedelta(**{UNITS[unit]: number})


def correlation_fires(correlation, named_rules, events):
    """
    Group values (e.g. principals) for which the correlation fires.

    events: list of (datetime, [records]) for single audit log entries.
    Windows slide: a group fires if any window of length timespan meets
    the condition, the same as the Python detectors' anchored windows.
    """
    spec = correlation["correlation"]
    kind, span = spec["type"], timespan(spec["timespan"])
    [group_field] = spec["group-by"]
    rules = [named_rules[name] for name in spec["rules"]]

    hits = {}   # group -> [(time, rule index, value)]
    for moment, recs in events:
        for index, rule in enumerate(rules):
            for record in recs:
                if _condition_matches(record, rule["detection"]):
                    group = record.get(group_field)
                    if group:
                        value = record.get(spec.get("condition", {}).get("field", ""), None)
                        hits.setdefault(group, []).append((moment, index, value))
                    break

    fired = set()
    for group, items in hits.items():
        items.sort(key=lambda item: item[0])
        if kind == "temporal_ordered":
            if len(rules) != 2:
                raise ValueError("temporal_ordered is supported for two rules")
            firsts = [t for t, i, _ in items if i == 0]
            seconds = [t for t, i, _ in items if i == 1]
            if any(a <= b <= a + span for a in firsts for b in seconds):
                fired.add(group)
        elif kind in ("event_count", "value_count"):
            condition = spec["condition"]
            if set(condition) - {"gte", "field"}:
                raise ValueError(f"unsupported condition {condition}")
            for start, _, _ in items:
                window = [item for item in items if start <= item[0] <= start + span]
                size = len(window) if kind == "event_count" else len({v for _, _, v in window if v is not None})
                if size >= condition["gte"]:
                    fired.add(group)
                    break
        else:
            raise ValueError(f"unsupported correlation type {kind!r}")
    return fired
