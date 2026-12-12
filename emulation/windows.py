"""Exact time windows of recorded emulation runs (no safety margin).

The scorer uses a 60-second margin around each run so it never misses an
alert; that margin can reach into the previous technique's run. Anything
that names a technique's own set-up uses these exact windows instead.
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

RUNS_DIR = Path(__file__).resolve().parent.parent / "reports" / "emulation"


def parse(value):
    if not value:
        return None
    moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def load_runs(runs_dir=RUNS_DIR):
    """Every successful technique run, newest detonation first, with its label."""
    runs = []
    for path in sorted(Path(runs_dir).glob("*_runs.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for run in data.get("runs", []):
            if run.get("detonated_ok") and run.get("detonation_started") and run.get("warmup_started"):
                runs.append({**run, "label": data.get("label")})
    return sorted(runs, key=lambda r: parse(r["detonation_started"]), reverse=True)


def setup_rules(alerts, run):
    """Raw-event rules that fired between the run's warm-up and its attack."""
    # One second after the recorded warm-up: the previous technique's last
    # event can carry the same second as this run's start.
    start = parse(run["warmup_started"]) + timedelta(seconds=1)
    end = parse(run["detonation_started"]) - timedelta(seconds=1)
    rules = set()
    for alert in alerts:
        moment = parse(alert.get("timestamp"))
        rule = str(alert.get("rule_id") or "")
        if moment and start <= moment <= end and rule.startswith("GCP-"):
            rules.add(rule)
    return sorted(rules)


def setup_evidence(alerts, runs, technique, wanted):
    """Newest run of a technique whose own set-up raised any of the wanted rules."""
    for run in runs:
        if run["technique"] == technique:
            found = sorted(set(setup_rules(alerts, run)) & set(wanted))
            if found:
                return {"rules": found, "run": run["label"], "run_obj": run}
    return None
