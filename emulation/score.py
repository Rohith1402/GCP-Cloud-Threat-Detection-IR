"""Match pipeline alerts to emulated attacks and build a scorecard.

An alert DETECTS an attack when its own time falls inside the detonation
window (the rule fired on the attack event itself). An alert whose own time
is elsewhere but whose evidence includes an event from the detonation window
(a multi-event correlation or behaviour window) is RELATED: it saw the
attack as part of a wider pattern. An attack seen only by related alerts is
scored "correlation only". Alerts that only cover set-up or clean-up steps
are set-up noise. The generic triage rule (GENERAL-001) never counts.
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from emulation.techniques import TECHNIQUES

ROOT = Path(__file__).resolve().parent.parent
ALERTS_FILE = ROOT / "reports" / "consolidated_soc_alerts.json"
GENERIC_RULES = {"GENERAL-001"}
PRIORITY_ORDER = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
DETONATION_GRACE = timedelta(seconds=5)   # the runner pauses 15s before clean-up
RUN_GRACE = timedelta(seconds=60)


def parse(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def load_alerts(path=ALERTS_FILE):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data.get("alerts", []) if isinstance(data, dict) else data


def alert_times(alert):
    times = [parse(alert.get("timestamp"))]
    evidence = alert.get("evidence") or {}
    times += [parse(evidence.get("first_seen")), parse(evidence.get("last_seen"))]
    times += [parse(e.get("timestamp")) for e in evidence.get("events") or [] if isinstance(e, dict)]
    return [t for t in times if t]


def within(times, start, end):
    return any(start <= t <= end for t in times)


def best_priority(alerts):
    priorities = [a.get("priority") for a in alerts if a.get("priority") in PRIORITY_ORDER]
    return min(priorities, key=PRIORITY_ORDER.get) if priorities else None


def score_run(record, alerts, pipeline=None):
    meta = TECHNIQUES[record["technique"]]
    row = {
        "technique": record["technique"],
        "name": meta["name"],
        "tactic": meta["tactic"],
        "attack": meta["attack"],
        "detonated": bool(record.get("detonated_ok")),
        "cleaned_up": bool(record.get("cleaned_up")),
        "logged": bool(record.get("signal_visible_at")),
        "log_latency_seconds": record.get("log_latency_seconds"),
    }
    if not row["detonated"]:
        row.update(outcome="not_run", detecting_rules=[], setup_rules=[], error=record.get("error", ""))
        return row

    det_start = parse(record["detonation_started"]) - timedelta(seconds=5)
    det_end = parse(record["detonation_finished"]) + DETONATION_GRACE
    run_start = parse(record["warmup_started"]) - RUN_GRACE
    run_end = parse(record["cleanup_finished"]) + RUN_GRACE

    detecting, related, setup = [], [], []
    for alert in alerts:
        if alert.get("rule_id") in GENERIC_RULES:
            continue
        own = parse(alert.get("timestamp"))
        times = alert_times(alert)
        if own and det_start <= own <= det_end:
            detecting.append(alert)
        elif within(times, det_start, det_end):
            related.append(alert)
        elif within(times, run_start, run_end):
            setup.append(alert)

    if detecting:
        outcome = "detected"
    elif related:
        outcome = "correlation_only"
    elif not row["logged"]:
        outcome = "missed_not_logged"     # telemetry gap: nothing to detect from
    else:
        outcome = "missed"                # logged, but no rule fired
    row.update(
        outcome=outcome,
        detecting_rules=sorted({a["rule_id"] for a in detecting}),
        related_rules=sorted({a["rule_id"] for a in related} - {a["rule_id"] for a in detecting}),
        best_priority=best_priority(detecting or related),
        setup_rules=sorted({a["rule_id"] for a in setup}),
    )
    if detecting and pipeline and row["log_latency_seconds"] is not None:
        started, finished = parse(pipeline["pipeline_started"]), parse(pipeline["pipeline_finished"])
        row["time_to_detect_seconds"] = row["log_latency_seconds"] + round((finished - started).total_seconds())
    return row


def build_scorecard(records, alerts, pipeline=None, label="baseline"):
    rows = [score_run(r, alerts, pipeline) for r in records]
    run = [r for r in rows if r["outcome"] != "not_run"]
    detected = [r for r in run if r["outcome"] == "detected"]
    ttd = [r["time_to_detect_seconds"] for r in detected if r.get("time_to_detect_seconds") is not None]
    return {
        "label": label,
        "data": "EMULATED - real audit logs from an authorised attack emulation in the lab project",
        "techniques_run": len(run),
        "detected": len(detected),
        "correlation_only": sum(r["outcome"] == "correlation_only" for r in run),
        "missed": sum(r["outcome"] == "missed" for r in run),
        "missed_not_logged": sum(r["outcome"] == "missed_not_logged" for r in run),
        "not_run": len(rows) - len(run),
        "mean_time_to_detect_seconds": round(sum(ttd) / len(ttd)) if ttd else None,
        "results": rows,
    }


def print_scorecard(card):
    print(f"\nDetected {card['detected']}/{card['techniques_run']} techniques"
          + (f", mean time to detect {card['mean_time_to_detect_seconds']}s" if card["mean_time_to_detect_seconds"] else ""))
    labels = {"detected": "DETECTED", "correlation_only": "CORR ONLY", "missed": "MISSED",
              "missed_not_logged": "NOT LOGGED", "not_run": "NOT RUN"}
    for r in card["results"]:
        extra = ", ".join(r.get("detecting_rules") or []) or r.get("error", "")
        if r.get("related_rules"):
            extra += f" (related: {', '.join(r['related_rules'])})"
        print(f"  {labels[r['outcome']]:<10} {r['name']:<42} {r['attack']:<38} {extra}")
