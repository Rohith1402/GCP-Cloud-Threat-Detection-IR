"""
Label alerts produced by authorised attack emulation as EMULATED.

The emulation runner (emulation/run_emulation.py) records when each attack
technique ran in reports/emulation/*_runs.json (private). Any alert whose
own time and every evidence event fall inside one of those runs came from
the emulation, not from a real incident, so it is:

* labelled EMULATED (evidence.data_source), never REAL
* suppressed with disposition BENIGN_TRUE_POSITIVE and a justification,
  so it stays out of the live queue and out of incident response

An alert that mixes emulated and other events is labelled MIXED and left
open for review.
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

RUNS_DIR = Path(__file__).resolve().parent.parent / "reports" / "emulation"
BEFORE = timedelta(seconds=10)   # small margin for clock differences
AFTER = timedelta(seconds=15)
TUNING_ID = "EMU-AUTO"


def _parse(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def load_windows(runs_dir=RUNS_DIR):
    """[(start, end, label, technique)] for every recorded technique run."""
    windows = []
    for path in sorted(Path(runs_dir).glob("*_runs.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for run in data.get("runs", []):
            start, end = _parse(run.get("warmup_started")), _parse(run.get("cleanup_finished"))
            if start and end:
                windows.append((start - BEFORE, end + AFTER, data.get("label"), run.get("technique")))
    return windows


def _alert_times(alert):
    evidence = alert.get("evidence") if isinstance(alert.get("evidence"), dict) else {}
    values = [alert.get("timestamp"), evidence.get("first_seen"), evidence.get("last_seen")]
    events = evidence.get("events")
    if isinstance(events, list):
        values += [e.get("timestamp") for e in events if isinstance(e, dict)]
    return [t for t in (_parse(v) for v in values) if t]


def _window_for(moment, windows):
    return next((w for w in windows if w[0] <= moment <= w[1]), None)


def label_emulated(alerts, windows, today=None):
    if not windows:
        return alerts
    today = (today or datetime.now(timezone.utc).date()).isoformat()
    labelled = []
    for alert in alerts:
        times = _alert_times(alert)
        hits = [_window_for(t, windows) for t in times]
        if not times or not any(hits):
            labelled.append(alert)
            continue

        alert = {**alert, "evidence": dict(alert.get("evidence") or {})}
        if all(hits):
            alert["evidence"]["data_source"] = "EMULATED"
            if alert.get("status", "OPEN") == "OPEN":
                window = next(h for h in hits if h)
                alert["status"] = "SUPPRESSED"
                alert["disposition"] = "BENIGN_TRUE_POSITIVE"
                alert["tuning"] = {
                    "tuning_id": TUNING_ID,
                    "justification": (
                        "Authorised attack emulation (Stratus Red Team) in the lab "
                        f"project: run '{window[2]}', technique {window[3]}."
                    ),
                    "approved_by": "Lab owner (emulation runner)",
                    "approved_on": today,
                    "expires_on": None,
                }
        else:
            alert["evidence"]["data_source"] = "MIXED"
        labelled.append(alert)
    return labelled
