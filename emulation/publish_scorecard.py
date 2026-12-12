"""Publish the attack-emulation scorecard to the website (sanitised).

  python -m emulation.publish_scorecard

Reads the private scorecards in reports/emulation/ (labels starting with
"baseline" or "after-fix"), keeps the latest result per technique and
phase, and writes website/data/emulation.json: outcomes, rule IDs, ATT&CK
and timings only, after the publisher's leak check.
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from detection.publish_website_data import Sanitiser, check_for_leaks  # noqa: E402
from emulation.techniques import TECHNIQUES  # noqa: E402
from emulation.windows import load_runs, setup_evidence  # noqa: E402

PRIVATE_DIR = ROOT / "reports" / "emulation"
OUTPUT_FILE = ROOT / "website" / "data" / "emulation.json"
ALERTS_FILE = ROOT / "website" / "data" / "soc_alerts.json"
# Rules that only say "an IAM policy changed" or "a service account was
# created": a hit by these alone does not identify the attack.
GENERIC_RULES = {"GCP-IAM-001", "GCP-IAM-004"}
# Rules that catch the set-up an attacker needs first (a new service account,
# a role grant, a key). Shown for techniques whose own call is never logged,
# taken from the technique's own run window (see emulation/windows.py).
PRECURSOR_RULES = {"GCP-IAM-002", "GCP-IAM-004", "GCP-IAM-005", "GCP-IAM-007"}


def phase_of(label):
    label = str(label or "")
    if label.startswith("baseline"):
        return "baseline"
    if label.startswith("after-fix"):
        return "after"
    return None


def primary_rules(row):
    """Rules that fired on the attack event itself (raw-event rules)."""
    return sorted(rule for rule in row.get("detecting_rules") or [] if rule.startswith("GCP-"))


def collect(private_dir=PRIVATE_DIR):
    """Latest run per (phase, technique), oldest file first so later wins."""
    latest = {}
    files = sorted(Path(private_dir).glob("*_scorecard.json"), key=lambda p: p.stat().st_mtime)
    for path in files:
        card = json.loads(path.read_text(encoding="utf-8"))
        phase = phase_of(card.get("label"))
        if not phase:
            continue
        for row in card.get("results", []):
            if row.get("outcome") != "not_run" and row.get("technique") in TECHNIQUES:
                latest[(phase, row["technique"])] = row
    return latest


def public_result(row, with_timing, setup=None):
    if not row:
        return None
    rules = primary_rules(row)
    result = {
        "outcome": row["outcome"],
        "primary_rules": rules,
        "specific": bool(set(rules) - GENERIC_RULES),
        "best_priority": row.get("best_priority"),
    }
    if row["outcome"] == "missed_not_logged" and setup:
        result["precursor_rules"] = setup["rules"]
        result["precursor_run"] = setup["run"]
    if with_timing:
        result["log_latency_seconds"] = row.get("log_latency_seconds")
        result["time_to_detect_seconds"] = row.get("time_to_detect_seconds")
    return result


def build(latest, generated_at=None, setup=None):
    setup = setup or {}
    rows = []
    for technique, meta in TECHNIQUES.items():
        rows.append({
            "technique": technique,
            "name": meta["name"],
            "tactic": meta["tactic"],
            "attack": meta["attack"],
            # Baseline timings from the first run were measured after all
            # techniques had run, so only after-fix timings are published.
            "baseline": public_result(latest.get(("baseline", technique)), with_timing=False),
            "after": public_result(latest.get(("after", technique)), with_timing=True, setup=setup.get(technique)),
        })

    def count(phase, test):
        return sum(1 for r in rows if r[phase] and test(r[phase]))

    detected = lambda r: r["outcome"] == "detected"
    ttd = [r["after"]["time_to_detect_seconds"] for r in rows
           if r["after"] and r["after"].get("time_to_detect_seconds") is not None]
    loggable = sum(1 for r in rows if r["after"] and r["after"]["outcome"] != "missed_not_logged")
    return {
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "data": "EMULATED - authorised Stratus Red Team attacks in the lab project",
        "tool": "Stratus Red Team",
        "summary": {
            "techniques": len(rows),
            "baseline_detected": count("baseline", detected),
            "after_detected": count("after", detected),
            "baseline_specific": count("baseline", lambda r: r.get("specific")),
            "after_specific": count("after", lambda r: r.get("specific")),
            "loggable": loggable,
            "not_logged": count("after", lambda r: r["outcome"] == "missed_not_logged"),
            "mean_time_to_detect_seconds": round(sum(ttd) / len(ttd)) if ttd else None,
        },
        "results": rows,
    }


def main():
    alerts = json.loads(ALERTS_FILE.read_text(encoding="utf-8"))["alerts"]
    runs = load_runs(PRIVATE_DIR)
    setup = {}
    for technique in TECHNIQUES:
        found = setup_evidence(alerts, runs, technique, PRECURSOR_RULES)
        if found:
            setup[technique] = {"rules": found["rules"], "run": found["run"]}
    report = build(collect(), setup=setup)
    check_for_leaks(report, Sanitiser(report))
    OUTPUT_FILE.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    s = report["summary"]
    print(f"Detected: baseline {s['baseline_detected']}/{s['techniques']}, after fix {s['after_detected']}/{s['techniques']}")
    print(f"Identified by a specific rule: baseline {s['baseline_specific']}/{s['loggable']}, after fix {s['after_specific']}/{s['loggable']}")
    print(f"Wrote {OUTPUT_FILE.relative_to(ROOT)} (leak check passed)")


if __name__ == "__main__":
    main()
