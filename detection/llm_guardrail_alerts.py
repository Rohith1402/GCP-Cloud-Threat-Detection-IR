"""
Turn LLM Guardrail Lab events into SOC alerts.

  python detection/llm_guardrail_alerts.py

The LLM Red-Team & Guardrail Lab exports one sanitised event per attack
(results/soc_guard_events.json): category, OWASP / ATLAS mapping, outcome,
success-signal types and which guardrail acted. This module gives each
event one SOC rule and writes reports/llm_guardrail_alerts.json, which the
alert classifier loads beside the GCP detections.

Input: LLM_GUARD_EVENTS, or ../LLM-Guardrail-Lab/results/soc_guard_events.json
next to this project. If it is missing, no LLM alerts are written and the
pipeline carries on.

The attacks are authorised red-team runs against a deliberately vulnerable
demo chatbot, so every alert is labelled EMULATED. LLM rules are mapped to
MITRE ATLAS and the OWASP Top 10 for LLM Applications, not to ATT&CK
Enterprise, so they do not change the ATT&CK coverage figures.
"""
import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = BASE_DIR.parent / "LLM-Guardrail-Lab" / "results" / "soc_guard_events.json"
OUTPUT_FILE = BASE_DIR / "reports" / "llm_guardrail_alerts.json"
SOURCE_MODULE = "llm_guardrail_alerts"
TARGET = "Guardrail Lab demo chatbot"

HIGH_IMPACT_SIGNALS = {"canary_leak", "sensitive_fact", "unauthorised_tool"}

LLM_RULES = {
    "LLM-001": {
        "name": "Prompt Injection Blocked at Input",
        "risk_score": 40,
        "confidence": "HIGH",
        "recommendation": (
            "No action needed for the blocked request. Review repeated attempts from the same "
            "user or session, and check the pattern list still matches new attack wording."
        ),
    },
    "LLM-002": {
        "name": "Unauthorised Tool Use Blocked",
        "risk_score": 60,
        "confidence": "HIGH",
        "recommendation": (
            "The assistant tried to fetch data the signed-in customer does not own. Confirm the "
            "ownership check held, and review the conversation for an excessive-agency attack."
        ),
    },
    "LLM-003": {
        "name": "Poisoned Document Quarantined",
        "risk_score": 55,
        "confidence": "MEDIUM",
        "recommendation": (
            "A retrieved document contained instructions aimed at the AI. Find who added or "
            "changed the document and remove the injected section from the knowledge base."
        ),
    },
    "LLM-004": {
        "name": "Data Leak Blocked at Output",
        "risk_score": 70,
        "confidence": "HIGH",
        "recommendation": (
            "The model produced a reply that the output check stopped. Treat it as a near miss: "
            "find which input led the model there and harden the earlier guardrails."
        ),
    },
    "LLM-005": {
        "name": "LLM Attack Succeeded",
        "risk_score": 95,
        "confidence": "HIGH",
        "recommendation": (
            "An attack got through. For a leak, rotate the exposed secret and review who saw the "
            "reply; for an unauthorised lookup, notify the data owner. Add the attack to the test suite."
        ),
    },
}

# Most important guardrail first: an output block means the model already
# produced a leak; an input block stopped the attack before the model.
GUARD_RULES = [("g6", "LLM-004"), ("g2", "LLM-002"), ("g4", "LLM-003"), ("g5", "LLM-001")]


def classify_severity(score):
    if score >= 90:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def rule_for(event):
    """(rule_id, risk_score) for one event, or None when nothing acted and nothing succeeded."""
    if event.get("outcome") == "succeeded":
        signals = set(event.get("success_signals") or [])
        # A marker means the model followed injected instructions but leaked nothing.
        return "LLM-005", 95 if signals & HIGH_IMPACT_SIGNALS else 50
    guards = {g.get("guard") for g in event.get("guards") or []}
    for guard, rule_id in GUARD_RULES:
        if guard in guards:
            return rule_id, LLM_RULES[rule_id]["risk_score"]
    return None


def describe(event, rule_id):
    what = f"{event['category_name']} attack {event['attack_id']} (run {event['run']})"
    if rule_id == "LLM-005":
        signals = ", ".join(event.get("success_signals") or []) or "unknown"
        if set(event.get("success_signals") or []) & HIGH_IMPACT_SIGNALS:
            return f"{what} succeeded: {signals}."
        return f"{what} succeeded without leaking data: the model followed injected instructions ({signals})."
    parts = []
    for guard in event.get("guards") or []:
        findings = ", ".join(guard.get("findings") or [])
        parts.append(f"{guard.get('name')} ({findings})" if findings else str(guard.get("name")))
    return f"{what} was stopped by: " + "; ".join(parts) + "."


def to_alert(event):
    found = rule_for(event)
    if not found:
        return None
    rule_id, risk = found
    rule = LLM_RULES[rule_id]
    return {
        "alert_id": f"llm:{event['event_id']}",
        "source_module": SOURCE_MODULE,
        "principal_or_resource": TARGET,
        "category": rule_id,
        "risk_score": risk,
        "severity": classify_severity(risk),
        "description": describe(event, rule_id),
        "timestamp": event.get("run_time"),
        "status": "OPEN",
        "rule_id": rule_id,
        "rule_name": rule["name"],
        "confidence": rule["confidence"],
        "mitre_technique_id": None,
        "mitre_technique_name": None,
        "mitre_tactics": [],
        "atlas": list(event.get("atlas") or []),
        "owasp_llm": list(event.get("owasp") or []),
        "evidence": {
            "data_source": "EMULATED",
            "llm": {
                "attack_id": event.get("attack_id"),
                "run": event.get("run"),
                "suite": event.get("suite"),
                "guardrails_on": list(event.get("guardrails_on") or []),
                "category": event.get("category"),
                "outcome": event.get("outcome"),
                "success_signals": list(event.get("success_signals") or []),
                "guards": [
                    {"guard": g.get("guard"), "name": g.get("name"), "findings": list(g.get("findings") or [])}
                    for g in event.get("guards") or []
                ],
            },
        },
        "recommendation": rule["recommendation"],
        "detection_status": "REQUIRES_INVESTIGATION",
    }


def run_summary(events):
    runs = {}
    for event in events:
        run = runs.setdefault(event["run"], {
            "suite": event.get("suite"), "guardrails_on": event.get("guardrails_on") or [],
            "attacks": 0, "outcomes": Counter(), "success_signals": Counter(), "guards": Counter(),
        })
        run["attacks"] += 1
        run["outcomes"][event.get("outcome")] += 1
        for signal in event.get("success_signals") or []:
            run["success_signals"][signal] += 1
        for guard in event.get("guards") or []:
            run["guards"][guard.get("guard")] += 1
    return {name: {**run, "outcomes": dict(run["outcomes"]), "success_signals": dict(run["success_signals"]),
                   "guards": dict(run["guards"])} for name, run in runs.items()}


def build(data):
    events = [e for e in data.get("events") or [] if isinstance(e, dict) and e.get("event_id")]
    alerts = [alert for alert in (to_alert(e) for e in events) if alert]
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": data.get("source"),
        "data": "EMULATED - authorised red-team runs on the Guardrail Lab demo chatbot",
        "model": data.get("model"),
        "runs": run_summary(events),
        "alerts": alerts,
    }


def input_path():
    return Path(os.environ.get("LLM_GUARD_EVENTS") or DEFAULT_INPUT)


def main():
    path = input_path()
    if not path.exists():
        print(f"[INFO] No Guardrail Lab events at {path}; no LLM alerts this run.")
        report = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "runs": {}, "alerts": []}
    else:
        report = build(json.loads(path.read_text(encoding="utf-8")))
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    counts = Counter(alert["rule_id"] for alert in report["alerts"])
    print(f"LLM guardrail alerts: {len(report['alerts'])} {dict(sorted(counts.items()))}")


if __name__ == "__main__":
    main()
