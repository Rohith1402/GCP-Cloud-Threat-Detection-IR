"""
Write incident reports for the attack-emulation runs.

  python -m emulation.incident_reports

Each report follows the NIST SP 800-61 incident-handling phases (detection
and analysis; containment, eradication and recovery; post-incident
activity) for one Stratus Red Team technique, using the latest after-fix
run that detonated successfully.

Inputs:
  website/data/soc_alerts.json          published, already sanitised alerts
  website/data/emulation.json           published scorecard
  reports/emulation/after-fix*_runs.json  private run times (only the times are used)

Output: website/data/incident_reports.json, after the publisher's leak check.

The reports are a snapshot: the SOC data keeps only the last 72 hours, so
this is run by hand after an emulation, not by the daily job.
"""
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from detection.publish_website_data import Sanitiser, check_for_leaks  # noqa: E402
from emulation.publish_scorecard import PRECURSOR_RULES  # noqa: E402
from emulation.techniques import TECHNIQUES  # noqa: E402
from emulation.windows import load_runs, setup_evidence  # noqa: E402

ALERTS_FILE = ROOT / "website" / "data" / "soc_alerts.json"
SCORECARD_FILE = ROOT / "website" / "data" / "emulation.json"
RUNS_DIR = ROOT / "reports" / "emulation"
OUTPUT_FILE = ROOT / "website" / "data" / "incident_reports.json"

ATTACK_GRACE = timedelta(seconds=5)
LINKED_PREFIXES = ("CORR-", "BEHAV-")
BOILERPLATE = re.compile(r"\s*This event requires contextual review and is not confirmation of malicious activity\.?")

# What the analyst writes: plain-language summary, impact, response steps
# and prevention for each technique. Everything else comes from the data.
PLAYBOOK = {
    "gcp.persistence.create-service-account-key": {
        "title": "Service-account key created for persistence",
        "summary": (
            "A new service account was created and a user-managed key was made for it. "
            "Anyone holding the key file can act as that service account from outside "
            "Google Cloud until the key is deleted."
        ),
        "impact": "Long-lived credential for a service account; usable from any network.",
        "containment": [
            "Delete the new key.",
            "Review what the service account can access and any activity by it since the key was created.",
            "Disable the service account if the key cannot be explained.",
        ],
        "prevention": [
            "Enforce the organisation policy iam.disableServiceAccountKeyCreation where keys are not needed.",
            "Prefer short-lived credentials (workload identity federation, impersonation) over key files.",
        ],
    },
    "gcp.persistence.create-admin-service-account": {
        "title": "New service account given the Owner role",
        "summary": (
            "A new service account was created and granted roles/owner on the project. "
            "Owner gives full control, including changing IAM, so this is a classic way "
            "to keep admin access after the original foothold is removed."
        ),
        "impact": "Full control of the project through a new identity.",
        "containment": [
            "Remove the Owner binding from the project IAM policy.",
            "Disable, then delete, the service account and any keys it has.",
            "Review everything the creating principal did in the same session.",
        ],
        "prevention": [
            "Limit who holds resourcemanager.projects.setIamPolicy.",
            "Alert on every privileged role grant (GCP-IAM-007) and review it within the SLA.",
        ],
    },
    "gcp.persistence.invite-external-user": {
        "title": "External consumer account given Editor access",
        "summary": (
            "An account from outside the organisation (a consumer gmail.com address) was "
            "granted roles/editor on the project. An outside account with project access "
            "survives password resets and offboarding of internal staff."
        ),
        "impact": "Write access to most project resources for an identity the organisation does not control.",
        "containment": [
            "Remove the binding for the external account.",
            "Review what the account did while it had access.",
            "Confirm with the project owner whether the invite was requested.",
        ],
        "prevention": [
            "Enforce the organisation policy iam.allowedPolicyMemberDomains (domain-restricted sharing).",
        ],
    },
    "gcp.persistence.backdoor-service-account-policy": {
        "title": "Service account backdoored for an external account",
        "summary": (
            "An outside consumer account was given roles/iam.serviceAccountTokenCreator on a "
            "service account's own IAM policy. It can then mint tokens and act as that "
            "service account. Project-level IAM reviews miss this, because the grant sits "
            "on the service account, not the project."
        ),
        "impact": "An external identity can impersonate the service account and use all of its access.",
        "containment": [
            "Remove the binding from the service account's IAM policy.",
            "Review token creation and activity by the service account since the change.",
            "Rotate or disable the service account if it was used.",
        ],
        "prevention": [
            "Enforce domain-restricted sharing (iam.allowedPolicyMemberDomains).",
            "Include service-account IAM policies, not only the project policy, in access reviews.",
        ],
    },
    "gcp.defense-evasion.disable-audit-logs": {
        "title": "Data Access audit logging turned off",
        "summary": (
            "The project's audit configuration was changed to stop Data Access logs "
            "(DATA_READ and DATA_WRITE) for Cloud Storage. Attackers do this before reading "
            "or changing data, so the later activity leaves no trace."
        ),
        "impact": "Loss of visibility: later reads and writes of Cloud Storage data would not be logged.",
        "containment": [
            "Restore the removed audit-log types.",
            "Treat the gap as an evidence gap: review every action by the principal around the change.",
            "Check Cloud Storage for changes made while logging was reduced.",
        ],
        "prevention": [
            "Set audit-log configuration at the organisation or folder level, where project owners cannot remove it.",
            "Keep GCP-LOG-001 at P1: a logging reduction is never routine.",
        ],
    },
    "gcp.discovery.enumerate-permissions": {
        "title": "Permission enumeration: not detectable from audit logs",
        "summary": (
            "A service account asked Google which permissions it holds (testIamPermissions). "
            "This call is never written to GCP audit logs, even with Data Access logs on, so "
            "no detection on audit logs can see it. The set-up the attacker needed was detected."
        ),
        "impact": "None directly; it maps out what a stolen identity can do next.",
        "containment": [
            "Investigate the detected set-up: the new service account, its role grant and its key.",
            "Treat the identity as compromised if the set-up was not approved.",
        ],
        "prevention": [
            "Detect the precursors instead: a new service account (GCP-IAM-004) and a key for it (GCP-IAM-002).",
        ],
        "gap": True,
    },
}


def parse(value):
    if not value:
        return None
    moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def iso(moment):
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def latest_runs(runs_dir=RUNS_DIR):
    """Latest successful after-fix run per technique."""
    best = {}
    for path in sorted(Path(runs_dir).glob("after-fix*_runs.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        for run in data.get("runs", []):
            if not run.get("detonated_ok"):
                continue
            current = best.get(run["technique"])
            if current is None or parse(run["detonation_started"]) > parse(current["detonation_started"]):
                best[run["technique"]] = {**run, "label": data.get("label")}
    return best


def short(description):
    text = BOILERPLATE.sub("", str(description or "")).strip()
    return re.sub(r"^GCP Cloud Audit event: ", "", text)


def phase(moment, run):
    if moment < parse(run["detonation_started"]) - timedelta(seconds=1):
        return "Set-up"
    if moment <= parse(run["detonation_finished"]) + ATTACK_GRACE:
        return "Attack"
    return "Clean-up"


def alerts_in(alerts, run):
    # Start one second after the recorded warm-up: the previous technique's
    # last event can carry the same second as this run's start.
    start = parse(run["warmup_started"]) + timedelta(seconds=1)
    end = parse(run["cleanup_finished"]) + timedelta(seconds=1)   # its last event can land just after
    found = []
    for alert in alerts:
        moment = parse(alert.get("timestamp"))
        if moment and start <= moment <= end and alert.get("rule_id") != "GENERAL-001":
            found.append((moment, alert))
    return sorted(found, key=lambda pair: (pair[0], pair[1]["rule_id"]))


def build_report(number, technique, run, alerts, score, setup_rules=None):
    meta, play = TECHNIQUES[technique], PLAYBOOK[technique]
    after = (score or {}).get("after") or {}
    baseline = (score or {}).get("baseline") or {}
    found = alerts_in(alerts, run)

    timeline, linked = [], []
    for moment, alert in found:
        entry = {
            "time": iso(moment),
            "rule_id": alert["rule_id"],
            "rule_name": alert.get("rule_name"),
            "priority": alert.get("priority"),
            "what": short(alert.get("description")),
        }
        if alert["rule_id"].startswith(LINKED_PREFIXES):
            linked.append(entry)
        else:
            timeline.append({**entry, "phase": phase(moment, run)})

    detonated = parse(run["detonation_started"])
    milestones = [{"time": iso(detonated), "event": "Attack started (Stratus Red Team detonation)"}]
    if after.get("log_latency_seconds") is not None:
        milestones.append({"time": iso(detonated + timedelta(seconds=after["log_latency_seconds"])),
                           "event": f"Attack event visible in Cloud Logging (+{after['log_latency_seconds']}s)"})
    if after.get("time_to_detect_seconds") is not None:
        rules = ", ".join(after.get("primary_rules") or [])
        milestones.append({"time": iso(detonated + timedelta(seconds=after["time_to_detect_seconds"])),
                           "event": f"Alert raised by the pipeline: {rules} (time to detect {after['time_to_detect_seconds']}s)"})

    primary_ids = [r for r in after.get("primary_rules") or [] if r not in ("GCP-IAM-001", "GCP-IAM-004")]
    primary = next((a for _, a in found if a["rule_id"] in primary_ids and phase(parse(a["timestamp"]), run) == "Attack"), None)

    if play.get("gap"):
        detection = {
            "outcome": "Not detectable: GCP does not log this call",
            "set_up_detected_by": setup_rules or [],
            "evidence_run": run.get("label"),
        }
    else:
        detection = {
            "outcome": "Detected",
            "rules": after.get("primary_rules") or [],
            "priority": primary.get("priority") if primary else None,
            "time_to_detect_seconds": after.get("time_to_detect_seconds"),
            "log_latency_seconds": after.get("log_latency_seconds"),
            "score_factors": primary.get("score_factors") if primary else [],
        }

    lesson_before = ", ".join(baseline.get("primary_rules") or []) or "nothing (not logged)"
    lesson_after = ", ".join(after.get("primary_rules") or []) or "nothing (not logged)"
    return {
        "id": f"IR-EMU-{number:02d}",
        "title": play["title"],
        "technique": technique,
        "technique_name": meta["name"],
        "attack": meta["attack"],
        "tactic": meta["tactic"],
        "data_label": "EMULATED",
        "status": "Closed: authorised attack emulation (benign true positive)",
        "severity": (primary or {}).get("severity") or ("INFO" if play.get("gap") else None),
        "date": run["detonation_started"][:10],
        "run": run.get("label"),
        "summary": play["summary"],
        "impact": play["impact"],
        "headline": short(primary.get("description")) if primary else None,
        "detection": detection,
        "milestones": milestones,
        "timeline": timeline,
        "linked_alerts": linked,
        "response": {
            "containment": play["containment"],
            "lab_actions": [
                "Stratus Red Team's clean-up reverted the change straight after the attack.",
                "The emulation runner deleted any leftover test service accounts.",
                "Checked afterwards: no test accounts left and the project IAM policy back to the owner only.",
            ],
        },
        "lessons": {
            "before_tuning": lesson_before,
            "after_tuning": lesson_after,
            "prevention": play["prevention"],
        },
    }


def build(alerts, scorecard, runs, all_runs=()):
    scores = {row["technique"]: row for row in scorecard.get("results", [])}
    reports = []
    for technique, play in PLAYBOOK.items():
        run, setup_rules = runs.get(technique), None
        if play.get("gap"):
            # The attack itself is never logged: report the newest run whose
            # own set-up was logged and detected, and name that run.
            found = setup_evidence(alerts, all_runs, technique, PRECURSOR_RULES)
            if found:
                run, setup_rules = found["run_obj"], found["rules"]
        if run:
            reports.append(build_report(len(reports) + 1, technique, run, alerts, scores.get(technique), setup_rules))
    return reports


def main():
    alerts = json.loads(ALERTS_FILE.read_text(encoding="utf-8"))["alerts"]
    scorecard = json.loads(SCORECARD_FILE.read_text(encoding="utf-8"))
    reports = build(alerts, scorecard, latest_runs(), load_runs(RUNS_DIR))
    if not reports:
        raise SystemExit("No emulation runs found in reports/emulation/.")
    output = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "data": "EMULATED - authorised Stratus Red Team attacks in the lab project",
        "framework": "NIST SP 800-61 incident handling phases",
        "reports": reports,
    }
    check_for_leaks(output, Sanitiser(output))
    OUTPUT_FILE.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(reports)} incident reports to {OUTPUT_FILE.relative_to(ROOT)} (leak check passed)")
    for report in reports:
        print(f"  {report['id']}  {report['title']}  ({len(report['timeline'])} timeline alerts, {len(report['linked_alerts'])} linked)")


if __name__ == "__main__":
    main()
