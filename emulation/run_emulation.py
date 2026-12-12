"""Run attack techniques in the lab project, measure log latency, run the
detection pipeline and score the result.

  python -m emulation.run_emulation --label baseline
  python -m emulation.run_emulation --only gcp.persistence.create-service-account-key
  python -m emulation.run_emulation --label after-fix --skip-email-techniques

Safety:
  * runs only in the project named by GOOGLE_PROJECT (or the active gcloud project)
  * every technique is cleaned up straight after it runs, even if it failed
  * tool output is never saved or shown: Stratus prints secrets such as new
    service-account keys, so only exit codes and a redacted error line are kept
  * techniques that add an "attacker" account refuse to run unless
    STRATUS_RED_TEAM_ATTACKER_EMAIL is set to an address you control

Private results: reports/emulation/<label>_<UTC time>_runs.json and _scorecard.json
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from emulation import score
from emulation.techniques import ATTACKER_EMAIL_VAR, TECHNIQUES

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "reports" / "emulation"
PIPELINE = [
    ["detection/gcp_audit_log_collector.py", "--hours", "3"],
    ["detection/event_correlation.py"],
    ["detection/behaviour_alert_integration.py"],
    ["detection/alert_classifier.py"],
]
# Pause between detonation and clean-up, so clean-up events never fall inside
# the detonation window used for scoring.
CLEANUP_PAUSE_SECONDS = 15
LEFTOVER_RECHECK_SECONDS = 10
# A resource created during set-up can take a few seconds to exist everywhere
# in GCP ("Service account ... does not exist"); such detonations are retried.
PROPAGATION_ERRORS = re.compile(r"does not exist|not found|NOT_FOUND|inconsistent result after apply", re.I)
# Stratus names its test service accounts srt-...; any new one still present
# after clean-up is deleted (Stratus does not always remove them).
TEST_ACCOUNT_PREFIX = "srt-"
PROPAGATION_RETRY_SECONDS = 30
# Pause after set-up: a freshly created service account can take a few seconds
# to become usable in IAM ("Service account ... does not exist").
WARMUP_PAUSE_SECONDS = 30
SECRET_HINTS = re.compile(r"private_key|BEGIN [A-Z ]*KEY|client_secret|access_token", re.I)


def now():
    return datetime.now(timezone.utc)


def iso(value):
    return value.isoformat(timespec="seconds") if value else None


def redact(text):
    """Last useful line of an error, with anything secret-looking removed."""
    lines = [l.strip() for l in (text or "").splitlines() if l.strip()]
    lines = [l for l in lines if not SECRET_HINTS.search(l)]
    # Prefer the line that names the error over trailing JSON brackets.
    errors = [l for l in lines if re.search(r"error|denied|disabled|failed|required", l, re.I)]
    line = errors[-1] if errors else (lines[-1] if lines else "")
    line = re.sub(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", "[email]", line)
    line = re.sub(r"projects/[^\s/\"']+", "projects/[project]", line)
    return line[:300]


def run_command(args, env=None):
    """Run a command and return (exit_code, redacted_error). Output is discarded."""
    completed = subprocess.run(args, capture_output=True, text=True, env=env, timeout=900)
    return completed.returncode, ("" if completed.returncode == 0 else redact(completed.stderr or completed.stdout))


def list_test_accounts(project):
    """Emails of Stratus test service accounts currently in the project."""
    completed = subprocess.run(
        ["gcloud", "iam", "service-accounts", "list", f"--project={project}", "--format=value(email)"],
        capture_output=True, text=True, timeout=120,
    )
    return {line.strip() for line in completed.stdout.splitlines() if line.strip().startswith(TEST_ACCOUNT_PREFIX)}


def delete_test_account(email, project, run=run_command):
    if not email.startswith(TEST_ACCOUNT_PREFIX):
        raise ValueError("refusing to delete a non-test account")
    return run(["gcloud", "iam", "service-accounts", "delete", email, "--quiet", f"--project={project}"])[0] == 0


def resolve_project(run=run_command):
    project = os.environ.get("GOOGLE_PROJECT")
    if project:
        return project
    completed = subprocess.run(["gcloud", "config", "get-value", "project"], capture_output=True, text=True)
    project = completed.stdout.strip()
    if not project:
        raise SystemExit("No project: set GOOGLE_PROJECT or run 'gcloud config set project <id>'.")
    return project


# --- one technique -------------------------------------------------------------

def stratus_steps(technique_id):
    return {
        "warmup": [["stratus", "warmup", technique_id]],
        "detonate": [["stratus", "detonate", technique_id]],
        "cleanup": [["stratus", "cleanup", technique_id]],
    }


def run_technique(technique_id, project, run=run_command, env=None, sleep=time.sleep,
                  list_accounts=list_test_accounts, delete_account=delete_test_account):
    steps = stratus_steps(technique_id)
    accounts_before = list_accounts(project)
    record = {"technique": technique_id, "warmup_started": iso(now())}

    def phase(name):
        for command in steps[name]:
            code, error = run(command, env=env)
            if code != 0:
                return code, error
        return 0, ""

    code, error = phase("warmup")
    if code != 0 and PROPAGATION_ERRORS.search(error):
        # Set-up hit GCP's propagation delay: undo the partial set-up and retry once.
        phase("cleanup")
        sleep(PROPAGATION_RETRY_SECONDS)
        record["warmup_retried"] = True
        code, error = phase("warmup")
    record["warmup_ok"] = code == 0
    if code == 0:
        sleep(WARMUP_PAUSE_SECONDS)
    record["detonation_started"] = iso(now())
    if code == 0:
        code, error = phase("detonate")
        if code != 0 and PROPAGATION_ERRORS.search(error):
            sleep(PROPAGATION_RETRY_SECONDS)
            record["detonation_started"] = iso(now())
            record["retried_after_propagation_delay"] = True
            code, error = phase("detonate")
    record["detonation_finished"] = iso(now())
    record["detonated_ok"] = record["warmup_ok"] and code == 0
    record["error"] = error if code != 0 else ""

    if record["detonated_ok"]:
        sleep(CLEANUP_PAUSE_SECONDS)
    cleanup_code, cleanup_error = phase("cleanup")
    leftovers = sorted(list_accounts(project) - accounts_before)
    failed = [email for email in leftovers if not delete_account(email, project, run=run)]
    if failed:
        # Terraform may still be deleting the account (the delete then fails
        # with NOT_FOUND). Look again after a pause before reporting it.
        sleep(LEFTOVER_RECHECK_SECONDS)
        still_there = list_accounts(project)
        failed = [email for email in failed if email in still_there]
    record["leftover_accounts_removed"] = len(leftovers) - len(failed)
    record["leftover_accounts_remaining"] = len(failed)
    record["cleanup_finished"] = iso(now())
    record["cleanup_error"] = cleanup_error
    record["cleaned_up"] = cleanup_code == 0 and record["leftover_accounts_remaining"] == 0
    return record


# --- log latency -------------------------------------------------------------------

def find_signal(entries, methods, since):
    """First audit entry at/after `since` whose method matches one of `methods`."""
    wanted = [m.lower() for m in methods]
    for entry in entries:
        method = str(entry.get("method_name") or "").lower()
        if any(w in method for w in wanted) and entry.get("timestamp") and entry["timestamp"] >= since:
            return entry
    return None


def make_log_reader(project):
    from google.cloud import logging as gcl   # only needed for real runs

    client = gcl.Client(project=project)
    logs = {"activity": "cloudaudit.googleapis.com%2Factivity", "data_access": "cloudaudit.googleapis.com%2Fdata_access"}

    def read(log, since):
        flt = f'logName="projects/{project}/logs/{logs[log]}" timestamp >= "{since}"'
        out = []
        for entry in client.list_entries(filter_=flt, order_by="timestamp asc", max_results=500, page_size=500):
            payload = entry.payload if isinstance(entry.payload, dict) else {}
            out.append({"timestamp": entry.timestamp.isoformat() if entry.timestamp else None,
                        "method_name": payload.get("methodName")})
        return out

    return read


def measure_latency(records, read_logs, wait_minutes=10, poll_seconds=20, clock=now, sleep=time.sleep):
    """Poll Cloud Logging until each detonation's signal event is visible."""
    pending = [r for r in records if r.get("detonated_ok")]
    deadline = clock() + timedelta(minutes=wait_minutes)
    while pending and clock() < deadline:
        for record in list(pending):
            meta = TECHNIQUES[record["technique"]]
            since = (datetime.fromisoformat(record["detonation_started"]) - timedelta(seconds=5)).isoformat()
            hit = find_signal(read_logs(meta["log"], since), meta["signal_methods"], since)
            if hit:
                seen = clock()
                record["signal_event_time"] = hit["timestamp"]
                record["signal_visible_at"] = iso(seen)
                record["log_latency_seconds"] = round((seen - datetime.fromisoformat(record["detonation_started"])).total_seconds())
                pending.remove(record)
        if pending:
            sleep(poll_seconds)
    for record in pending:
        record["signal_visible_at"] = None   # not in the audit logs within the wait
    return records


# --- pipeline -------------------------------------------------------------------------

def run_pipeline(run=run_command):
    started = now()
    for step in PIPELINE:
        code, error = run([sys.executable, *step])
        if code != 0:
            raise SystemExit(f"Pipeline step failed: {step[0]}: {error}")
    return {"pipeline_started": iso(started), "pipeline_finished": iso(now())}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--label", default="baseline")
    parser.add_argument("--only", help="comma-separated technique IDs (default: all)")
    parser.add_argument("--skip-email-techniques", action="store_true", help="skip techniques that add an attacker account")
    parser.add_argument("--wait-minutes", type=int, default=10)
    args = parser.parse_args(argv)

    ids = [t.strip() for t in args.only.split(",")] if args.only else list(TECHNIQUES)
    unknown = [t for t in ids if t not in TECHNIQUES]
    if unknown:
        raise SystemExit(f"Unknown techniques: {unknown}")
    email = os.environ.get(ATTACKER_EMAIL_VAR, "").strip()
    if args.skip_email_techniques:
        ids = [t for t in ids if not TECHNIQUES[t].get("needs_attacker_email")]
    missing_email = [t for t in ids if TECHNIQUES[t].get("needs_attacker_email") and not email]
    if missing_email:
        raise SystemExit(f"Set {ATTACKER_EMAIL_VAR} to an address you control (or use --skip-email-techniques): {missing_email}")

    project = resolve_project()
    env = {**os.environ, "GOOGLE_PROJECT": project}
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # Log latency is measured per technique, straight after it runs, so a
    # technique's wait does not include the time spent on the next ones.
    read_logs = make_log_reader(project)
    started_at = now()
    records = []
    for number, technique in enumerate(ids, 1):
        print(f"[{number}/{len(ids)}] {technique} ...", flush=True)
        record = run_technique(technique, project, env=env)
        records.append(record)
        status = "detonated" if record["detonated_ok"] else f"FAILED ({record['error']})"
        extra = f" (removed {record['leftover_accounts_removed']} leftover test account(s))" if record.get("leftover_accounts_removed") else ""
        print(f"      {status}; cleaned up: {'yes' if record['cleaned_up'] else 'NO - check manually'}{extra}", flush=True)
        if record["detonated_ok"]:
            measure_latency([record], read_logs, wait_minutes=args.wait_minutes, poll_seconds=10)
            seen = f"after {record['log_latency_seconds']}s" if record.get("signal_visible_at") else "NOT within the wait"
            print(f"      attack event visible in Cloud Logging: {seen}", flush=True)

    # The run file is written BEFORE the pipeline runs, so the classifier can
    # label this run's alerts EMULATED. Each run gets its own file name, so a
    # re-run with the same label never overwrites an earlier run's windows.
    base = f"{args.label}_{started_at.strftime('%Y%m%dT%H%M%SZ')}"
    run_file = OUT_DIR / f"{base}_runs.json"
    card_file = OUT_DIR / f"{base}_scorecard.json"
    run_file.write_text(json.dumps({"label": args.label, "runs": records}, indent=2), encoding="utf-8")

    print("\nRunning the detection pipeline...", flush=True)
    pipeline = run_pipeline()
    run_file.write_text(json.dumps({"label": args.label, "pipeline": pipeline, "runs": records}, indent=2), encoding="utf-8")

    card = score.build_scorecard(records, score.load_alerts(), pipeline, label=args.label)
    card_file.write_text(json.dumps(card, indent=2), encoding="utf-8")
    score.print_scorecard(card)
    print(f"\nPrivate files: {run_file.relative_to(ROOT)}, {card_file.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
