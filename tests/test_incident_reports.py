"""Incident reports for the emulation runs, and the exact run windows they use."""
import json
import unittest

from detection.publish_website_data import Sanitiser, check_for_leaks
from emulation import incident_reports as ir
from emulation.windows import setup_evidence, setup_rules

KEY = "gcp.persistence.create-service-account-key"
ENUM = "gcp.discovery.enumerate-permissions"


def run(technique, label, warm, det, det_end, clean):
    day = "2026-12-12T"
    return {"technique": technique, "label": label, "detonated_ok": True,
            "warmup_started": day + warm + "+00:00", "detonation_started": day + det + "+00:00",
            "detonation_finished": day + det_end + "+00:00", "cleanup_finished": day + clean + "+00:00"}


def alert(rule, time, description="", priority="P3", **extra):
    return {"rule_id": rule, "rule_name": rule, "timestamp": f"2026-12-12T{time}+00:00",
            "priority": priority, "severity": "CRITICAL" if priority == "P1" else "MEDIUM",
            "description": description, "score_factors": [{"factor": "Rule risk score", "adjustment": 90, "reason": "x"}],
            **extra}


KEY_RUN = run(KEY, "after-fix", "06:40:08", "06:40:46", "06:40:48", "06:41:12")
ALERTS = [
    alert("GCP-IAM-007", "06:39:50", "neighbouring technique", "P1"),      # before this run: never counted
    alert("GCP-IAM-004", "06:40:12", "GCP Cloud Audit event: google.iam.admin.v1.CreateServiceAccount. "
          "This event requires contextual review and is not confirmation of malicious activity."),
    alert("CORR-001", "06:40:12", "A principal created a service account and then a key.", "P1"),
    alert("GCP-IAM-002", "06:40:47", "GCP Cloud Audit event: google.iam.admin.v1.CreateServiceAccountKey.", "P1"),
    alert("GENERAL-001", "06:40:50", "noise"),
    alert("GCP-IAM-003", "06:41:06", "key deleted", "P1"),
]
SCORECARD = {"results": [
    {"technique": KEY, "baseline": {"primary_rules": ["GCP-IAM-002"]},
     "after": {"outcome": "detected", "primary_rules": ["GCP-IAM-002"], "log_latency_seconds": 28, "time_to_detect_seconds": 33}},
    {"technique": ENUM, "baseline": {"primary_rules": []}, "after": {"outcome": "missed_not_logged", "primary_rules": []}},
]}


class WindowTests(unittest.TestCase):
    def test_setup_uses_the_exact_window(self):
        self.assertEqual(setup_rules(ALERTS, KEY_RUN), ["GCP-IAM-004"])   # not the 06:39:50 neighbour

    def test_setup_evidence_skips_runs_without_logged_setup(self):
        empty = run(ENUM, "after-fix", "06:43:36", "06:44:06", "06:45:11", "06:46:16")
        logged = run(ENUM, "baseline-2", "06:04:25", "06:05:45", "06:05:50", "06:07:57")
        alerts = [alert("GCP-IAM-004", "06:04:30"), alert("GCP-IAM-002", "06:04:45"), alert("GCP-IAM-001", "06:04:48")]
        found = setup_evidence(alerts, [empty, logged], ENUM, {"GCP-IAM-002", "GCP-IAM-004"})
        self.assertEqual((found["run"], found["rules"]), ("baseline-2", ["GCP-IAM-002", "GCP-IAM-004"]))
        self.assertIsNone(setup_evidence(alerts, [empty], ENUM, {"GCP-IAM-002"}))


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.enum_run = run(ENUM, "baseline-2", "06:04:25", "06:05:45", "06:05:50", "06:07:57")
        alerts = ALERTS + [alert("GCP-IAM-004", "06:04:30"), alert("GCP-IAM-002", "06:04:45", priority="P1")]
        self.reports = {r["technique"]: r for r in ir.build(alerts, SCORECARD, {KEY: KEY_RUN}, [KEY_RUN, self.enum_run])}

    def test_detected_report(self):
        r = self.reports[KEY]
        self.assertEqual((r["id"], r["data_label"], r["run"]), ("IR-EMU-01", "EMULATED", "after-fix"))
        self.assertIn("Closed", r["status"])
        self.assertEqual(r["detection"]["rules"], ["GCP-IAM-002"])
        self.assertEqual(r["detection"]["priority"], "P1")
        self.assertEqual([(t["rule_id"], t["phase"]) for t in r["timeline"]],
                         [("GCP-IAM-004", "Set-up"), ("GCP-IAM-002", "Attack"), ("GCP-IAM-003", "Clean-up")])
        self.assertEqual([a["rule_id"] for a in r["linked_alerts"]], ["CORR-001"])
        self.assertNotIn("contextual review", json.dumps(r))
        self.assertIn("time to detect 33s", r["milestones"][-1]["event"])

    def test_gap_report_names_the_run_its_evidence_comes_from(self):
        r = self.reports[ENUM]
        self.assertEqual(r["detection"]["set_up_detected_by"], ["GCP-IAM-002", "GCP-IAM-004"])
        self.assertEqual(r["detection"]["evidence_run"], "baseline-2")
        self.assertTrue(r["detection"]["outcome"].startswith("Not detectable"))

    def test_output_passes_the_leak_check(self):
        output = {"reports": list(self.reports.values())}
        check_for_leaks(output, Sanitiser(output))
        self.assertNotIn("@", json.dumps(output))

    def test_every_playbook_entry_has_response_and_prevention(self):
        for technique, play in ir.PLAYBOOK.items():
            with self.subTest(technique):
                self.assertTrue(play["containment"] and play["prevention"] and play["summary"])


if __name__ == "__main__":
    unittest.main()
