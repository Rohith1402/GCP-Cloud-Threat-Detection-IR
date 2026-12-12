"""Emulated alerts are labelled EMULATED and kept out of the live queue."""
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from detection.emulation_labels import label_emulated, load_windows
from emulation import publish_scorecard as pub

RUN = {"label": "after-fix", "runs": [{
    "technique": "gcp.persistence.invite-external-user",
    "warmup_started": "2026-12-12T06:00:00+00:00",
    "cleanup_finished": "2026-12-12T06:02:00+00:00",
}]}


def alert(ts, *event_times, status="OPEN"):
    return {"rule_id": "GCP-IAM-007", "status": status, "timestamp": ts,
            "evidence": {"data_source": "REAL", "events": [{"timestamp": t} for t in event_times]}}


class LabelTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        Path(self.dir.name, "after-fix_20261212T060000Z_runs.json").write_text(json.dumps(RUN))
        Path(self.dir.name, "broken_runs.json").write_text("{not json")
        self.windows = load_windows(self.dir.name)

    def tearDown(self):
        self.dir.cleanup()

    def test_windows_loaded_and_broken_file_skipped(self):
        self.assertEqual(len(self.windows), 1)
        self.assertEqual(self.windows[0][2:], ("after-fix", "gcp.persistence.invite-external-user"))

    def test_alert_inside_run_is_emulated_and_suppressed(self):
        [out] = label_emulated([alert("2026-12-12T06:01:00Z", "2026-12-12T06:00:30Z")], self.windows, today=date(2026, 12, 12))
        self.assertEqual(out["evidence"]["data_source"], "EMULATED")
        self.assertEqual(out["status"], "SUPPRESSED")
        self.assertEqual(out["disposition"], "BENIGN_TRUE_POSITIVE")
        self.assertEqual(out["tuning"]["tuning_id"], "EMU-AUTO")
        self.assertIn("invite-external-user", out["tuning"]["justification"])

    def test_rolled_up_alert_keeps_its_status(self):
        [out] = label_emulated([alert("2026-12-12T06:01:00Z", status="ROLLED_UP")], self.windows)
        self.assertEqual((out["evidence"]["data_source"], out["status"]), ("EMULATED", "ROLLED_UP"))

    def test_alert_outside_run_is_untouched(self):
        original = alert("2026-12-12T07:00:00Z")
        [out] = label_emulated([original], self.windows)
        self.assertIs(out, original)

    def test_partly_emulated_alert_is_mixed_and_stays_open(self):
        [out] = label_emulated([alert("2026-12-12T06:01:00Z", "2026-12-12T09:00:00Z")], self.windows)
        self.assertEqual((out["evidence"]["data_source"], out["status"]), ("MIXED", "OPEN"))

    def test_input_alert_is_not_modified(self):
        original = alert("2026-12-12T06:01:00Z")
        label_emulated([original], self.windows)
        self.assertEqual((original["status"], original["evidence"]["data_source"]), ("OPEN", "REAL"))

    def test_no_windows_means_no_change(self):
        alerts = [alert("2026-12-12T06:01:00Z")]
        self.assertIs(label_emulated(alerts, []), alerts)


class PublicScorecardTests(unittest.TestCase):
    def test_build_counts_and_hides_baseline_timings(self):
        tech = "gcp.persistence.invite-external-user"
        latest = {
            ("baseline", tech): {"outcome": "detected", "detecting_rules": ["GCP-IAM-001", "CORR-001"], "time_to_detect_seconds": 269},
            ("after", tech): {"outcome": "detected", "detecting_rules": ["GCP-IAM-007"], "best_priority": "P1",
                              "log_latency_seconds": 26, "time_to_detect_seconds": 31},
        }
        report = pub.build(latest, generated_at="x")
        row = next(r for r in report["results"] if r["technique"] == tech)
        self.assertEqual(row["baseline"]["primary_rules"], ["GCP-IAM-001"])   # correlations left out
        self.assertFalse(row["baseline"]["specific"])
        self.assertNotIn("time_to_detect_seconds", row["baseline"])
        self.assertTrue(row["after"]["specific"])
        self.assertEqual(report["summary"]["after_specific"], 1)
        self.assertEqual(report["summary"]["mean_time_to_detect_seconds"], 31)

    def test_not_logged_row_shows_setup_from_its_own_run(self):
        tech = "gcp.discovery.enumerate-permissions"
        latest = {("after", tech): {"outcome": "missed_not_logged", "detecting_rules": [],
                                    "setup_rules": ["GCP-IAM-007"]}}   # scorer margin: not used
        setup = {tech: {"rules": ["GCP-IAM-002", "GCP-IAM-004"], "run": "baseline-2"}}
        row = next(r for r in pub.build(latest, generated_at="x", setup=setup)["results"] if r["technique"] == tech)
        self.assertEqual(row["after"]["precursor_rules"], ["GCP-IAM-002", "GCP-IAM-004"])
        self.assertEqual(row["after"]["precursor_run"], "baseline-2")

    def test_not_logged_row_without_setup_evidence_claims_nothing(self):
        tech = "gcp.discovery.enumerate-permissions"
        latest = {("after", tech): {"outcome": "missed_not_logged", "detecting_rules": [], "setup_rules": ["GCP-IAM-007"]}}
        row = next(r for r in pub.build(latest, generated_at="x")["results"] if r["technique"] == tech)
        self.assertNotIn("precursor_rules", row["after"])

    def test_phase_of(self):
        self.assertEqual(pub.phase_of("baseline-2"), "baseline")
        self.assertEqual(pub.phase_of("after-fix-2"), "after")
        self.assertIsNone(pub.phase_of("manual-test"))


if __name__ == "__main__":
    unittest.main()
