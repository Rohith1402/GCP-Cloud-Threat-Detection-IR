import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from emulation import run_emulation as runner
from emulation import score
from emulation.techniques import TECHNIQUES


class FakeRun:
    def __init__(self, fail_on=None):
        self.calls = []
        self.fail_on = fail_on

    def __call__(self, args, env=None):
        self.calls.append(args)
        if self.fail_on and self.fail_on in " ".join(args):
            return 1, "boom"
        return 0, ""


class RunTechniqueTests(unittest.TestCase):
    def test_stratus_technique_runs_warmup_detonate_cleanup(self):
        fake = FakeRun()
        record = runner.run_technique("gcp.persistence.create-service-account-key", "p", run=fake, sleep=lambda s: None, list_accounts=lambda p: set())
        self.assertEqual([c[1] for c in fake.calls], ["warmup", "detonate", "cleanup"])
        self.assertTrue(record["detonated_ok"] and record["cleaned_up"])

    def test_failed_detonation_is_still_cleaned_up(self):
        fake = FakeRun(fail_on="detonate")
        record = runner.run_technique("gcp.persistence.create-admin-service-account", "p", run=fake, sleep=lambda s: None, list_accounts=lambda p: set())
        self.assertFalse(record["detonated_ok"])
        self.assertEqual(record["error"], "boom")
        self.assertEqual(fake.calls[-1][1], "cleanup")

    def test_detonation_retried_once_after_propagation_delay(self):
        results = iter([(0, ""), (1, "Error 400: Service account [email] does not exist."), (0, ""), (0, "")])
        calls = []

        def fake(args, env=None):
            calls.append(args[1])
            return next(results)

        record = runner.run_technique("gcp.persistence.create-admin-service-account", "p", run=fake, sleep=lambda s: None, list_accounts=lambda p: set())
        self.assertEqual(calls, ["warmup", "detonate", "detonate", "cleanup"])
        self.assertTrue(record["detonated_ok"] and record["retried_after_propagation_delay"])

    def test_leftover_test_accounts_are_removed(self):
        snapshots = iter([{"srt-old@x"}, {"srt-old@x", "srt-new@x"}])
        deleted = []
        record = runner.run_technique(
            "gcp.persistence.create-admin-service-account", "p", run=FakeRun(), sleep=lambda s: None,
            list_accounts=lambda p: next(snapshots),
            delete_account=lambda email, project, run=None: deleted.append(email) or True,
        )
        self.assertEqual(deleted, ["srt-new@x"])          # the pre-existing account is left alone
        self.assertEqual(record["leftover_accounts_removed"], 1)
        self.assertTrue(record["cleaned_up"])

    def test_undeletable_leftover_means_not_cleaned_up(self):
        snapshots = iter([set(), {"srt-new@x"}, {"srt-new@x"}])
        record = runner.run_technique(
            "gcp.persistence.create-admin-service-account", "p", run=FakeRun(), sleep=lambda s: None,
            list_accounts=lambda p: next(snapshots), delete_account=lambda email, project, run=None: False,
        )
        self.assertFalse(record["cleaned_up"])

    def test_leftover_that_disappears_on_recheck_counts_as_cleaned(self):
        # Terraform was still deleting it: our delete fails (NOT_FOUND), the re-check finds it gone.
        snapshots = iter([set(), {"srt-new@x"}, set()])
        record = runner.run_technique(
            "gcp.persistence.backdoor-service-account-policy", "p", run=FakeRun(), sleep=lambda s: None,
            list_accounts=lambda p: next(snapshots), delete_account=lambda email, project, run=None: False,
        )
        self.assertEqual(record["leftover_accounts_remaining"], 0)
        self.assertTrue(record["cleaned_up"])

    def test_warmup_retried_after_terraform_propagation_error(self):
        results = iter([(1, "Error: Provider produced inconsistent result after apply"), (0, ""), (0, ""), (0, ""), (0, "")])
        calls = []

        def fake(args, env=None):
            calls.append(args[1])
            return next(results)

        record = runner.run_technique("gcp.persistence.backdoor-service-account-policy", "p", run=fake,
                                      sleep=lambda s: None, list_accounts=lambda p: set())
        self.assertEqual(calls, ["warmup", "cleanup", "warmup", "detonate", "cleanup"])
        self.assertTrue(record["detonated_ok"] and record["warmup_retried"])

    def test_delete_refuses_non_test_accounts(self):
        with self.assertRaises(ValueError):
            runner.delete_test_account("my-real-sa@x", "p", run=FakeRun())

    def test_redact_removes_secrets_emails_and_projects(self):
        text = 'ok\n"private_key": "-----BEGIN PRIVATE KEY-----abc"\nError for a@b.com on projects/real-proj-1/x'
        self.assertEqual(runner.redact(text), "Error for [email] on projects/[project]/x")
        self.assertEqual(runner.redact('"private_key": "secret"'), "")

    def test_redact_prefers_the_error_line_over_trailing_json(self):
        text = 'Error while detonating: googleapi: Error 403: API has not been used\nDetails:\n[\n  {"reason": "x"}\n]'
        self.assertEqual(runner.redact(text), "Error while detonating: googleapi: Error 403: API has not been used")


class LatencyTests(unittest.TestCase):
    def test_signal_found_and_not_found(self):
        start = datetime(2026, 12, 12, 5, 0, tzinfo=timezone.utc)
        clock = {"t": start}
        records = [
            {"technique": "gcp.persistence.create-service-account-key", "detonated_ok": True, "detonation_started": start.isoformat()},
            {"technique": "gcp.discovery.enumerate-permissions", "detonated_ok": True, "detonation_started": start.isoformat()},
        ]

        def read(log, since):
            if log == "activity":
                return [{"timestamp": (start + timedelta(seconds=1)).isoformat(), "method_name": "google.iam.admin.v1.CreateServiceAccountKey"}]
            return []

        def sleep(seconds):
            clock["t"] += timedelta(seconds=seconds)

        clock["t"] = start + timedelta(seconds=90)
        runner.measure_latency(records, read, wait_minutes=2, poll_seconds=30, clock=lambda: clock["t"], sleep=sleep)
        self.assertEqual(records[0]["log_latency_seconds"], 90)
        self.assertIsNone(records[1]["signal_visible_at"])


def alert(rule, ts, priority="P3", events=None):
    a = {"rule_id": rule, "timestamp": ts, "priority": priority, "evidence": {}}
    if events:
        a["evidence"] = {"first_seen": events[0], "last_seen": events[-1], "events": [{"timestamp": t} for t in events]}
    return a


class ScoreTests(unittest.TestCase):
    RECORD = {
        "technique": "gcp.persistence.create-service-account-key", "detonated_ok": True, "cleaned_up": True,
        "warmup_started": "2026-12-12T05:16:10+00:00", "detonation_started": "2026-12-12T05:18:43+00:00",
        "detonation_finished": "2026-12-12T05:18:45+00:00", "cleanup_finished": "2026-12-12T05:18:52+00:00",
        "signal_visible_at": "2026-12-12T05:20:00+00:00", "log_latency_seconds": 77,
    }
    PIPELINE = {"pipeline_started": "2026-12-12T05:21:00+00:00", "pipeline_finished": "2026-12-12T05:21:20+00:00"}

    def test_real_shape_of_first_test_run(self):
        alerts = [
            alert("GCP-IAM-002", "2026-12-12T05:18:44.794537+00:00", "P1"),
            alert("CORR-001", "2026-12-12T05:16:24+00:00", "P1", ["2026-12-12T05:16:24+00:00", "2026-12-12T05:18:44+00:00"]),
            alert("GCP-IAM-004", "2026-12-12T05:16:24+00:00"),       # set-up step only
            alert("GENERAL-001", "2026-12-12T05:18:44+00:00", "P4"),  # never counts
            alert("GCP-IAM-001", "2026-12-11T10:00:00+00:00", "P1"),  # unrelated, outside the run
        ]
        row = score.score_run(self.RECORD, alerts, self.PIPELINE)
        self.assertEqual(row["outcome"], "detected")
        self.assertEqual(row["detecting_rules"], ["GCP-IAM-002"])
        self.assertEqual(row["related_rules"], ["CORR-001"])   # correlation started at set-up time
        self.assertEqual(row["setup_rules"], ["GCP-IAM-004"])
        self.assertEqual(row["best_priority"], "P1")
        self.assertEqual(row["time_to_detect_seconds"], 97)

    def test_correlation_only(self):
        alerts = [alert("BEHAV-001", "2026-12-12T05:10:00+00:00", "P2", ["2026-12-12T05:10:00+00:00", "2026-12-12T05:18:44+00:00"])]
        row = score.score_run(self.RECORD, alerts, self.PIPELINE)
        self.assertEqual((row["outcome"], row["related_rules"], row["best_priority"]), ("correlation_only", ["BEHAV-001"], "P2"))

    def test_missed_and_not_logged(self):
        missed = score.score_run(self.RECORD, [], self.PIPELINE)
        self.assertEqual(missed["outcome"], "missed")
        gap = score.score_run({**self.RECORD, "signal_visible_at": None, "log_latency_seconds": None}, [])
        self.assertEqual(gap["outcome"], "missed_not_logged")

    def test_scorecard_totals(self):
        failed = {**self.RECORD, "technique": "gcp.discovery.enumerate-permissions", "detonated_ok": False, "error": "x"}
        card = score.build_scorecard([self.RECORD, failed], [alert("GCP-IAM-002", "2026-12-12T05:18:44+00:00", "P1")], self.PIPELINE)
        self.assertEqual((card["techniques_run"], card["detected"], card["not_run"]), (1, 1, 1))
        self.assertEqual(card["mean_time_to_detect_seconds"], 97)


class SafetyTests(unittest.TestCase):
    def test_email_techniques_refuse_without_an_attacker_address(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(SystemExit) as raised:
                runner.main(["--only", "gcp.persistence.invite-external-user"])
        self.assertIn("STRATUS_RED_TEAM_ATTACKER_EMAIL", str(raised.exception))

    def test_every_technique_is_well_formed(self):
        for technique_id, meta in TECHNIQUES.items():
            self.assertIn(meta["runner"], {"stratus", "custom"})
            self.assertIn(meta["log"], {"activity", "data_access"})
            self.assertTrue(meta["signal_methods"] and meta["attack"].startswith("T"))


if __name__ == "__main__":
    unittest.main()
