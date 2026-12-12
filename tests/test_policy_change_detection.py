"""Rules added after the Dec 2026 attack emulation, built on the structure
of real SetIamPolicy audit entries from those runs (identities replaced)."""
import json
import unittest

from detection.alert_classifier import annotate_policy_events, normalise_alert
from detection.event_correlation import detect_key_creation_then_iam_change
from detection.gcp_audit_log_collector import member_summary, summarise_policy_change

ACTOR = "owner@example.com"


def v1_payload(bindings=(), audit=None, mask=None):
    payload = {
        "serviceData": {"policyDelta": {"bindingDeltas": list(bindings)}},
        "request": {"policy": {}, "updateMask": mask},
        "response": {"bindings": []},
    }
    if audit is not None:
        payload["response"]["auditConfigs"] = [
            {"service": s, "auditLogConfigs": [{"logType": t} for t in types]} for s, types in audit
        ]
        payload["serviceData"]["policyDelta"] = {}
    return payload


def event(ts, method="SetIamPolicy", payload=None, **extra):
    return {
        "event_id": ts, "timestamp": ts, "method_name": method,
        "service_name": "cloudresourcemanager.googleapis.com", "principal_email": ACTOR,
        "source": "gcp_cloud_audit_logs",
        "policy_change": summarise_policy_change(payload) if payload is not None else None,
        **extra,
    }


SA = "serviceAccount:srt-sa@lab-project.iam.gserviceaccount.com"
USER = "user:attacker@gmail.com"


class CollectorTests(unittest.TestCase):
    def test_member_summary_keeps_type_and_domain_only(self):
        self.assertEqual(member_summary(USER), ("user", "gmail.com"))
        self.assertEqual(member_summary(SA), ("serviceAccount", "iam.gserviceaccount.com"))
        self.assertEqual(member_summary("allUsers"), ("allUsers", None))

    def test_binding_changes_without_identities(self):
        summary = summarise_policy_change(v1_payload([{"action": "ADD", "member": USER, "role": "roles/editor"}]))
        self.assertEqual(summary["binding_changes"], [
            {"action": "ADD", "role": "roles/editor", "member_type": "user", "member_domain": "gmail.com"}])
        self.assertNotIn("attacker", json.dumps(summary))

    def test_audit_configs_are_kept_because_policy_delta_omits_them(self):
        summary = summarise_policy_change(v1_payload(audit=[("iam.googleapis.com", ["ADMIN_READ"])], mask="auditConfigs"))
        self.assertEqual(summary["audit_configs"], [["iam.googleapis.com", ["ADMIN_READ"]]])

    def test_non_policy_events_have_no_summary(self):
        self.assertIsNone(summarise_policy_change({"request": {"name": "x"}, "response": {}}))


class ClassificationTests(unittest.TestCase):
    def classify(self, events):
        return [normalise_alert(e, "gcp_audit_logs") for e in annotate_policy_events(events)]

    def test_owner_granted_to_service_account(self):
        alert, = self.classify([event("2026-12-12T06:03:08", payload=v1_payload([{"action": "ADD", "member": SA, "role": "roles/owner"}]))])
        self.assertEqual((alert["rule_id"], alert["mitre_technique_id"]), ("GCP-IAM-007", "T1098.003"))
        self.assertIn("roles/owner granted to a serviceAccount", alert["description"])

    def test_external_user_with_privileged_role_and_with_plain_role(self):
        editor, viewer = self.classify([
            event("2026-12-12T06:04:05", payload=v1_payload([{"action": "ADD", "member": USER, "role": "roles/editor"}])),
            event("2026-12-12T06:05:00", payload=v1_payload([{"action": "ADD", "member": USER, "role": "roles/viewer"}])),
        ])
        self.assertEqual(editor["rule_id"], "GCP-IAM-007")
        self.assertEqual(viewer["rule_id"], "GCP-IAM-008")
        self.assertNotIn("attacker", json.dumps(viewer))

    def test_service_account_backdoor(self):
        alert, = self.classify([event("2026-12-12T05:31:31", method="google.iam.admin.v1.SetIAMPolicy",
                                      payload=v1_payload([{"action": "ADD", "member": USER, "role": "roles/iam.serviceAccountTokenCreator"}]))])
        self.assertEqual(alert["rule_id"], "GCP-IAM-007")

    def test_removals_are_not_alerted_as_grants(self):
        alert, = self.classify([event("2026-12-12T06:03:25", payload=v1_payload([{"action": "REMOVE", "member": SA, "role": "roles/owner"}]))])
        self.assertEqual(alert["rule_id"], "GCP-IAM-001")

    def test_audit_logging_reduced_from_real_sequence(self):
        base = [("iam.googleapis.com", ["ADMIN_READ"]), ("cloudresourcemanager.googleapis.com", ["ADMIN_READ"])]
        with_storage = base + [("storage.googleapis.com", ["DATA_READ", "DATA_WRITE"])]
        alerts = self.classify([
            event("2026-12-12T06:18:39", payload=v1_payload(audit=with_storage, mask="auditConfigs")),  # first audit change seen
            event("2026-12-12T06:18:41", payload=v1_payload(audit=base, mask="auditConfigs")),          # storage logs removed
            event("2026-12-12T06:18:59", payload=v1_payload(audit=base, mask="auditConfigs")),          # revert: no change
        ])
        self.assertEqual([a["rule_id"] for a in alerts], ["GCP-IAM-001", "GCP-LOG-001", "GCP-IAM-001"])
        reduced = alerts[1]
        self.assertEqual(reduced["mitre_technique_id"], "T1562.008")
        self.assertIn("Defense Evasion", reduced["mitre_tactics"])
        self.assertEqual(reduced["evidence"]["policy_change"]["audit_logs_removed"],
                         ["storage.googleapis.com:DATA_READ", "storage.googleapis.com:DATA_WRITE"])

    def test_v3_duplicate_entry_is_not_alerted_twice(self):
        alerts = self.classify([
            event("2026-12-12T06:03:08.10", payload=v1_payload([{"action": "ADD", "member": SA, "role": "roles/owner"}])),
            event("2026-12-12T06:03:09.00", method="google.cloud.resourcemanager.v3.Projects.SetIamPolicy"),
        ])
        self.assertEqual([a["rule_id"] for a in alerts], ["GCP-IAM-007", "GENERAL-001"])

    def test_lone_v3_entry_still_alerts(self):
        alert, = self.classify([event("2026-12-12T07:00:00", method="google.cloud.resourcemanager.v3.Projects.SetIamPolicy")])
        self.assertEqual(alert["rule_id"], "GCP-IAM-001")


class CorrelationGroupingTests(unittest.TestCase):
    def test_one_key_creation_gives_one_corr_002(self):
        events = [
            {"event_id": "k", "timestamp": "2026-12-12T05:30:35+00:00", "method_name": "google.iam.admin.v1.CreateServiceAccountKey", "principal_email": ACTOR},
            *[{"event_id": f"p{i}", "timestamp": f"2026-12-12T05:3{i + 1}:00+00:00", "method_name": "SetIamPolicy", "principal_email": ACTOR} for i in range(3)],
        ]
        results = detect_key_creation_then_iam_change(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["event_count"], 4)


if __name__ == "__main__":
    unittest.main()
