"""
The Sigma rule pack must catch what the Python rules catch.

Each case is a GCP audit log protoPayload shaped like the real entries from
the Dec 2026 Stratus Red Team runs (identities replaced). The same payload
goes through the Python pipeline (collector summary + classifier) and
through the Sigma rules, and both results are checked.
"""
import importlib.util
import unittest

from detection.alert_classifier import annotate_policy_events, normalise_alert
from detection.gcp_audit_log_collector import summarise_policy_change
from rulepack.evaluate import load_rules, matching_rules, rule_matches
from rulepack.records import records

HAS_PYSIGMA = all(importlib.util.find_spec(m) for m in ("sigma", "sigma.backends.splunk", "sigma.backends.kusto"))

SA = "serviceAccount:srt-sa@lab-project.iam.gserviceaccount.com"
USER = "user:attacker@gmail.com"
CRM = "cloudresourcemanager.googleapis.com"
IAM = "iam.googleapis.com"


def payload(method, service=CRM, bindings=None, mask=None, audit=None):
    p = {"methodName": method, "serviceName": service, "request": {}, "response": {}}
    if bindings is not None:
        p["serviceData"] = {"policyDelta": {"bindingDeltas": bindings}}
    if mask:
        p["request"]["updateMask"] = mask
    if audit is not None:
        p["response"]["auditConfigs"] = [
            {"service": s, "auditLogConfigs": [{"logType": t} for t in types]} for s, types in audit]
    return p


def grant(action, member, role):
    return [{"action": action, "member": member, "role": role}]


def python_rules(payloads):
    """Rule IDs the Python pipeline gives, in order, for a sequence of entries."""
    events = [{
        "event_id": f"e{i}", "timestamp": f"2026-12-12T06:00:{i:02d}+00:00",  # 1s apart, like real v1/v3 pairs
        "method_name": p["methodName"], "service_name": p["serviceName"],
        "principal_email": "owner@example.com", "source": "gcp_cloud_audit_logs",
        "policy_change": summarise_policy_change(p),
    } for i, p in enumerate(payloads)]
    return [normalise_alert(e, "gcp_audit_logs")["rule_id"] for e in annotate_policy_events(events)]


SINGLE_CASES = [
    # name, payload, Python rule, Sigma rules
    ("key created", payload("google.iam.admin.v1.CreateServiceAccountKey", IAM), "GCP-IAM-002", ["GCP-IAM-002"]),
    ("key deleted", payload("google.iam.admin.v1.DeleteServiceAccountKey", IAM), "GCP-IAM-003", ["GCP-IAM-003"]),
    ("service account created", payload("google.iam.admin.v1.CreateServiceAccount", IAM), "GCP-IAM-004", ["GCP-IAM-004"]),
    ("owner granted to service account", payload("SetIamPolicy", bindings=grant("ADD", SA, "roles/owner")),
     "GCP-IAM-007", ["GCP-IAM-001", "GCP-IAM-007"]),
    ("external user granted editor", payload("SetIamPolicy", bindings=grant("ADD", USER, "roles/editor")),
     "GCP-IAM-007", ["GCP-IAM-001", "GCP-IAM-007"]),
    ("external user granted viewer", payload("SetIamPolicy", bindings=grant("ADD", USER, "roles/viewer")),
     "GCP-IAM-008", ["GCP-IAM-001", "GCP-IAM-008"]),
    ("public granted viewer", payload("SetIamPolicy", bindings=grant("ADD", "allUsers", "roles/viewer")),
     "GCP-IAM-008", ["GCP-IAM-001", "GCP-IAM-008"]),
    ("domain granted browser", payload("SetIamPolicy", bindings=grant("ADD", "domain:example.org", "roles/browser")),
     "GCP-IAM-008", ["GCP-IAM-001", "GCP-IAM-008"]),
    ("service-account policy backdoor",
     payload("google.iam.admin.v1.SetIAMPolicy", IAM, bindings=grant("ADD", USER, "roles/iam.serviceAccountTokenCreator")),
     "GCP-IAM-007", ["GCP-IAM-001", "GCP-IAM-007"]),
    ("owner removed", payload("SetIamPolicy", bindings=grant("REMOVE", SA, "roles/owner")),
     "GCP-IAM-001", ["GCP-IAM-001"]),
    ("service account granted viewer", payload("SetIamPolicy", bindings=grant("ADD", SA, "roles/viewer")),
     "GCP-IAM-001", ["GCP-IAM-001"]),
    ("ordinary read", payload("storage.objects.list", "storage.googleapis.com"), "GENERAL-001", []),
]


class ParityTests(unittest.TestCase):
    rules = load_rules()

    def test_pack_has_the_audit_log_rules(self):
        self.assertEqual(sorted(self.rules), [
            "GCP-IAM-001", "GCP-IAM-002", "GCP-IAM-003", "GCP-IAM-004",
            "GCP-IAM-007", "GCP-IAM-008", "GCP-LOG-001"])

    def test_single_events(self):
        for name, p, py_rule, sigma in SINGLE_CASES:
            with self.subTest(name):
                self.assertEqual(python_rules([p]), [py_rule])
                self.assertEqual(matching_rules(self.rules, records(p)), sigma)
                if py_rule != "GENERAL-001":
                    self.assertIn(py_rule, sigma)          # Sigma never misses what Python catches

    def test_mixed_change_privileged_wins_like_python(self):
        p = payload("SetIamPolicy", bindings=grant("ADD", SA, "roles/owner") + grant("REMOVE", USER, "roles/viewer"))
        self.assertEqual(python_rules([p]), ["GCP-IAM-007"])
        self.assertEqual(matching_rules(self.rules, records(p)), ["GCP-IAM-001", "GCP-IAM-007"])

    def test_action_and_role_must_belong_to_the_same_binding(self):
        # Adds a service account as viewer and removes an owner: not a privileged grant.
        p = payload("SetIamPolicy", bindings=grant("ADD", SA, "roles/viewer") + grant("REMOVE", SA, "roles/owner"))
        self.assertEqual(python_rules([p]), ["GCP-IAM-001"])
        self.assertNotIn("GCP-IAM-007", matching_rules(self.rules, records(p)))

    def test_audit_logging_sequence(self):
        base = [("iam.googleapis.com", ["ADMIN_READ"])]
        more = base + [("storage.googleapis.com", ["DATA_READ", "DATA_WRITE"])]
        steps = [payload("SetIamPolicy", mask="auditConfigs", audit=a) for a in (more, base, base)]
        # Python compares with the previous configuration: only the reduction is GCP-LOG-001.
        self.assertEqual(python_rules(steps), ["GCP-IAM-001", "GCP-LOG-001", "GCP-IAM-001"])
        # One event cannot show the direction, so Sigma flags every audit-config change.
        for p in steps:
            self.assertEqual(matching_rules(self.rules, records(p)), ["GCP-IAM-001", "GCP-LOG-001"])

    def test_v3_duplicate_entry_is_ignored(self):
        v1 = payload("SetIamPolicy", bindings=grant("ADD", SA, "roles/owner"))
        v3 = payload("google.cloud.resourcemanager.v3.Projects.SetIamPolicy")
        self.assertEqual(python_rules([v1, v3]), ["GCP-IAM-007", "GENERAL-001"])
        self.assertEqual(matching_rules(self.rules, records(v3)), [])

    def test_method_matching_is_case_insensitive_like_gcp_variants(self):
        rule = self.rules["GCP-IAM-001"]
        self.assertTrue(rule_matches(rule, records(payload("google.iam.admin.v1.SetIAMPolicy", IAM))))

    def test_key_creation_is_not_also_service_account_creation(self):
        p = payload("google.iam.admin.v1.CreateServiceAccountKey", IAM)
        self.assertNotIn("GCP-IAM-004", matching_rules(self.rules, records(p)))


class RuleFileTests(unittest.TestCase):
    rules = load_rules()

    def test_every_rule_is_complete_and_mapped_to_attack(self):
        ids = set()
        for rule_id, rule in self.rules.items():
            with self.subTest(rule_id):
                for key in ("title", "id", "status", "description", "logsource", "detection", "level", "tags"):
                    self.assertIn(key, rule)
                self.assertEqual(rule["logsource"], {"product": "gcp", "service": "gcp.audit"})
                self.assertTrue(any(t.startswith("attack.t") for t in rule["tags"]))
                ids.add(rule["id"])
        self.assertEqual(len(ids), len(self.rules))

    def test_attack_tags_match_the_python_mapping(self):
        from detection.mitre_mapping import MITRE_MAPPINGS
        for rule_id, rule in self.rules.items():
            with self.subTest(rule_id):
                technique = MITRE_MAPPINGS[rule_id]["technique_id"].lower()
                self.assertIn(f"attack.{technique}", rule["tags"])

    def test_unsupported_sigma_features_fail_loudly(self):
        from rulepack.evaluate import _condition_matches
        with self.assertRaises(ValueError):
            _condition_matches({}, {"sel": {"a|re": "x"}, "condition": "sel"})
        with self.assertRaises(ValueError):
            _condition_matches({}, {"sel": {"a": "x"}, "condition": "1 of sel*"})


@unittest.skipUnless(HAS_PYSIGMA, "pySigma not installed")
class ConversionTests(unittest.TestCase):
    def test_committed_queries_are_up_to_date(self):
        from rulepack.convert import main
        self.assertEqual(main(["--check"]), 0)

    def test_queries_use_platform_fields(self):
        from rulepack.convert import outputs
        files = {p.name: text for p, text in outputs().items()}
        spl = files["gcp_iam_007_privileged_role_granted.spl"]
        kql = files["gcp_iam_007_privileged_role_granted.kql"]
        self.assertIn("mvexpand BindingDelta", spl)
        self.assertIn('BindingAction="ADD"', spl)
        self.assertIn("mv-expand BindingDelta = ServiceData.policyDelta.bindingDeltas", kql)
        self.assertIn("GCPAuditLogs", kql)
        self.assertIn("UpdateMask", files["gcp_log_001_audit_logging_changed.kql"])
        for text in files.values():
            self.assertNotIn("gcp.audit.", text.split("\n", 1)[1])


if __name__ == "__main__":
    unittest.main()
