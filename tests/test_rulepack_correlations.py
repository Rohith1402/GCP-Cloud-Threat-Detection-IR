"""
The Sigma correlation rules must fire on the same event sequences as the
Python correlation and behaviour detectors.

Each scenario is a list of audit events (method, principal, minutes after
a start time, client). The same events go through the Python detector and
through the Sigma correlation rule, and both answers are checked.
"""
import importlib.util
import unittest
from datetime import datetime, timedelta, timezone

from detection import behaviour_anomaly_detector as behav
from detection import event_correlation as corr
from rulepack.evaluate import correlation_fires, load_correlations, load_named_rules

HAS_PYSIGMA = all(importlib.util.find_spec(m) for m in ("sigma", "sigma.backends.splunk", "sigma.backends.kusto"))
START = datetime(2026, 12, 12, 6, 0, tzinfo=timezone.utc)
AGENTS = {"gcloud": "google-cloud-sdk gcloud/500.0.0", "console": "Mozilla/5.0 (Macintosh)", "api": "gl-python/3.12 grpc"}

SA = "google.iam.admin.v1.CreateServiceAccount"
KEY = "google.iam.admin.v1.CreateServiceAccountKey"
POLICY = "SetIamPolicy"
DELETE_KEY = "google.iam.admin.v1.DeleteServiceAccountKey"
ENABLE = "google.api.serviceusage.v1.ServiceUsage.EnableService"
ACCOUNT_DISCOVERY = ["google.iam.admin.v1.ListServiceAccounts", "google.iam.admin.v1.GetServiceAccount",
                     "google.iam.admin.v1.ListServiceAccountKeys", "google.iam.admin.v1.GetServiceAccountKey"]
PERMISSION_DISCOVERY = ["GetIamPolicy", "google.iam.admin.v1.QueryGrantableRoles"]

PYTHON = {
    "CORR-001": corr.detect_account_creation_then_key,
    "CORR-002": corr.detect_key_creation_then_iam_change,
    "CORR-003": corr.detect_repeated_sensitive_activity,
    "BEHAV-001": behav.detect_admin_activity_spike,
    "BEHAV-002": behav.detect_repeated_service_enablement,
    "BEHAV-003": behav.detect_unusual_service_account_activity,
    "BEHAV-004": behav.detect_cloud_account_enumeration,
    "BEHAV-005": behav.detect_iam_permission_discovery,
}


def events(*items, who="admin@example.com"):
    """items: (method, minutes) or (method, minutes, client) or (method, minutes, client, principal)."""
    out = []
    for n, item in enumerate(items):
        method, minutes, client, principal = (list(item) + [None, None])[:4]
        out.append({
            "event_id": f"e{n}", "method_name": method, "principal_email": principal or who,
            "timestamp": (START + timedelta(minutes=minutes)).isoformat(),
            "client_type": {"gcloud": "gcloud", "console": "console", "api": "client_library"}.get(client or "gcloud"),
            "_agent": AGENTS[client or "gcloud"],
        })
    return out


def sigma_events(evts):
    return [(datetime.fromisoformat(e["timestamp"]), [{
        "gcp.audit.method_name": e["method_name"],
        "gcp.audit.principal_email": e["principal_email"],
        "gcp.audit.user_agent": e["_agent"],
    }]) for e in evts]


def python_fires(rule_id, evts):
    clean = [{k: v for k, v in e.items() if not k.startswith("_")} for e in evts]
    return bool(PYTHON[rule_id](clean))


SCENARIOS = [
    # rule, name, events, Python fires, Sigma fires
    ("CORR-001", "account then key in 30 min", events((SA, 0), (KEY, 30)), True, True),
    ("CORR-001", "key 61 min later", events((SA, 0), (KEY, 61)), False, False),
    ("CORR-001", "key before account", events((KEY, 0), (SA, 5)), False, False),
    ("CORR-001", "different principals", events((SA, 0, None, "a@example.com"), (KEY, 5, None, "b@example.com")), False, False),
    ("CORR-002", "key then policy change", events((KEY, 0), (POLICY, 10)), True, True),
    ("CORR-002", "policy change then key", events((POLICY, 0), (KEY, 10)), False, False),
    ("CORR-003", "three actions in 15 min", events((SA, 0), (KEY, 5), (POLICY, 14)), True, True),
    ("CORR-003", "three actions over 16 min", events((SA, 0), (KEY, 5), (POLICY, 16)), False, False),
    ("CORR-003", "deletions do not count", events((DELETE_KEY, 0), (DELETE_KEY, 1), (DELETE_KEY, 2)), False, False),
    ("BEHAV-001", "five IAM operations in 10 min", events((SA, 0), (KEY, 2), (POLICY, 4), (DELETE_KEY, 6), (POLICY, 9)), True, True),
    ("BEHAV-001", "four IAM operations", events((SA, 0), (KEY, 2), (POLICY, 4), (DELETE_KEY, 6)), False, False),
    ("BEHAV-002", "three APIs enabled", events((ENABLE, 0), (ENABLE, 1), (ENABLE, 2)), True, True),
    ("BEHAV-002", "two APIs enabled", events((ENABLE, 0), (ENABLE, 1)), False, False),
    ("BEHAV-003", "account then key", events((SA, 0), (KEY, 59)), True, True),
    ("BEHAV-004", "six calls, three methods",
     events(*[(ACCOUNT_DISCOVERY[i % 3], i) for i in range(6)]), True, True),
    ("BEHAV-004", "console browsing does not count",
     events(*[(ACCOUNT_DISCOVERY[i % 3], i, "console") for i in range(6)]), False, False),
    ("BEHAV-004", "six calls, two methods",
     events(*[(ACCOUNT_DISCOVERY[i % 2], i) for i in range(6)]), False, False),
    ("BEHAV-005", "six calls, two methods", events(*[(PERMISSION_DISCOVERY[i % 2], i) for i in range(6)]), True, True),
    ("BEHAV-005", "one method only", events(*[(PERMISSION_DISCOVERY[0], i) for i in range(8)]), False, False),
]

# Where Sigma is broader on purpose (one condition per correlation): documented in rulepack/README.md.
KNOWN_BROADER = [
    ("BEHAV-004", "three methods, only three calls", events(*[(ACCOUNT_DISCOVERY[i], i) for i in range(3)])),
    ("BEHAV-005", "two methods, only two calls", events((PERMISSION_DISCOVERY[0], 0), (PERMISSION_DISCOVERY[1], 1))),
]


class CorrelationParityTests(unittest.TestCase):
    named = load_named_rules()
    correlations = load_correlations()

    def test_pack_has_every_multi_event_rule(self):
        self.assertEqual(sorted(self.correlations), sorted(PYTHON))

    def test_scenarios(self):
        for rule_id, name, evts, py_expected, sigma_expected in SCENARIOS:
            with self.subTest(f"{rule_id}: {name}"):
                self.assertEqual(python_fires(rule_id, evts), py_expected)
                fired = correlation_fires(self.correlations[rule_id], self.named, sigma_events(evts))
                self.assertEqual(bool(fired), sigma_expected)
                if sigma_expected:
                    self.assertEqual(fired, {evts[0]["principal_email"]})

    def test_documented_broader_cases(self):
        for rule_id, name, evts in KNOWN_BROADER:
            with self.subTest(f"{rule_id}: {name}"):
                self.assertFalse(python_fires(rule_id, evts))
                self.assertTrue(correlation_fires(self.correlations[rule_id], self.named, sigma_events(evts)))

    def test_every_correlation_is_complete(self):
        from detection.mitre_mapping import MITRE_MAPPINGS
        for rule_id, rule in self.correlations.items():
            with self.subTest(rule_id):
                for key in ("title", "id", "description", "correlation", "level"):
                    self.assertIn(key, rule)
                self.assertEqual(rule["correlation"]["group-by"], ["gcp.audit.principal_email"])
                for name in rule["correlation"]["rules"]:
                    self.assertIn(name, self.named)
                mapping = MITRE_MAPPINGS.get(rule_id)
                if mapping:
                    self.assertIn(f"attack.{mapping['technique_id'].lower()}", rule.get("tags", []))
                else:
                    self.assertFalse(any(t.startswith("attack.t") for t in rule.get("tags", [])))


@unittest.skipUnless(HAS_PYSIGMA, "pySigma not installed")
class CorrelationConversionTests(unittest.TestCase):
    def test_pysigma_parses_and_resolves_every_correlation(self):
        from rulepack.convert import validate_collection
        from sigma.correlations import SigmaCorrelationRule
        collection = validate_collection()
        self.assertEqual(sum(isinstance(r, SigmaCorrelationRule) for r in collection.rules), 8)

    def test_query_templates(self):
        from rulepack.convert import outputs
        files = {p.name: text for p, text in outputs().items()}
        self.assertIn("transaction principal startswith=eval(step=1) endswith=eval(step=2) maxspan=60m",
                      files["corr_001_service_account_then_key.spl"])
        self.assertIn("| where SecondTime between (FirstTime .. FirstTime + 60m)", files["corr_001_service_account_then_key.kql"])
        self.assertIn("streamstats time_window=15m count as event_count by principal", files["corr_003_repeated_sensitive_admin.spl"])
        self.assertIn("| where EventCount >= 3", files["corr_003_repeated_sensitive_admin.kql"])
        self.assertIn("dc(value) as distinct_values", files["behav_004_cloud_account_enumeration.spl"])
        self.assertIn("UserAgent = tostring(RequestMetadata.callerSuppliedUserAgent)", files["behav_005_iam_permission_discovery.kql"])
        for text in files.values():
            self.assertNotIn("gcp.audit.", text.split("\n", 1)[1])


if __name__ == "__main__":
    unittest.main()
