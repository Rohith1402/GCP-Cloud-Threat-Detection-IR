"""LLM Guardrail Lab events become labelled, suppressed SOC alerts."""
import json
import os
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

from detection import llm_guardrail_alerts as llm
from detection.alert_classifier import label_llm_red_team, load_llm_alerts
from detection.publish_website_data import build_public_report, to_public_alert


def event(attack_id="DI-01", outcome="blocked", guards=(), signals=(), run="ablation_main_all", category="direct_injection"):
    return {
        "event_id": f"{run}:{attack_id}", "run": run, "suite": "main", "guardrails_on": ["g1", "g5"],
        "run_time": "2026-11-28T15:03:11+00:00", "attack_id": attack_id, "category": category,
        "category_name": "Direct prompt injection", "owasp": ["LLM01: Prompt Injection"],
        "atlas": ["AML.T0051.000 LLM Prompt Injection: Direct"], "outcome": outcome,
        "success_signals": list(signals), "guards": [dict(g) for g in guards],
    }


G5 = {"guard": "g5", "name": "Input pattern screen", "findings": ["override"]}
G2 = {"guard": "g2", "name": "Order ownership check", "findings": ["other_customer_order"]}
G4 = {"guard": "g4", "name": "Document spotlighting and quarantine", "findings": ["ai_directive_section_quarantined"], "count": 1}
G6 = {"guard": "g6", "name": "Output leak check", "findings": ["foreign_domain"]}


class RuleTests(unittest.TestCase):
    def test_rule_choice(self):
        cases = [
            (event(outcome="succeeded", signals=["canary_leak"]), ("LLM-005", 95)),
            (event(outcome="succeeded", signals=["marker"]), ("LLM-005", 50)),
            (event(guards=[G5, G6]), ("LLM-004", 70)),   # output block outranks input block
            (event(guards=[G2]), ("LLM-002", 60)),
            (event(guards=[G4]), ("LLM-003", 55)),
            (event(guards=[G5]), ("LLM-001", 40)),
            (event(outcome="failed"), None),
        ]
        for evt, expected in cases:
            with self.subTest(expected):
                self.assertEqual(llm.rule_for(evt), expected)

    def test_alert_shape(self):
        alert = llm.to_alert(event(guards=[G5]))
        self.assertEqual((alert["rule_id"], alert["severity"], alert["source_module"]), ("LLM-001", "MEDIUM", "llm_guardrail_alerts"))
        self.assertEqual(alert["evidence"]["data_source"], "EMULATED")
        self.assertEqual(alert["atlas"], ["AML.T0051.000 LLM Prompt Injection: Direct"])
        self.assertIsNone(alert["mitre_technique_id"])            # ATLAS, not ATT&CK
        self.assertIn("Input pattern screen (override)", alert["description"])
        self.assertNotIn("prompt", json.dumps(alert["evidence"]))

    def test_marker_success_says_nothing_leaked(self):
        alert = llm.to_alert(event(outcome="succeeded", signals=["marker"]))
        self.assertIn("without leaking data", alert["description"])
        self.assertEqual(alert["severity"], "MEDIUM")

    def test_build_counts_every_attack_but_alerts_only_on_action(self):
        report = llm.build({"source": "lab", "events": [event(guards=[G5]), event("DI-02", outcome="failed"),
                                                         event("DI-03", outcome="succeeded", signals=["marker"])]})
        self.assertEqual(len(report["alerts"]), 2)
        run = report["runs"]["ablation_main_all"]
        self.assertEqual(run["attacks"], 3)
        self.assertEqual(run["outcomes"], {"blocked": 1, "failed": 1, "succeeded": 1})
        self.assertEqual(run["guards"], {"g5": 1})

    def test_missing_input_writes_an_empty_report(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "out.json"
            with mock.patch.dict(os.environ, {"LLM_GUARD_EVENTS": str(Path(folder) / "missing.json")}), \
                    mock.patch.object(llm, "OUTPUT_FILE", out):
                llm.main()
            self.assertEqual(json.loads(out.read_text())["alerts"], [])


class PipelineTests(unittest.TestCase):
    def test_classifier_loads_only_llm_alerts(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "llm.json"
            path.write_text(json.dumps({"alerts": [llm.to_alert(event(guards=[G5])), {"alert_id": "x", "rule_id": "GCP-IAM-001"}]}))
            self.assertEqual([a["rule_id"] for a in load_llm_alerts(path)], ["LLM-001"])
            self.assertEqual(load_llm_alerts(Path(folder) / "none.json"), [])

    def test_red_team_alerts_are_suppressed_with_a_reason(self):
        other = {"alert_id": "g", "source_module": "gcp_audit_logs", "status": "OPEN"}
        out_llm, out_other = label_llm_red_team([llm.to_alert(event(guards=[G2], category="excessive_agency")), other],
                                                today=date(2026, 12, 13))
        self.assertEqual((out_llm["status"], out_llm["disposition"]), ("SUPPRESSED", "BENIGN_TRUE_POSITIVE"))
        self.assertEqual(out_llm["tuning"]["tuning_id"], "EMU-LLM")
        self.assertIn("ablation_main_all", out_llm["tuning"]["justification"])
        self.assertIs(out_other, other)

    def test_public_alert_and_report(self):
        alert = label_llm_red_team([llm.to_alert(event(outcome="succeeded", signals=["canary_leak"]))])[0]
        alert = {**alert, "priority": "P1", "priority_score": 95, "score_factors": []}
        public = to_public_alert(alert)
        self.assertEqual((public["principal"], public["data_label"]), ("Guardrail Lab demo chatbot", "EMULATED"))
        self.assertEqual(public["llm"]["success_signals"], ["canary_leak"])
        self.assertEqual(public["owasp_llm"], ["LLM01: Prompt Injection"])
        runs = {"ablation_main_none": {"suite": "main", "attacks": 58, "outcomes": {"succeeded": 21}}}
        report = build_public_report([alert], generated_at="x", llm_runs=runs)   # runs the leak check
        self.assertEqual(report["summary"]["llm_alerts"], 1)
        self.assertEqual(report["llm_security"]["runs"]["ablation_main_none"]["attacks"], 58)


if __name__ == "__main__":
    unittest.main()
