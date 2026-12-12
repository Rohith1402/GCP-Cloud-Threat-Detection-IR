"""
Build Splunk SPL and Microsoft Sentinel KQL from the Sigma rules.

  python -m rulepack.convert          # write rulepack/splunk/*.spl, rulepack/sentinel/*.kql
  python -m rulepack.convert --check  # fail if the committed queries are out of date

The conditions are produced by the official pySigma backends
(pysigma-backend-splunk, pysigma-backend-kusto). This script adds the
field mapping for each platform and the query prefix that makes one row
per IAM binding change.

Assumed data sources:
  Splunk:   Splunk Add-on for Google Cloud Platform, Pub/Sub input
            (sourcetype google:gcp:pubsub:message); change index=gcp to yours.
  Sentinel: GCP Pub/Sub Audit Logs connector (table GCPAuditLogs).
"""
import argparse
import sys
from pathlib import Path

from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

from rulepack.evaluate import rule_id_from_file

HERE = Path(__file__).resolve().parent
SIGMA_DIR = HERE / "sigma"
OUT = {"splunk": HERE / "splunk", "sentinel": HERE / "sentinel"}
BINDING_PREFIX = "gcp.audit.binding."

SPLUNK_FIELDS = {
    "gcp.audit.method_name": "data.protoPayload.methodName",
    "gcp.audit.service_name": "data.protoPayload.serviceName",
    "gcp.audit.update_mask": "data.protoPayload.request.updateMask",
    "gcp.audit.binding.action": "BindingAction",
    "gcp.audit.binding.role": "BindingRole",
    "gcp.audit.binding.member": "BindingMember",
}
SENTINEL_FIELDS = {
    "gcp.audit.method_name": "MethodName",
    "gcp.audit.service_name": "ServiceName",
    "gcp.audit.update_mask": "UpdateMask",
    "gcp.audit.binding.action": "BindingAction",
    "gcp.audit.binding.role": "BindingRole",
    "gcp.audit.binding.member": "BindingMember",
}

SPLUNK_BASE = 'index=gcp sourcetype="google:gcp:pubsub:message"'
SPLUNK_BINDINGS = (
    '| spath output=BindingDelta path="data.protoPayload.serviceData.policyDelta.bindingDeltas{}"\n'
    "| mvexpand BindingDelta\n"
    "| spath input=BindingDelta output=BindingAction path=action\n"
    "| spath input=BindingDelta output=BindingRole path=role\n"
    "| spath input=BindingDelta output=BindingMember path=member"
)
SENTINEL_BINDINGS = (
    "| mv-expand BindingDelta = ServiceData.policyDelta.bindingDeltas\n"
    "| extend BindingAction = tostring(BindingDelta.action), "
    "BindingRole = tostring(BindingDelta.role), BindingMember = tostring(BindingDelta.member)"
)
SENTINEL_MASK = "| extend UpdateMask = tostring(Request.updateMask)"


def pipeline(mapping):
    return ProcessingPipeline(name="gcp-audit-fields", items=[
        ProcessingItem(identifier="gcp_fields", transformation=FieldMappingTransformation(mapping)),
    ])


def fields_used(text):
    return {f for f in SPLUNK_FIELDS if f in text}


def build(path):
    """Return (header, splunk_query, kql_query) for one Sigma file."""
    text = path.read_text(encoding="utf-8")
    used = fields_used(text)

    # pySigma changes the rule while converting, so parse it once per backend.
    [spl_condition] = SplunkBackend(pipeline(SPLUNK_FIELDS)).convert(SigmaCollection.from_yaml(text))
    [kql_condition] = KustoBackend(pipeline(SENTINEL_FIELDS)).convert(SigmaCollection.from_yaml(text))
    rule = SigmaCollection.from_yaml(text).rules[0]
    for condition in (spl_condition, kql_condition):
        if "gcp.audit." in condition:
            raise ValueError(f"{path.name}: a field has no platform mapping: {condition}")

    bindings = any(f.startswith(BINDING_PREFIX) for f in used)
    splunk = SPLUNK_BASE + ("\n" + SPLUNK_BINDINGS + "\n| search " if bindings else " ") + spl_condition
    sentinel = ["GCPAuditLogs"]
    if bindings:
        sentinel.append(SENTINEL_BINDINGS)
    if "gcp.audit.update_mask" in used:
        sentinel.append(SENTINEL_MASK)
    sentinel.append("| where " + kql_condition)
    header = f"{rule_id_from_file(path.name)} {rule.title} | level: {rule.level.name.lower()} | built from rulepack/sigma/{path.name}"
    return header, splunk + "\n", "\n".join(sentinel) + "\n"


def outputs():
    files = {}
    for path in sorted(SIGMA_DIR.glob("*.yml")):
        header, spl, kql = build(path)
        files[OUT["splunk"] / f"{path.stem}.spl"] = f"``` {header} ```\n{spl}"
        files[OUT["sentinel"] / f"{path.stem}.kql"] = f"// {header}\n{kql}"
    return files


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="fail if committed queries differ")
    args = parser.parse_args(argv)
    files = outputs()
    if args.check:
        stale = [p for p, text in files.items() if not p.exists() or p.read_text(encoding="utf-8") != text]
        for p in stale:
            print(f"OUT OF DATE  {p.relative_to(HERE.parent)}")
        if stale:
            print("Run: python -m rulepack.convert")
            return 1
        print(f"OK  {len(files)} queries match the Sigma rules")
        return 0
    for directory in OUT.values():
        directory.mkdir(exist_ok=True)
    for path, text in files.items():
        path.write_text(text, encoding="utf-8")
    print(f"Wrote {len(files)} queries ({len(files) // 2} rules x Splunk + Sentinel)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
