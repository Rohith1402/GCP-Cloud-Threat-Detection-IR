"""
Build Splunk SPL and Microsoft Sentinel KQL from the Sigma rules.

  python -m rulepack.convert          # write rulepack/splunk/*.spl, rulepack/sentinel/*.kql
  python -m rulepack.convert --check  # fail if the committed queries are out of date

The conditions are produced by the official pySigma backends
(pysigma-backend-splunk, pysigma-backend-kusto). This script adds the
field mapping for each platform and the query prefix that makes one row
per IAM binding change.

Correlation rules (rulepack/correlations/) are standard Sigma correlation
rules. The pySigma Splunk backend has no "A then B" (temporal_ordered)
support and the Kusto backend has no correlation support, so each
correlation is built from the backend-converted conditions of its base
rules plus a fixed sliding-window template per platform:
  event_count       Splunk streamstats time_window; KQL self-join on the window
  value_count       Splunk streamstats dc(); KQL self-join + dcount()
  temporal_ordered  Splunk transaction startswith/endswith; KQL join on time order

Assumed data sources:
  Splunk:   Splunk Add-on for Google Cloud Platform, Pub/Sub input
            (sourcetype google:gcp:pubsub:message); change index=gcp to yours.
  Sentinel: GCP Pub/Sub Audit Logs connector (table GCPAuditLogs).
"""
import argparse
import sys
from pathlib import Path

import yaml
from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

from rulepack.evaluate import rule_id_from_file

HERE = Path(__file__).resolve().parent
SIGMA_DIR = HERE / "sigma"
HELPERS_DIR = SIGMA_DIR / "helpers"
CORRELATIONS_DIR = HERE / "correlations"
OUT = {"splunk": HERE / "splunk", "sentinel": HERE / "sentinel"}
BINDING_PREFIX = "gcp.audit.binding."

SPLUNK_FIELDS = {
    "gcp.audit.method_name": "data.protoPayload.methodName",
    "gcp.audit.service_name": "data.protoPayload.serviceName",
    "gcp.audit.update_mask": "data.protoPayload.request.updateMask",
    "gcp.audit.principal_email": "data.protoPayload.authenticationInfo.principalEmail",
    "gcp.audit.user_agent": "data.protoPayload.requestMetadata.callerSuppliedUserAgent",
    "gcp.audit.binding.action": "BindingAction",
    "gcp.audit.binding.role": "BindingRole",
    "gcp.audit.binding.member": "BindingMember",
}
SENTINEL_FIELDS = {
    "gcp.audit.method_name": "MethodName",
    "gcp.audit.service_name": "ServiceName",
    "gcp.audit.update_mask": "UpdateMask",
    "gcp.audit.principal_email": "PrincipalEmail",
    "gcp.audit.user_agent": "UserAgent",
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
SENTINEL_AGENT = "| extend UserAgent = tostring(RequestMetadata.callerSuppliedUserAgent)"


def pipeline(mapping):
    return ProcessingPipeline(name="gcp-audit-fields", items=[
        ProcessingItem(identifier="gcp_fields", transformation=FieldMappingTransformation(mapping)),
    ])


def fields_used(text):
    return {f for f in SPLUNK_FIELDS if f in text}


def convert_conditions(text):
    """Backend-converted (splunk, kql) conditions and the fields one rule uses."""
    used = fields_used(text)
    # pySigma changes the rule while converting, so parse it once per backend.
    [spl] = SplunkBackend(pipeline(SPLUNK_FIELDS)).convert(SigmaCollection.from_yaml(text))
    [kql] = KustoBackend(pipeline(SENTINEL_FIELDS)).convert(SigmaCollection.from_yaml(text))
    for condition in (spl, kql):
        if "gcp.audit." in condition:
            raise ValueError(f"a field has no platform mapping: {condition}")
    return spl, kql, used


def splunk_search(spl, used):
    bindings = any(f.startswith(BINDING_PREFIX) for f in used)
    return SPLUNK_BASE + ("\n" + SPLUNK_BINDINGS + "\n| search " if bindings else " ") + spl


def sentinel_lines(kql, used):
    lines = ["GCPAuditLogs"]
    if any(f.startswith(BINDING_PREFIX) for f in used):
        lines.append(SENTINEL_BINDINGS)
    if "gcp.audit.update_mask" in used:
        lines.append(SENTINEL_MASK)
    if "gcp.audit.user_agent" in used:
        lines.append(SENTINEL_AGENT)
    lines.append("| where " + kql)
    return lines


def build(path):
    """Return (header, splunk_query, kql_query) for one Sigma file."""
    text = path.read_text(encoding="utf-8")
    spl, kql, used = convert_conditions(text)
    rule = SigmaCollection.from_yaml(text).rules[0]
    header = f"{rule_id_from_file(path.name)} {rule.title} | level: {rule.level.name.lower()} | built from rulepack/sigma/{path.name}"
    return header, splunk_search(spl, used) + "\n", "\n".join(sentinel_lines(kql, used)) + "\n"


def named_rule_texts():
    texts = {}
    for path in sorted(SIGMA_DIR.glob("*.yml")) + sorted(HELPERS_DIR.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        name = yaml.safe_load(text).get("name")
        if name:
            texts[name] = text
    return texts


def validate_collection():
    """pySigma must parse every rule and resolve every correlation reference."""
    paths = sorted(SIGMA_DIR.glob("*.yml")) + sorted(HELPERS_DIR.glob("*.yml")) + sorted(CORRELATIONS_DIR.glob("*.yml"))
    collection = SigmaCollection.from_yaml("\n---\n".join(p.read_text(encoding="utf-8") for p in paths))
    collection.resolve_rule_references()
    return collection


def build_correlation(path, named):
    """Return (header, splunk_query, kql_query) for one Sigma correlation file."""
    spec_doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    spec = spec_doc["correlation"]
    kind, span = spec["type"], spec["timespan"]
    [group] = spec["group-by"]
    spl_group, kql_group = SPLUNK_FIELDS[group], SENTINEL_FIELDS[group]
    bases = [convert_conditions(named[name]) for name in spec["rules"]]
    header = f"{rule_id_from_file(path.name)} {spec_doc['title']} | level: {spec_doc['level']} | correlation: {kind}, {span} | built from rulepack/correlations/{path.name}"

    if kind in ("event_count", "value_count"):
        [(spl, kql, used)] = bases
        threshold = spec["condition"]["gte"]
        if kind == "event_count":
            splunk = (f"{splunk_search(spl, used)}\n| eval principal='{spl_group}'\n| sort 0 _time\n"
                      f"| streamstats time_window={span} count as event_count by principal\n"
                      f"| where event_count >= {threshold}")
            sentinel = "\n".join([
                "let Events = " + "\n".join(sentinel_lines(kql, used)),
                f"| project TimeGenerated, {kql_group};",
                "Events",
                f"| join kind=inner (Events | project {kql_group}, LaterTime = TimeGenerated) on {kql_group}",
                f"| where LaterTime between (TimeGenerated .. TimeGenerated + {span})",
                f"| summarize EventCount = count() by {kql_group}, WindowStart = TimeGenerated",
                f"| where EventCount >= {threshold}",
            ])
        else:
            field = spec["condition"]["field"]
            spl_field, kql_field = SPLUNK_FIELDS[field], SENTINEL_FIELDS[field]
            splunk = (f"{splunk_search(spl, used)}\n| eval principal='{spl_group}', value='{spl_field}'\n| sort 0 _time\n"
                      f"| streamstats time_window={span} dc(value) as distinct_values count as event_count by principal\n"
                      f"| where distinct_values >= {threshold}")
            sentinel = "\n".join([
                "let Events = " + "\n".join(sentinel_lines(kql, used)),
                f"| project TimeGenerated, {kql_group}, Value = {kql_field};",
                "Events",
                f"| join kind=inner (Events | project {kql_group}, LaterTime = TimeGenerated, LaterValue = Value) on {kql_group}",
                f"| where LaterTime between (TimeGenerated .. TimeGenerated + {span})",
                f"| summarize DistinctValues = dcount(LaterValue), EventCount = count() by {kql_group}, WindowStart = TimeGenerated",
                f"| where DistinctValues >= {threshold}",
            ])
    elif kind == "temporal_ordered":
        (spl_a, kql_a, used_a), (spl_b, kql_b, used_b) = bases
        inner_b = splunk_search(spl_b, used_b)
        splunk = (f"{splunk_search(spl_a, used_a)}\n| eval step=1\n| append [search {inner_b} | eval step=2]\n"
                  f"| eval principal='{spl_group}'\n| sort 0 -_time\n"
                  f"| transaction principal startswith=eval(step=1) endswith=eval(step=2) maxspan={span}")
        sentinel = "\n".join([
            "let First = " + "\n".join(sentinel_lines(kql_a, used_a)),
            f"| project {kql_group}, FirstTime = TimeGenerated;",
            "let Second = " + "\n".join(sentinel_lines(kql_b, used_b)),
            f"| project {kql_group}, SecondTime = TimeGenerated;",
            "First",
            f"| join kind=inner Second on {kql_group}",
            f"| where SecondTime between (FirstTime .. FirstTime + {span})",
            f"| summarize SecondTime = min(SecondTime) by {kql_group}, FirstTime",
        ])
    else:
        raise ValueError(f"{path.name}: unsupported correlation type {kind}")
    return header, splunk + "\n", sentinel + "\n"


def outputs():
    validate_collection()
    files = {}
    for path in sorted(SIGMA_DIR.glob("*.yml")):
        header, spl, kql = build(path)
        files[OUT["splunk"] / f"{path.stem}.spl"] = f"``` {header} ```\n{spl}"
        files[OUT["sentinel"] / f"{path.stem}.kql"] = f"// {header}\n{kql}"
    named = named_rule_texts()
    for path in sorted(CORRELATIONS_DIR.glob("*.yml")):
        header, spl, kql = build_correlation(path, named)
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
    print(f"Wrote {len(files)} queries ({len(files) // 2} rules and correlations x Splunk + Sentinel)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
