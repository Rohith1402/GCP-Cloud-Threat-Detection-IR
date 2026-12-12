# Detection rule pack: Sigma, Splunk SPL, Microsoft Sentinel KQL

The GCP audit-log detections from this project as portable rules. Each rule is written once in [Sigma](https://sigmahq.io), then converted to **Splunk SPL** and **Microsoft Sentinel KQL** with the official pySigma backends. Tests prove the Sigma rules catch the same events as the Python pipeline, and CI fails if a query is out of date with its rule.

| Rule | Sigma | Splunk | Sentinel | ATT&CK | Level |
|---|---|---|---|---|---|
| GCP-IAM-001 IAM policy modified | [yml](sigma/gcp_iam_001_iam_policy_modified.yml) | [spl](splunk/gcp_iam_001_iam_policy_modified.spl) | [kql](sentinel/gcp_iam_001_iam_policy_modified.kql) | T1098.003 | medium |
| GCP-IAM-002 Service-account key created | [yml](sigma/gcp_iam_002_service_account_key_created.yml) | [spl](splunk/gcp_iam_002_service_account_key_created.spl) | [kql](sentinel/gcp_iam_002_service_account_key_created.kql) | T1098.001 | high |
| GCP-IAM-003 Service-account key deleted | [yml](sigma/gcp_iam_003_service_account_key_deleted.yml) | [spl](splunk/gcp_iam_003_service_account_key_deleted.spl) | [kql](sentinel/gcp_iam_003_service_account_key_deleted.kql) | T1531 | medium |
| GCP-IAM-004 Service account created | [yml](sigma/gcp_iam_004_service_account_created.yml) | [spl](splunk/gcp_iam_004_service_account_created.spl) | [kql](sentinel/gcp_iam_004_service_account_created.kql) | T1136.003 | low |
| GCP-IAM-007 Privileged role granted | [yml](sigma/gcp_iam_007_privileged_role_granted.yml) | [spl](splunk/gcp_iam_007_privileged_role_granted.spl) | [kql](sentinel/gcp_iam_007_privileged_role_granted.kql) | T1098.003 | high |
| GCP-IAM-008 User or group granted access | [yml](sigma/gcp_iam_008_user_or_group_granted_access.yml) | [spl](splunk/gcp_iam_008_user_or_group_granted_access.spl) | [kql](sentinel/gcp_iam_008_user_or_group_granted_access.kql) | T1098.003 | medium |
| GCP-LOG-001 Audit logging configuration changed | [yml](sigma/gcp_log_001_audit_logging_changed.yml) | [spl](splunk/gcp_log_001_audit_logging_changed.spl) | [kql](sentinel/gcp_log_001_audit_logging_changed.kql) | T1562.008 | high |

Four of these caught the Stratus Red Team attacks in the [purple-team test](../README.md#attack-emulation-purple-team): GCP-IAM-002, GCP-IAM-007 (three techniques) and GCP-LOG-001.

## Example: GCP-IAM-007 in Sentinel

```kql
GCPAuditLogs
| mv-expand BindingDelta = ServiceData.policyDelta.bindingDeltas
| extend BindingAction = tostring(BindingDelta.action), BindingRole = tostring(BindingDelta.role), BindingMember = tostring(BindingDelta.member)
| where MethodName endswith "SetIamPolicy" and BindingAction =~ "ADD" and (BindingRole in~ ("roles/owner", "roles/editor", ...))
```

One IAM change can add and remove several bindings, so the binding rules expand one row per binding change (`mv-expand` in KQL, `mvexpand` in Splunk). The action, role and member then always come from the same binding: removing an owner while adding a viewer is not reported as a privileged grant.

## Fields

The Sigma rules use a small field set. `convert.py` maps it to each platform.

| Sigma field | GCP audit log | Splunk | Sentinel (GCPAuditLogs) |
|---|---|---|---|
| `gcp.audit.method_name` | `protoPayload.methodName` | `data.protoPayload.methodName` | `MethodName` |
| `gcp.audit.service_name` | `protoPayload.serviceName` | `data.protoPayload.serviceName` | `ServiceName` |
| `gcp.audit.update_mask` | `protoPayload.request.updateMask` | `data.protoPayload.request.updateMask` | `tostring(Request.updateMask)` |
| `gcp.audit.binding.action` / `.role` / `.member` | `protoPayload.serviceData.policyDelta.bindingDeltas[]` | expanded with `spath` + `mvexpand` | expanded with `mv-expand` |

Assumed data sources: Splunk Add-on for Google Cloud Platform with the Pub/Sub input (`sourcetype="google:gcp:pubsub:message"`; change `index=gcp` to your index), and the Microsoft Sentinel GCP Pub/Sub Audit Logs connector (table `GCPAuditLogs`).

## Where the Sigma rules differ from the Python pipeline

The tests check each of these, so they are documented behaviour, not surprises.

- **GCP-IAM-001 fires beside the specific rules.** The Python pipeline gives each event one rule, the most specific. In a SIEM, GCP-IAM-001 also fires on the same change, as context.
- **GCP-LOG-001 fires on every audit-config change.** GCP records the new audit configuration but not what was removed, so a single event cannot show whether logging went down or up. The Python pipeline compares the configuration with the previous change and alerts only on a reduction. A SIEM can do the same with a stateful query; the Sigma rule stays simple and lists "turning logging on" as a false positive.
- **A lone v3 `SetIamPolicy` entry is ignored.** GCP writes a near-empty v3 entry beside each v1 entry. The Python pipeline drops it only when its v1 pair is within 2 seconds; the Sigma rule always skips it.

## Not in the pack

- **GCP-IAM-005, GCP-IAM-006 and GCP-SCC-001 to 004** come from posture scans and Security Command Center findings, not from audit-log events.
- **GCP-SA-001**, the correlations (CORR-001 to 003) and the behaviour rules (BEHAV-001 to 005) count or link several events. They need Sigma correlation rules; they are a possible next step.
- **Permission enumeration** (`testIamPermissions`) is never written to GCP audit logs, so no rule on any platform can see it.

## Use

```bash
pip install pysigma==1.5.1 pysigma-backend-splunk==2.1.0 pysigma-backend-kusto==1.0.1
python -m rulepack.convert            # regenerate splunk/*.spl and sentinel/*.kql
python -m rulepack.convert --check    # what CI runs
python -m pytest -q tests/test_rulepack.py
```

These queries were generated and tested against sample events shaped like real GCP audit entries. They have not been run in a live Splunk or Sentinel instance; field names follow the add-on and connector documentation.
