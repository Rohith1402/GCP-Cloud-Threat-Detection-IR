# Detection rule pack: Sigma, Splunk SPL, Microsoft Sentinel KQL

The GCP audit-log detections from this project as portable rules: **7 single-event rules and 8 correlation rules**. Each is written once in [Sigma](https://sigmahq.io), then converted to **Splunk SPL** and **Microsoft Sentinel KQL**. Tests prove the Sigma rules fire on the same events and event sequences as the Python pipeline, and CI fails if a query is out of date with its rule.

## Single-event rules

| Rule | Sigma | Splunk | Sentinel | ATT&CK | Level |
|---|---|---|---|---|---|
| GCP-IAM-001 IAM policy modified | [yml](sigma/gcp_iam_001_iam_policy_modified.yml) | [spl](splunk/gcp_iam_001_iam_policy_modified.spl) | [kql](sentinel/gcp_iam_001_iam_policy_modified.kql) | T1098.003 | medium |
| GCP-IAM-002 Service-account key created | [yml](sigma/gcp_iam_002_service_account_key_created.yml) | [spl](splunk/gcp_iam_002_service_account_key_created.spl) | [kql](sentinel/gcp_iam_002_service_account_key_created.kql) | T1098.001 | high |
| GCP-IAM-003 Service-account key deleted | [yml](sigma/gcp_iam_003_service_account_key_deleted.yml) | [spl](splunk/gcp_iam_003_service_account_key_deleted.spl) | [kql](sentinel/gcp_iam_003_service_account_key_deleted.kql) | T1531 | medium |
| GCP-IAM-004 Service account created | [yml](sigma/gcp_iam_004_service_account_created.yml) | [spl](splunk/gcp_iam_004_service_account_created.spl) | [kql](sentinel/gcp_iam_004_service_account_created.kql) | T1136.003 | low |
| GCP-IAM-007 Privileged role granted | [yml](sigma/gcp_iam_007_privileged_role_granted.yml) | [spl](splunk/gcp_iam_007_privileged_role_granted.spl) | [kql](sentinel/gcp_iam_007_privileged_role_granted.kql) | T1098.003 | high |
| GCP-IAM-008 User or group granted access | [yml](sigma/gcp_iam_008_user_or_group_granted_access.yml) | [spl](splunk/gcp_iam_008_user_or_group_granted_access.spl) | [kql](sentinel/gcp_iam_008_user_or_group_granted_access.kql) | T1098.003 | medium |
| GCP-LOG-001 Audit logging configuration changed | [yml](sigma/gcp_log_001_audit_logging_changed.yml) | [spl](splunk/gcp_log_001_audit_logging_changed.spl) | [kql](sentinel/gcp_log_001_audit_logging_changed.kql) | T1562.008 | high |

## Correlation rules (multi-event)

| Rule | Sigma | Splunk | Sentinel | Type | ATT&CK | Level |
|---|---|---|---|---|---|---|
| CORR-001 Service account created, then a key | [yml](correlations/corr_001_service_account_then_key.yml) | [spl](splunk/corr_001_service_account_then_key.spl) | [kql](sentinel/corr_001_service_account_then_key.kql) | A then B within 60 min | T1098.001 | high |
| CORR-002 Key created, then IAM policy changed | [yml](correlations/corr_002_key_then_iam_change.yml) | [spl](splunk/corr_002_key_then_iam_change.spl) | [kql](sentinel/corr_002_key_then_iam_change.kql) | A then B within 60 min | T1098.003 | critical |
| CORR-003 Repeated sensitive admin activity | [yml](correlations/corr_003_repeated_sensitive_admin.yml) | [spl](splunk/corr_003_repeated_sensitive_admin.spl) | [kql](sentinel/corr_003_repeated_sensitive_admin.kql) | 3+ events in 15 min | T1098 | high |
| BEHAV-001 Admin activity spike | [yml](correlations/behav_001_admin_activity_spike.yml) | [spl](splunk/behav_001_admin_activity_spike.spl) | [kql](sentinel/behav_001_admin_activity_spike.kql) | 5+ events in 10 min | T1098 | high |
| BEHAV-002 Repeated service enablement | [yml](correlations/behav_002_repeated_service_enablement.yml) | [spl](splunk/behav_002_repeated_service_enablement.spl) | [kql](sentinel/behav_002_repeated_service_enablement.kql) | 3+ events in 15 min | not mapped | medium |
| BEHAV-003 Unusual service account administration | [yml](correlations/behav_003_service_account_then_key.yml) | [spl](splunk/behav_003_service_account_then_key.spl) | [kql](sentinel/behav_003_service_account_then_key.kql) | A then B within 60 min | T1098.001 | medium |
| BEHAV-004 Cloud account enumeration | [yml](correlations/behav_004_cloud_account_enumeration.yml) | [spl](splunk/behav_004_cloud_account_enumeration.spl) | [kql](sentinel/behav_004_cloud_account_enumeration.kql) | 3+ different methods in 10 min | T1087.004 | medium |
| BEHAV-005 IAM permission discovery | [yml](correlations/behav_005_iam_permission_discovery.yml) | [spl](splunk/behav_005_iam_permission_discovery.spl) | [kql](sentinel/behav_005_iam_permission_discovery.kql) | 2+ different methods in 10 min | T1069.003 | medium |

Every correlation groups by the acting principal. Their building blocks are the named single-event rules (GCP-IAM-002, GCP-IAM-004) and six helper rules in [sigma/helpers/](sigma/helpers/), which are not alerts on their own.

**How the correlation queries are built.** The rules use the standard Sigma correlation format (`event_count`, `value_count`, `temporal_ordered`), and pySigma parses and links them in CI. pySigma's Splunk backend cannot convert "A then B" sequences, and its Kusto backend converts no correlations at all. So `convert.py` takes each building block's condition from the official backend and wraps it in one fixed template per type:

| Type | Splunk | Sentinel |
|---|---|---|
| event_count | `streamstats time_window=… count by principal` | self-join on the time window, `count()` |
| value_count | `streamstats time_window=… dc(value) by principal` | self-join on the time window, `dcount()` |
| temporal_ordered | `append` + `transaction … startswith=eval(step=1) endswith=eval(step=2) maxspan=…` | `join` on principal, second time between first time and first time + span |

All windows slide, like the Python detectors, rather than using fixed time buckets that can split a burst in two.

Four single-event rules caught the Stratus Red Team attacks in the [purple-team test](../README.md#attack-emulation-purple-team): GCP-IAM-002, GCP-IAM-007 (three techniques) and GCP-LOG-001.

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
| `gcp.audit.principal_email` | `protoPayload.authenticationInfo.principalEmail` | `data.protoPayload.authenticationInfo.principalEmail` | `PrincipalEmail` |
| `gcp.audit.user_agent` | `protoPayload.requestMetadata.callerSuppliedUserAgent` | `data.protoPayload.requestMetadata.callerSuppliedUserAgent` | `tostring(RequestMetadata.callerSuppliedUserAgent)` |
| `gcp.audit.binding.action` / `.role` / `.member` | `protoPayload.serviceData.policyDelta.bindingDeltas[]` | expanded with `spath` + `mvexpand` | expanded with `mv-expand` |

Assumed data sources: Splunk Add-on for Google Cloud Platform with the Pub/Sub input (`sourcetype="google:gcp:pubsub:message"`; change `index=gcp` to your index), and the Microsoft Sentinel GCP Pub/Sub Audit Logs connector (table `GCPAuditLogs`).

## Where the Sigma rules differ from the Python pipeline

The tests check each of these, so they are documented behaviour, not surprises.

- **GCP-IAM-001 fires beside the specific rules.** The Python pipeline gives each event one rule, the most specific. In a SIEM, GCP-IAM-001 also fires on the same change, as context.
- **GCP-LOG-001 fires on every audit-config change.** GCP records the new audit configuration but not what was removed, so a single event cannot show whether logging went down or up. The Python pipeline compares the configuration with the previous change and alerts only on a reduction. A SIEM can do the same with a stateful query; the Sigma rule stays simple and lists "turning logging on" as a false positive.
- **A lone v3 `SetIamPolicy` entry is ignored.** GCP writes a near-empty v3 entry beside each v1 entry. The Python pipeline drops it only when its v1 pair is within 2 seconds; the Sigma rule always skips it.
- **BEHAV-004 and BEHAV-005 are broader.** The Python rules need both a minimum number of calls (6) and of different methods (3 or 2). A Sigma correlation takes one condition, so these rules count different methods only; three discovery calls with three different methods are enough to fire.
- **Repeated alerts.** The Python detectors stop counting at the end of each qualifying window, so one burst gives one alert. The SIEM queries return a row for every point where the condition holds; use the platform's alert grouping (Sentinel "group into a single alert", Splunk throttling) to get one alert per burst.
- **Console browsing** is excluded from the discovery rules by user agent (`Mozilla`). The Python pipeline uses the same test through its client type.

## Not in the pack

- **GCP-IAM-005, GCP-IAM-006 and GCP-SCC-001 to 004** come from posture scans and Security Command Center findings, not from audit-log events.
- **GCP-SA-001** comes from the service-account monitor, which reads its own authentication-failure feed rather than audit-log entries.
- **Permission enumeration** (`testIamPermissions`) is never written to GCP audit logs, so no rule on any platform can see it.

## Use

```bash
# in a separate virtual environment: pySigma and streamlit need different versions of 'packaging'
pip install -r requirements-rulepack.txt
python -m rulepack.convert            # regenerate splunk/*.spl and sentinel/*.kql
python -m rulepack.convert --check    # what CI runs
python -m pytest -q tests/test_rulepack.py tests/test_rulepack_correlations.py
```

These queries were generated and tested against sample events shaped like real GCP audit entries. They have not been run in a live Splunk or Sentinel instance; field names follow the add-on and connector documentation.
