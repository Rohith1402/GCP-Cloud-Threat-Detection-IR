"""
Turn a GCP audit log entry (protoPayload) into the flat records the Sigma
rules use.

The rules use a small field set under ``gcp.audit.*``. An IAM policy change
can add or remove several bindings, so an entry becomes one record per
binding change (like ``mv-expand`` in KQL or ``mvexpand`` in Splunk). A rule
fires on the entry if it matches any of its records.
"""

FIELDS = {
    "gcp.audit.method_name": "protoPayload.methodName",
    "gcp.audit.service_name": "protoPayload.serviceName",
    "gcp.audit.update_mask": "protoPayload.request.updateMask",
    "gcp.audit.principal_email": "protoPayload.authenticationInfo.principalEmail",
    "gcp.audit.user_agent": "protoPayload.requestMetadata.callerSuppliedUserAgent",
    "gcp.audit.binding.action": "protoPayload.serviceData.policyDelta.bindingDeltas[].action",
    "gcp.audit.binding.role": "protoPayload.serviceData.policyDelta.bindingDeltas[].role",
    "gcp.audit.binding.member": "protoPayload.serviceData.policyDelta.bindingDeltas[].member",
}


def records(payload):
    payload = payload if isinstance(payload, dict) else {}
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    service_data = payload.get("serviceData") if isinstance(payload.get("serviceData"), dict) else {}
    delta = service_data.get("policyDelta") if isinstance(service_data.get("policyDelta"), dict) else {}
    auth = payload.get("authenticationInfo") if isinstance(payload.get("authenticationInfo"), dict) else {}
    meta = payload.get("requestMetadata") if isinstance(payload.get("requestMetadata"), dict) else {}

    base = {
        "gcp.audit.method_name": payload.get("methodName"),
        "gcp.audit.service_name": payload.get("serviceName"),
        "gcp.audit.update_mask": request.get("updateMask"),
        "gcp.audit.principal_email": auth.get("principalEmail"),
        "gcp.audit.user_agent": meta.get("callerSuppliedUserAgent"),
    }
    bindings = [b for b in delta.get("bindingDeltas") or [] if isinstance(b, dict)]
    if not bindings:
        return [base]
    return [
        {
            **base,
            "gcp.audit.binding.action": b.get("action"),
            "gcp.audit.binding.role": b.get("role"),
            "gcp.audit.binding.member": b.get("member"),
        }
        for b in bindings
    ]
