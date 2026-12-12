"""Catalogue of the attack techniques used for detection validation.

Only techniques that need no GCP billing (IAM and logging changes) are
listed. Each one is cleaned up straight after it runs.

signal_methods: audit-log method names (case-insensitive substrings) that
prove the attack itself happened. They are used to measure log latency and
to tell the attack apart from its set-up and clean-up steps.
"""

TECHNIQUES = {
    "gcp.persistence.create-service-account-key": {
        "name": "Create a service-account key",
        "tactic": "Persistence",
        "attack": "T1098.001 Additional Cloud Credentials",
        "runner": "stratus",
        "signal_methods": ["CreateServiceAccountKey"],
        "log": "activity",
        "prints_secret": True,   # Stratus prints the new private key
    },
    "gcp.persistence.create-admin-service-account": {
        "name": "Create an admin service account",
        "tactic": "Persistence, Privilege Escalation",
        "attack": "T1098.003 Additional Cloud Roles",
        "runner": "stratus",
        "signal_methods": ["SetIamPolicy"],
        "log": "activity",
    },
    "gcp.persistence.invite-external-user": {
        "name": "Invite an external user to the project",
        "tactic": "Persistence",
        "attack": "T1098.003 Additional Cloud Roles",
        "runner": "stratus",
        "signal_methods": ["SetIamPolicy"],
        "log": "activity",
        "needs_attacker_email": True,
    },
    "gcp.persistence.backdoor-service-account-policy": {
        "name": "Backdoor a service account's IAM policy",
        "tactic": "Persistence",
        "attack": "T1098 Account Manipulation",
        "runner": "stratus",
        "signal_methods": ["SetIAMPolicy"],
        "log": "activity",
        "needs_attacker_email": True,
    },
    "gcp.discovery.enumerate-permissions": {
        "name": "Enumerate a service account's permissions",
        "tactic": "Discovery",
        "attack": "T1069.003 Cloud Groups",
        "runner": "stratus",
        "signal_methods": ["TestIamPermissions"],
        "log": "data_access",
    },
    "gcp.defense-evasion.disable-audit-logs": {
        # Turns off Data Access audit logs for Cloud Storage only; revert
        # restores the exact previous audit config. (Log-sink techniques
        # were dropped: creating any log sink needs a billing account.)
        "name": "Disable Data Access audit logs",
        "tactic": "Defense Evasion",
        "attack": "T1562.008 Disable or Modify Cloud Logs",
        "runner": "stratus",
        "signal_methods": ["SetIamPolicy"],
        "log": "activity",
    },
}

ATTACKER_EMAIL_VAR = "STRATUS_RED_TEAM_ATTACKER_EMAIL"
