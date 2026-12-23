"""
escalation_rules.py
--------------------
The offensive-security "knowledge base" of AzureEscalate.

Each rule encodes a REAL, documented Azure RBAC / Entra ID privilege-escalation
primitive: a combination of permissions that lets an identity reach a more
privileged identity or role than the one it was directly assigned.

This is the same idea used by tools like SpecterOps' AzureHound/BARK and
Stormspotter, simplified into a small, readable rule engine so it can be
built, explained and demoed end-to-end in one session.

Each rule is a function: (identity, context) -> list[EscalationEdge] | []
"""

from dataclasses import dataclass, field
from typing import Callable, List, Optional


@dataclass
class EscalationEdge:
    rule_id: str
    technique: str
    mitre_attack: str
    source: str           # identity/resource name the edge starts from
    target: str           # identity/resource/role the edge reaches
    narrative: str         # one-line attacker story
    remediation: str       # one-line fix
    severity: str          # Critical / High / Medium


# ---------------------------------------------------------------------------
# Rule catalogue
# ---------------------------------------------------------------------------
# Each entry documents: required permission(s)/role on a scope, what it lets
# an attacker reach, and the real-world technique it corresponds to.

RULES = [
    dict(
        rule_id="AZ-ESC-01",
        name="User Access Administrator self-grant",
        requires_actions=["Microsoft.Authorization/roleAssignments/write"],
        requires_role_names=["User Access Administrator", "Owner"],
        technique="Self-assignment of a higher-privileged role (e.g. Owner) "
                   "at the same or a parent scope.",
        mitre_attack="T1098.003 - Account Manipulation: Additional Cloud Roles",
        severity="Critical",
        remediation="Avoid assigning 'User Access Administrator' broadly; "
                     "scope it tightly and require PIM (just-in-time) activation "
                     "with approval instead of a standing assignment.",
    ),
    dict(
        rule_id="AZ-ESC-02",
        name="VM Contributor -> managed identity token theft",
        applies_to_resource_types=["Microsoft.Compute/virtualMachines"],
        requires_actions=[
            "Microsoft.Compute/virtualMachines/runCommand/action",
        ],
        requires_role_names=["Virtual Machine Contributor", "Contributor", "Owner"],
        technique="Run a command on a VM that has a system-assigned managed "
                   "identity, call the IMDS endpoint from inside the VM, and "
                   "steal that identity's access token to act with ITS roles.",
        mitre_attack="T1552.005 - Unsecured Credentials: Cloud Instance Metadata API",
        severity="Critical",
        remediation="Grant 'Virtual Machine Contributor' / run-command rights only "
                     "to identities that should also hold the VM's managed-identity "
                     "privileges; prefer user-assigned identities scoped to least "
                     "privilege; disable run-command where not needed.",
    ),
    dict(
        rule_id="AZ-ESC-03",
        name="Automation Account Contributor -> runbook hijack",
        applies_to_resource_types=["Microsoft.Automation/automationAccounts"],
        requires_actions=[
            "Microsoft.Automation/automationAccounts/runbooks/write",
            "Microsoft.Automation/automationAccounts/jobs/write",
        ],
        requires_role_names=["Contributor", "Owner"],
        technique="Edit an Automation Account runbook that runs under a "
                   "managed identity / Run-As account with higher privilege, "
                   "and insert code that exfiltrates its token.",
        mitre_attack="T1098.003 - Account Manipulation: Additional Cloud Roles",
        severity="High",
        remediation="Restrict who can edit runbooks separately from who can "
                     "view them; give the Automation Account's identity only "
                     "the minimum roles its runbooks need.",
    ),
    dict(
        rule_id="AZ-ESC-04",
        name="Logic App / Function Contributor -> identity reuse",
        applies_to_resource_types=["Microsoft.Web/sites", "Microsoft.Logic/workflows"],
        requires_actions=[
            "Microsoft.Web/sites/config/write",
            "Microsoft.Logic/workflows/write",
        ],
        requires_role_names=["Contributor", "Website Contributor", "Owner"],
        technique="Modify a Function App / Logic App's code or connection to "
                   "make it perform an action using its own managed identity, "
                   "which may hold rights the attacker does not have directly.",
        mitre_attack="T1098.003 - Account Manipulation: Additional Cloud Roles",
        severity="High",
        remediation="Audit which Function/Logic Apps carry high-privilege "
                     "managed identities and restrict Contributor on them "
                     "to the smallest possible group.",
    ),
    dict(
        rule_id="AZ-ESC-05",
        name="Contributor + roleAssignments/write via ARM template deployment",
        requires_actions=[
            "Microsoft.Resources/deployments/write",
            "Microsoft.Authorization/roleAssignments/write",
        ],
        requires_role_names=["Contributor"],
        technique="Deploy an ARM/Bicep template that itself contains a "
                   "Microsoft.Authorization/roleAssignments resource, "
                   "granting the attacker (or a controlled principal) Owner.",
        mitre_attack="T1098.003 - Account Manipulation: Additional Cloud Roles",
        severity="Critical",
        remediation="Contributor should not normally include "
                     "roleAssignments/write; if a custom role combines both, "
                     "split them. Use Azure Policy to deny role-assignment "
                     "resources inside template deployments by non-admins.",
    ),
    dict(
        rule_id="AZ-ESC-06",
        name="Key Vault Contributor -> secret disclosure",
        applies_to_resource_types=["Microsoft.KeyVault/vaults"],
        requires_actions=[
            "Microsoft.KeyVault/vaults/write",
        ],
        requires_role_names=["Contributor", "Key Vault Contributor", "Owner"],
        technique="Modify a Key Vault's access policy (legacy model) to grant "
                   "yourself 'get secret' rights, then read secrets/keys used "
                   "by a higher-privileged application.",
        mitre_attack="T1552.001 - Unsecured Credentials: Credentials in Files/Vaults",
        severity="High",
        remediation="Use the Key Vault RBAC permission model (not access "
                     "policies) so changing vault access requires "
                     "Microsoft.Authorization/roleAssignments/write "
                     "separately, and enable purge protection + logging.",
    ),
    dict(
        rule_id="AZ-ESC-07",
        name="Entra ID Application/Cloud Application Administrator -> SP credential add",
        requires_actions=[],
        requires_entra_roles=["Application Administrator", "Cloud Application Administrator"],
        technique="Add a new client secret/certificate to an existing service "
                   "principal that holds high Azure RBAC privilege, then "
                   "authenticate as that service principal.",
        mitre_attack="T1098.001 - Account Manipulation: Additional Cloud Credentials",
        severity="Critical",
        remediation="Avoid assigning Application Administrator broadly; use "
                     "Conditional Access + PIM for it, and monitor "
                     "credential-add events on privileged service principals.",
    ),
    dict(
        rule_id="AZ-ESC-08",
        name="Owner on a storage account used for Terraform/ARM state",
        applies_to_resource_types=["Microsoft.Storage/storageAccounts"],
        requires_actions=["Microsoft.Storage/storageAccounts/listkeys/action"],
        requires_role_names=["Storage Account Contributor", "Owner", "Contributor"],
        technique="Read Terraform state or deployment artefacts from a "
                   "storage account to recover secrets or infer the "
                   "privileges of the pipeline identity that manages it.",
        mitre_attack="T1552.001 - Unsecured Credentials: Credentials in Files",
        severity="Medium",
        remediation="Disable shared-key access, use private endpoints + RBAC, "
                     "and never store plaintext secrets in state files "
                     "(use Key Vault references instead).",
    ),
    dict(
        rule_id="AZ-ESC-09",
        name="PIM-eligible role with no approval required",
        requires_actions=[],
        requires_role_names=["*eligible*"],
        technique="Self-activate an eligible privileged role (e.g. Owner, "
                   "Global Administrator) with no approval and weak "
                   "justification/MFA requirements.",
        mitre_attack="T1078.004 - Valid Accounts: Cloud Accounts",
        severity="Medium",
        remediation="Require approval + MFA + justification for all "
                     "eligible assignments to Owner/Privileged Role Admin "
                     "and above; shorten activation duration.",
    ),
]


def rule_catalogue_table():
    """Returns a simplified list for display purposes."""
    return [
        {
            "id": r["rule_id"],
            "name": r["name"],
            "severity": r["severity"],
            "mitre": r["mitre_attack"],
        }
        for r in RULES
    ]
