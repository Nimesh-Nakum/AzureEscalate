"""
demo_data.py
------------
A synthetic "Contoso" subscription used for offline demos (no real Azure
tenant required). It plants five realistic, independent escalation paths so
the tool has something meaningful to find and visualise.

Nothing here is a real company, user or credential.
"""

from .models import Identity, Resource, RoleAssignment, TenantSnapshot

SUBSCRIPTION_SCOPE = "/subscriptions/00000000-demo-contoso-0000"
SUBSCRIPTION_NAME = "Contoso-Production (demo)"


def load_demo_snapshot() -> TenantSnapshot:
    identities = [
        Identity("alice", "alice.dev@contoso.com", "user"),
        Identity("bob", "bob.pipeline@contoso.com", "user",
                 entra_roles=["Application Administrator"]),
        Identity("carol", "carol.intern@contoso.com", "user"),
        Identity("dave", "dave.admin@contoso.com", "user"),
        Identity("erin", "erin.ops@contoso.com", "user"),

        Identity("mi-vm-batch01", "vm-batch01 (system-assigned identity)", "managed_identity"),
        Identity("mi-aa-ops", "aa-ops (system-assigned identity)", "managed_identity"),
        Identity("sp-deploy-pipeline", "sp-deploy-pipeline", "service_principal"),
    ]

    resources = [
        Resource("res-vm-batch01", "vm-batch01", "Microsoft.Compute/virtualMachines",
                 exposes_identity_of="mi-vm-batch01"),
        Resource("res-aa-ops", "aa-ops", "Microsoft.Automation/automationAccounts",
                 exposes_identity_of="mi-aa-ops"),
    ]

    role_assignments = [
        # --- Path 1: alice -> steals VM managed identity -> Owner -----------
        RoleAssignment("alice", "Contributor", "res-vm-batch01", "vm-batch01"),
        RoleAssignment("mi-vm-batch01", "Owner", SUBSCRIPTION_SCOPE, "Subscription (root)"),

        # --- Path 2: carol -> hijacks Automation Account runbook -> Contributor
        RoleAssignment("carol", "Contributor", "res-aa-ops", "aa-ops"),
        RoleAssignment("mi-aa-ops", "Contributor", SUBSCRIPTION_SCOPE, "Subscription (root)"),

        # --- Path 3: bob -> abuses Entra "Application Administrator" -> Owner
        RoleAssignment("sp-deploy-pipeline", "Owner", SUBSCRIPTION_SCOPE, "Subscription (root)"),

        # --- Path 4: dave -> direct self-grant via User Access Administrator
        RoleAssignment("dave", "User Access Administrator", SUBSCRIPTION_SCOPE, "Subscription (root)"),

        # --- Path 5: erin -> unapproved PIM-eligible Owner activation --------
        RoleAssignment("erin", "Owner", SUBSCRIPTION_SCOPE, "Subscription (root)",
                        is_eligible=True, requires_approval=False),

        # --- Noise: a genuinely low-risk, correctly scoped assignment -------
        RoleAssignment("alice", "Reader", SUBSCRIPTION_SCOPE, "Subscription (root)"),
    ]

    return TenantSnapshot(
        identities=identities,
        resources=resources,
        role_assignments=role_assignments,
        subscription_name=SUBSCRIPTION_NAME,
    )
