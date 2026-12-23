"""
live_collector.py
------------------
Pulls a REAL, read-only snapshot of an Azure subscription using
DefaultAzureCredential (works with `az login`, a managed identity, or
environment-variable service-principal auth - whichever is available).

Only read ("list"/"get") calls are made. The identity running this needs
nothing more than the built-in 'Reader' role on the subscription.

Limitations: active assignments only (no PIM eligibility), no Entra ID
directory roles, and principals are shown by object ID.
"""

from azure.identity import DefaultAzureCredential
from azure.mgmt.resource import ResourceManagementClient
from azure.mgmt.authorization import AuthorizationManagementClient

from .models import Identity, Resource, RoleAssignment, TenantSnapshot

# Azure's built-in role definition IDs for roles we care about are resolved
# dynamically below rather than hard-coded, since they are stable GUIDs per
# tenant but we avoid assuming any single tenant's values.


def collect_live_snapshot(subscription_id: str) -> TenantSnapshot:
    credential = DefaultAzureCredential()

    auth_client = AuthorizationManagementClient(credential, subscription_id)
    resource_client = ResourceManagementClient(credential, subscription_id)

    scope = f"/subscriptions/{subscription_id}"

    # 1. Pull every role assignment visible at/under the subscription scope.
    raw_assignments = list(auth_client.role_assignments.list_for_scope(scope))

    # 2. Resolve role definition GUIDs to friendly names (e.g. "Contributor").
    role_def_cache = {}

    def role_name_for(role_definition_id: str) -> str:
        if role_definition_id not in role_def_cache:
            rd = auth_client.role_definitions.get_by_id(role_definition_id)
            role_def_cache[role_definition_id] = rd.role_name
        return role_def_cache[role_definition_id]

    identities, role_assignments = [], []
    seen_principals = set()

    for ra in raw_assignments:
        principal_id = ra.principal_id
        if principal_id not in seen_principals:
            seen_principals.add(principal_id)
            # principal_type is returned directly by the API (User / ServicePrincipal / Group / ...)
            kind_map = {
                "User": "user",
                "ServicePrincipal": "service_principal",
                "Group": "group",
                "ManagedIdentity": "managed_identity",
            }
            identities.append(Identity(
                object_id=principal_id,
                display_name=principal_id,  # Graph lookup for display names is a further, optional step
                kind=kind_map.get(getattr(ra, "principal_type", None), "user"),
            ))

        role_assignments.append(RoleAssignment(
            principal_id=principal_id,
            role_name=role_name_for(ra.role_definition_id),
            scope=ra.scope,
            # graph_builder matches this label to spot subscription-wide roles.
            # Management-group and "/" assignments are inherited, so count them too.
            scope_name=("Subscription (root)"
                        if ra.scope.lower() == scope.lower()
                        or ra.scope == "/"
                        or ra.scope.lower().startswith("/providers/microsoft.management/")
                        else ra.scope),
            is_eligible=False,  # Active assignments only; PIM eligibility needs Graph /roleEligibilitySchedules
        ))

    # 3. Pull resources so we can later flag which ones carry managed identities.
    resources = []
    for res in resource_client.resources.list():
        has_identity = getattr(res, "identity", None) is not None
        resources.append(Resource(
            resource_id=res.id,
            name=res.name,
            resource_type=res.type,
            exposes_identity_of=(res.identity.principal_id if has_identity else None),
        ))
        if has_identity and res.identity.principal_id not in seen_principals:
            seen_principals.add(res.identity.principal_id)
            identities.append(Identity(
                object_id=res.identity.principal_id,
                display_name=f"{res.name} (managed identity)",
                kind="managed_identity",
            ))

    return TenantSnapshot(
        identities=identities,
        resources=resources,
        role_assignments=role_assignments,
        subscription_name=subscription_id,
    )
