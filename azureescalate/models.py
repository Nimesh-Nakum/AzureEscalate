"""
models.py
---------
Lightweight data model representing the slice of an Azure tenant/subscription
that AzureEscalate reasons about: identities, resources, and the role
assignments that connect them.


"""

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Identity:
    object_id: str
    display_name: str
    kind: str  # "user" | "service_principal" | "managed_identity" | "group"
    entra_roles: List[str] = field(default_factory=list)  # e.g. ["Application Administrator"]
    notes: Optional[str] = None


@dataclass
class Resource:
    resource_id: str
    name: str
    resource_type: str  # e.g. "Microsoft.Compute/virtualMachines"
    exposes_identity_of: Optional[str] = None  # object_id of the identity this resource "carries"


@dataclass
class RoleAssignment:
    principal_id: str      # Identity.object_id
    role_name: str          # e.g. "Contributor", "Owner", "User Access Administrator"
    scope: str               # resource_id, resource group, or subscription
    scope_name: str          # human-readable scope name
    is_eligible: bool = False  # PIM eligible (not active) assignment
    requires_approval: bool = False


@dataclass
class TenantSnapshot:
    identities: List[Identity]
    resources: List[Resource]
    role_assignments: List[RoleAssignment]
    subscription_name: str = "Unnamed subscription"

    def identity(self, object_id: str) -> Optional[Identity]:
        return next((i for i in self.identities if i.object_id == object_id), None)

    def assignments_for(self, object_id: str) -> List[RoleAssignment]:
        return [a for a in self.role_assignments if a.principal_id == object_id]
