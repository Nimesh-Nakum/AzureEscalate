"""
graph_builder.py
----------------
Turns a TenantSnapshot (identities + resources + role assignments) into a
directed graph of "who can become who", by applying the rule catalogue in
escalation_rules.py, then finds the shortest escalation path from every
low-privileged identity to the nearest high-privilege "terminal" node.

This is intentionally a from-scratch, readable graph engine (networkx) so
every step can be explained line-by-line, rather than a
black-box dependency.
"""

import networkx as nx
from .models import TenantSnapshot
from .escalation_rules import RULES, EscalationEdge

OWNER_ROOT = "OWNER_ROOT"
HIGH_PRIV_ROLES_AT_ROOT = {"Owner", "Contributor"}


def _resource_for(snapshot: TenantSnapshot, scope: str):
    return next((r for r in snapshot.resources if r.resource_id == scope), None)


def build_graph(snapshot: TenantSnapshot):
    g = nx.DiGraph()
    edges: list[EscalationEdge] = []

    for ident in snapshot.identities:
        g.add_node(ident.object_id, label=ident.display_name, kind=ident.kind)
    g.add_node(OWNER_ROOT, label="Subscription Owner", kind="terminal")

    # --- 1. Resource-mediated escalations (VM / Automation Account / etc.) --
    for assignment in snapshot.role_assignments:
        resource = _resource_for(snapshot, assignment.scope)
        if resource is None or not resource.exposes_identity_of:
            continue
        for rule in RULES:
            role_names = rule.get("requires_role_names", [])
            applies_to = rule.get("applies_to_resource_types")
            if applies_to and resource.resource_type not in applies_to:
                continue
            if not applies_to:
                continue  # entra-only / root-scope rules are handled separately below
            if assignment.role_name in role_names:
                target = resource.exposes_identity_of
                edge = EscalationEdge(
                    rule_id=rule["rule_id"],
                    technique=rule["technique"],
                    mitre_attack=rule["mitre_attack"],
                    source=assignment.principal_id,
                    target=target,
                    narrative=(
                        f"{snapshot.identity(assignment.principal_id).display_name} "
                        f"has '{assignment.role_name}' on {resource.name}, which carries "
                        f"the identity '{snapshot.identity(target).display_name}'."
                    ),
                    remediation=rule["remediation"],
                    severity=rule["severity"],
                )
                g.add_edge(assignment.principal_id, target,
                           rule_id=rule["rule_id"], severity=rule["severity"])
                edges.append(edge)

    # --- 2. Direct root-scope escalations (self-grant, PIM abuse) -----------
    for assignment in snapshot.role_assignments:
        if assignment.scope_name != "Subscription (root)":
            continue

        # Rule AZ-ESC-01: User Access Administrator can self-grant Owner
        if assignment.role_name == "User Access Administrator" and not assignment.is_eligible:
            rule = next(r for r in RULES if r["rule_id"] == "AZ-ESC-01")
            edges.append(EscalationEdge(
                rule_id=rule["rule_id"], technique=rule["technique"],
                mitre_attack=rule["mitre_attack"], source=assignment.principal_id,
                target=OWNER_ROOT,
                narrative=(f"{snapshot.identity(assignment.principal_id).display_name} holds "
                           f"'User Access Administrator' at the subscription root and can "
                           f"assign Owner to themselves."),
                remediation=rule["remediation"], severity=rule["severity"],
            ))
            g.add_edge(assignment.principal_id, OWNER_ROOT,
                       rule_id=rule["rule_id"], severity=rule["severity"])

        # Rule AZ-ESC-09: PIM-eligible Owner with no approval required
        if assignment.role_name == "Owner" and assignment.is_eligible and not assignment.requires_approval:
            rule = next(r for r in RULES if r["rule_id"] == "AZ-ESC-09")
            edges.append(EscalationEdge(
                rule_id=rule["rule_id"], technique=rule["technique"],
                mitre_attack=rule["mitre_attack"], source=assignment.principal_id,
                target=OWNER_ROOT,
                narrative=(f"{snapshot.identity(assignment.principal_id).display_name} is "
                           f"PIM-eligible for Owner with no approval required and can "
                           f"self-activate instantly."),
                remediation=rule["remediation"], severity=rule["severity"],
            ))
            g.add_edge(assignment.principal_id, OWNER_ROOT,
                       rule_id=rule["rule_id"], severity=rule["severity"])

        # Baseline: identity already actively holds Owner/Contributor at root
        if assignment.role_name in HIGH_PRIV_ROLES_AT_ROOT and not assignment.is_eligible:
            g.add_edge(assignment.principal_id, OWNER_ROOT,
                       rule_id="BASELINE", severity="Info",
                       label=f"already holds {assignment.role_name}")

    # --- 3. Entra ID role escalations (Application Administrator abuse) ----
    privileged_sps = [
        a.principal_id for a in snapshot.role_assignments
        if a.scope_name == "Subscription (root)"
        and a.role_name in HIGH_PRIV_ROLES_AT_ROOT
        and not a.is_eligible
        and snapshot.identity(a.principal_id)
        and snapshot.identity(a.principal_id).kind == "service_principal"
    ]
    for ident in snapshot.identities:
        if not any(r in ident.entra_roles for r in
                   ("Application Administrator", "Cloud Application Administrator")):
            continue
        rule = next(r for r in RULES if r["rule_id"] == "AZ-ESC-07")
        for sp_id in privileged_sps:
            edges.append(EscalationEdge(
                rule_id=rule["rule_id"], technique=rule["technique"],
                mitre_attack=rule["mitre_attack"], source=ident.object_id, target=sp_id,
                narrative=(f"{ident.display_name} holds the Entra ID role "
                           f"'{ident.entra_roles[0]}' and can add a credential to "
                           f"'{snapshot.identity(sp_id).display_name}', which holds a "
                           f"privileged Azure role."),
                remediation=rule["remediation"], severity=rule["severity"],
            ))
            g.add_edge(ident.object_id, sp_id, rule_id=rule["rule_id"], severity=rule["severity"])

    return g, edges


def find_escalation_paths(g, snapshot: TenantSnapshot):
    """For every non-privileged identity, find the shortest path (if any) to
    OWNER_ROOT or to an identity that already reaches OWNER_ROOT."""
    results = []
    for ident in snapshot.identities:
        if ident.object_id == OWNER_ROOT:
            continue
        if not g.has_node(ident.object_id):
            continue
        try:
            path = nx.shortest_path(g, ident.object_id, OWNER_ROOT)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            continue
        if len(path) < 2:
            continue
        hops = []
        for u, v in zip(path, path[1:]):
            data = g.get_edge_data(u, v)
            hops.append({"from": u, "to": v, "rule_id": data.get("rule_id"),
                         "severity": data.get("severity")})
        results.append({
            "identity": ident.object_id,
            "display_name": ident.display_name,
            "path": path,
            "hops": hops,
            "hop_count": len(path) - 1,
        })
    # Most dangerous (fewest hops / direct) first
    results.sort(key=lambda r: r["hop_count"])
    return results
