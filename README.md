# AzureEscalate

Finds privilege-escalation paths in Azure RBAC / Entra ID and draws them as a graph.

## Run the demo (no Azure account needed)

```bash
pip install -r requirements.txt
python -m azureescalate --demo --open
```

The demo uses a synthetic "Contoso" subscription with planted misconfigurations.

## Scan a subscription (experimental, read-only)

```bash
az login
python -m azureescalate --live --subscription-id <id>
```

Needs the `Reader` role. Only run it against subscriptions you are authorised to assess.
The generated HTML and terminal report contain real object IDs, so do not publish them.

## How it works

Identities and resources become graph nodes, escalation rules add edges, and
`networkx` finds the shortest path from each identity to the "Subscription Owner" node.
Rules are mapped to MITRE ATT&CK.

## Limitations

- Rules match built-in role names; custom role actions are not evaluated.
- Resource rules fire only for roles assigned directly on the resource, not inherited ones.
- AZ-ESC-05 is catalogued but not yet implemented.
- Live mode has no PIM eligibility or Entra ID role collection, and has not been validated against a real tenant.
- A path ending in `Contributor` is high privilege, but it cannot assign roles the way `Owner` can.

## Roadmap

Evaluate role actions, handle scope inheritance, collect Entra roles and PIM eligibility.
