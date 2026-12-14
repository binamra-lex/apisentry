"""
bola.py — Broken Object Level Authorization check. This is the single
most common real API vulnerability (OWASP API Security Top 10 #1), and
it's exactly the kind of thing a human tester does by hand: take a valid
token, swap the ID in the URL for someone else's, and see if it works.

Requires the spec to specify `foreign_id` for an endpoint — an ID that the
token's owner should NOT have access to. Without that, this check has
nothing to test and is skipped for that endpoint (it can't invent a
plausible foreign ID safely).
"""

from core.findings import Finding
from core.spec import resolve_path

SUCCESS_RANGE = range(200, 300)


def run(endpoint: dict, client) -> list:
    findings = []
    foreign_id = endpoint.get("foreign_id")
    owner_param = endpoint.get("owner_id_param")
    if foreign_id is None or not owner_param:
        return findings

    token = endpoint.get("auth_token")
    headers = {"Authorization": f"Bearer {token}"} if token else {}

    # Swap the owner's ID for the foreign one in the path params, leave everything else the same
    foreign_params = dict(endpoint.get("path_params", {}))
    foreign_params[owner_param] = foreign_id
    path = resolve_path(endpoint["path"], foreign_params)
    method = endpoint["method"]
    body = endpoint.get("body_template")

    resp, record = client.request(method, path, headers=headers, json_body=body)
    if resp is not None and resp.status_code in SUCCESS_RANGE:
        findings.append(Finding(
            check="bola",
            endpoint=endpoint["name"],
            severity="Critical",
            title="Broken Object Level Authorization (BOLA)",
            description=(
                f"A valid token for one user successfully accessed {method} {path}, which "
                f"belongs to a DIFFERENT resource ({owner_param}={foreign_id}) — the server "
                f"validated the token but never checked that the caller actually owns this "
                f"resource."
            ),
            evidence=record,
            recommendation="After authenticating the caller, additionally verify the requested resource's owner matches the authenticated user before returning data.",
        ))

    return findings
