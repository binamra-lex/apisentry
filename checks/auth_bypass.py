"""
auth_bypass.py — checks whether an endpoint that's supposed to require
auth actually enforces it: no token at all, and an obviously-garbage
token. If either gets a success-looking response instead of 401/403,
that's a real finding, not a guess.
"""

from core.findings import Finding
from core.spec import resolve_path

SUCCESS_RANGE = range(200, 300)


def run(endpoint: dict, client) -> list:
    findings = []
    if not endpoint.get("requires_auth"):
        return findings  # nothing to check here — this endpoint isn't meant to require auth

    path = resolve_path(endpoint["path"], endpoint.get("path_params"))
    method = endpoint["method"]
    body = endpoint.get("body_template")

    # Test 1: no Authorization header at all
    resp, record = client.request(method, path, headers={}, json_body=body)
    if resp is not None and resp.status_code in SUCCESS_RANGE:
        findings.append(Finding(
            check="auth_bypass",
            endpoint=endpoint["name"],
            severity="Critical",
            title="Endpoint accepts requests with no authentication at all",
            description=(
                f"{method} {path} is marked as requiring authentication, but a request "
                f"with no Authorization header returned HTTP {resp.status_code} instead "
                f"of a 401/403."
            ),
            evidence=record,
            recommendation="Enforce authentication server-side on this route; don't rely on the client always sending a token.",
        ))

    # Test 2: a garbage/malformed token
    resp, record = client.request(method, path, headers={"Authorization": "Bearer not.a.real.token"}, json_body=body)
    if resp is not None and resp.status_code in SUCCESS_RANGE:
        findings.append(Finding(
            check="auth_bypass",
            endpoint=endpoint["name"],
            severity="Critical",
            title="Endpoint accepts a malformed/garbage auth token",
            description=(
                f"{method} {path} returned HTTP {resp.status_code} for a request with an "
                f"obviously invalid Authorization token, instead of rejecting it."
            ),
            evidence=record,
            recommendation="Validate token signature and structure before processing any request.",
        ))

    return findings
