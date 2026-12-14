"""
http_method_fuzz.py — tries HTTP methods OTHER than the one an endpoint
is documented to use, to catch routes that respond to more verbs than
intended (e.g. a route meant to be read-only via GET that also quietly
accepts DELETE).
"""

from core.findings import Finding
from core.spec import resolve_path

ALL_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]
SUCCESS_RANGE = range(200, 300)


def run(endpoint: dict, client) -> list:
    findings = []
    if not endpoint.get("check_method_fuzzing"):
        return findings

    path = resolve_path(endpoint["path"], endpoint.get("path_params"))
    documented_method = endpoint["method"].upper()
    token = endpoint.get("auth_token")
    headers = {"Authorization": f"Bearer {token}"} if token else {}

    unexpected_successes = []
    for method in ALL_METHODS:
        if method == documented_method:
            continue
        resp, record = client.request(method, path, headers=headers, json_body=endpoint.get("body_template"))
        if resp is not None and resp.status_code in SUCCESS_RANGE:
            unexpected_successes.append((method, resp.status_code, record))

    if unexpected_successes:
        findings.append(Finding(
            check="http_method_fuzz",
            endpoint=endpoint["name"],
            severity="Medium",
            title="Endpoint responds to undocumented HTTP methods",
            description=(
                f"{path} is documented as {documented_method}-only, but also returned a "
                f"success status for: {', '.join(f'{m} ({s})' for m, s, _ in unexpected_successes)}."
            ),
            evidence={"unexpected_methods": [{"method": m, "status": s, "record": r} for m, s, r in unexpected_successes]},
            recommendation="Explicitly restrict each route to only the HTTP methods it's meant to support.",
        ))
    return findings
