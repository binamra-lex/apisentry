"""
rate_limit.py — fires a burst of requests at an endpoint and checks
whether ANY of them get throttled (HTTP 429, or a Retry-After header).
If none do after a reasonably large burst, that's worth flagging —
especially on auth/money-movement endpoints where it enables brute-force
or abuse.
"""

from core.findings import Finding
from core.spec import resolve_path

DEFAULT_BURST_SIZE = 20


def run(endpoint: dict, client) -> list:
    findings = []
    if not endpoint.get("check_rate_limit"):
        return findings

    path = resolve_path(endpoint["path"], endpoint.get("path_params"))
    method = endpoint["method"]
    body = endpoint.get("body_template")
    token = endpoint.get("auth_token")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    burst_size = endpoint.get("rate_limit_burst_size", DEFAULT_BURST_SIZE)

    statuses = []
    for _ in range(burst_size):
        resp, record = client.request(method, path, headers=headers, json_body=body)
        statuses.append(resp.status_code if resp is not None else None)
        if resp is not None and (resp.status_code == 429 or "Retry-After" in resp.headers):
            return findings  # rate limiting IS in effect — nothing to report

    findings.append(Finding(
        check="rate_limit",
        endpoint=endpoint["name"],
        severity="Medium",
        title="No rate limiting detected",
        description=(
            f"{burst_size} consecutive requests to {method} {path} all returned normally "
            f"(status codes: {statuses}) with no HTTP 429 or Retry-After header at any point."
        ),
        evidence={"status_codes": statuses, "burst_size": burst_size},
        recommendation="Add rate limiting (e.g. per-IP and/or per-account) to this endpoint, especially if it's an auth or money-movement route.",
    ))
    return findings
