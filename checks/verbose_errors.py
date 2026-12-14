"""
verbose_errors.py — sends deliberately malformed input (bad JSON, wrong
types) and checks whether the error response leaks internals: a stack
trace, a file path, a framework debug page, or a raw exception message.
"""

from core.findings import Finding
from core.spec import resolve_path
import requests

LEAK_SIGNATURES = [
    "Traceback (most recent call last)", "werkzeug", "at Object.", "stack trace",
    "/home/", "/usr/", "File \"", "line ", "Exception:", "django.db", "sqlite3.OperationalError",
]


def run(endpoint: dict, client) -> list:
    findings = []
    path = resolve_path(endpoint["path"], endpoint.get("path_params"))
    token = endpoint.get("auth_token")
    headers = {"Authorization": f"Bearer {token}"} if token else {}

    if endpoint["method"].upper() in ("POST", "PUT", "PATCH"):
        # send deliberately malformed (unparseable) JSON body
        url = client.base_url + path
        try:
            resp = requests.request(
                endpoint["method"], url, headers={**headers, "Content-Type": "application/json"},
                data="{not valid json!!", timeout=client.timeout,
            )
            record = {"method": endpoint["method"], "url": url, "body": "{not valid json!!", "status": resp.status_code}
            text = resp.text
        except requests.RequestException:
            return findings
    else:
        resp, record = client.request(endpoint["method"], path, headers=headers)
        if resp is None:
            return findings
        text = resp.text

    matched = [sig for sig in LEAK_SIGNATURES if sig in text]
    if matched:
        findings.append(Finding(
            check="verbose_errors",
            endpoint=endpoint["name"],
            severity="Medium",
            title="Verbose error output leaks implementation details",
            description=(
                f"Sending malformed input to {endpoint['method']} {path} produced a response "
                f"containing: {', '.join(matched)} — indicating debug mode or an unhandled "
                f"exception is exposing internals to the client."
            ),
            evidence={"request": record, "response_snippet": text[:500], "matched_signatures": matched},
            recommendation="Disable debug/verbose error output in any production-reachable deployment; return generic error messages to clients and log details server-side only.",
        ))
    return findings
