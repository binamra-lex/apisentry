"""
cors.py — checks whether an endpoint reflects an arbitrary Origin back in
Access-Control-Allow-Origin (especially combined with
Access-Control-Allow-Credentials: true), which lets ANY website make
authenticated requests on a victim's behalf from their browser.
"""

from core.findings import Finding
from core.spec import resolve_path

EVIL_ORIGIN = "https://evil-attacker-example.com"


def run(endpoint: dict, client) -> list:
    findings = []
    path = resolve_path(endpoint["path"], endpoint.get("path_params"))
    token = endpoint.get("auth_token")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    headers["Origin"] = EVIL_ORIGIN

    resp, record = client.request(endpoint["method"], path, headers=headers, json_body=endpoint.get("body_template"))
    if resp is None:
        return findings

    allow_origin = resp.headers.get("Access-Control-Allow-Origin", "")
    allow_creds = resp.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"

    if allow_origin == EVIL_ORIGIN or allow_origin == "*" and allow_creds:
        findings.append(Finding(
            check="cors",
            endpoint=endpoint["name"],
            severity="High" if allow_creds else "Medium",
            title="Overly permissive CORS configuration",
            description=(
                f"{path} responded with Access-Control-Allow-Origin: {allow_origin}"
                + (" and Access-Control-Allow-Credentials: true" if allow_creds else "")
                + f" for an arbitrary, untrusted Origin ({EVIL_ORIGIN})."
            ),
            evidence={"request": record, "allow_origin_header": allow_origin, "allow_credentials": allow_creds},
            recommendation="Allow-list specific trusted origins instead of reflecting the request's Origin header; never combine a reflected/wildcard origin with credentialed requests.",
        ))
    return findings
