"""
sensitive_data.py — scans a successful response body for field names that
commonly indicate credential/secret material leaking into an API response
that has no business returning it (password hashes, raw tokens, etc).

This is a simple, deliberately conservative signature list — it's meant
to catch the obvious, common mistake (a password_hash column that
happens to be included because someone did `SELECT *` or `return
jsonify(dict(row))`), not to be a complete secret-detection engine.
"""

from core.findings import Finding
from core.spec import resolve_path

SUSPICIOUS_FIELD_NAMES = [
    "password", "password_hash", "passwd", "secret", "api_key", "apikey",
    "private_key", "ssn", "social_security", "credit_card", "card_number",
]


def _scan(obj, path=""):
    hits = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_lower = key.lower()
            if any(s in key_lower for s in SUSPICIOUS_FIELD_NAMES):
                hits.append((f"{path}.{key}" if path else key, value))
            hits.extend(_scan(value, f"{path}.{key}" if path else key))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            hits.extend(_scan(item, f"{path}[{i}]"))
    return hits


def run(endpoint: dict, client) -> list:
    findings = []
    path = resolve_path(endpoint["path"], endpoint.get("path_params"))
    token = endpoint.get("auth_token")
    headers = {"Authorization": f"Bearer {token}"} if token else {}

    resp, record = client.request(endpoint["method"], path, headers=headers, json_body=endpoint.get("body_template"))
    if resp is None or resp.status_code not in range(200, 300):
        return findings

    try:
        data = resp.json()
    except ValueError:
        return findings

    hits = _scan(data)
    if hits:
        findings.append(Finding(
            check="sensitive_data",
            endpoint=endpoint["name"],
            severity="High",
            title="Sensitive-looking fields present in API response",
            description=(
                f"{endpoint['method']} {path}'s response includes field(s) matching common "
                f"credential/secret naming patterns: {', '.join(h[0] for h in hits)}."
            ),
            evidence={"request": record, "matched_fields": [h[0] for h in hits]},
            recommendation="Return a minimal, purpose-built response DTO instead of the raw database record; never include password hashes or secrets in any API response.",
        ))
    return findings
