"""
mass_assignment.py — sends a normal-looking update request with extra,
privileged fields smuggled in (e.g. "is_admin": 1), then makes a SEPARATE
verification request to check whether that field actually got applied.

A response of "200 OK" to the injection request proves nothing on its own
— plenty of APIs return 200 while silently ignoring unknown fields. The
only real proof is checking afterward whether the privileged field
actually changed, which is why this check needs a `mass_assignment_test`
block in the spec describing how to verify.
"""

from core.findings import Finding
from core.spec import resolve_path


def _find_in_response(data, match_field, match_value):
    """data may be a single object or a list of objects; find the matching one."""
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and str(item.get(match_field)) == str(match_value):
                return item
        return None
    if isinstance(data, dict):
        if str(data.get(match_field)) == str(match_value):
            return data
    return None


def run(endpoint: dict, client) -> list:
    findings = []
    test = endpoint.get("mass_assignment_test")
    if not test:
        return findings

    token = endpoint.get("auth_token")
    headers = {"Authorization": f"Bearer {token}"} if token else {}

    # Step 1: send the update with the injected privileged field(s) mixed into a normal body
    path = resolve_path(endpoint["path"], endpoint.get("path_params"))
    body = dict(endpoint.get("body_template") or {})
    body.update(test["injected_fields"])
    inject_resp, inject_record = client.request(endpoint["method"], path, headers=headers, json_body=body)

    # Step 2: verify — does the injected field actually show up applied?
    verify_cfg = test["verify"]
    verify_headers = {"Authorization": f"Bearer {token}"} if (token and verify_cfg.get("headers_use_auth_token")) else {}
    verify_path = resolve_path(verify_cfg["path"], endpoint.get("path_params"))
    verify_resp, verify_record = client.request(verify_cfg["method"], verify_path, headers=verify_headers)

    if verify_resp is None or verify_resp.status_code not in range(200, 300):
        return findings  # can't verify — don't claim a finding we can't prove

    try:
        data = verify_resp.json()
    except ValueError:
        return findings

    record = _find_in_response(data, verify_cfg["list_find"]["match_field"], verify_cfg["list_find"]["match_value"])
    if record is None:
        return findings

    actual_value = record.get(verify_cfg["check_field"])
    if actual_value in verify_cfg["unsafe_values"] or str(actual_value) in [str(v) for v in verify_cfg["unsafe_values"]]:
        findings.append(Finding(
            check="mass_assignment",
            endpoint=endpoint["name"],
            severity="Critical",
            title="Mass Assignment — privileged field accepted from client input",
            description=(
                f"Sending {test['injected_fields']} in the request body to "
                f"{endpoint['method']} {path} actually changed '{verify_cfg['check_field']}' "
                f"to {actual_value!r} — confirmed by a follow-up request, not just a 200 response."
            ),
            evidence={"injection_request": inject_record, "verification_request": verify_record},
            recommendation="Allow-list exactly which fields a given endpoint/role may update, rather than applying the entire request body.",
        ))

    return findings
