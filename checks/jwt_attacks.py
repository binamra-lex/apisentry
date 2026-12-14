"""
jwt_attacks.py — two classic, high-value JWT-specific checks:

1. Weak secret brute force: tries a small wordlist of common/guessable
   secrets against the token's signature. If one verifies, the secret is
   weak enough to be a real finding regardless of whether an attacker
   "actually" cracked it this way in practice — it proves the secret
   space searched is realistically guessable.

2. The alg=none bypass: some JWT libraries, if misconfigured, will accept
   a token whose header claims algorithm "none" and has NO signature at
   all. This check builds exactly that token (reusing the original
   token's claims) and tries it against the endpoint.

Both require the spec to include a `jwt_test` block (a sample valid token
plus which endpoint to re-test the forged token against).
"""

import base64
import json
import jwt as pyjwt

from core.findings import Finding
from core.spec import resolve_path

COMMON_WEAK_SECRETS = [
    "secret", "changeme", "password", "123456", "secretkey", "jwt_secret",
    "mysecret", "test", "default", "supersecret",
]


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def check_weak_secret(endpoint: dict, sample_token: str, wordlist) -> list:
    findings = []
    for candidate in wordlist:
        try:
            pyjwt.decode(sample_token, candidate, algorithms=["HS256"])
            findings.append(Finding(
                check="jwt_weak_secret",
                endpoint=endpoint["name"],
                severity="Critical",
                title="JWT signed with a weak, guessable secret",
                description=(
                    f"The JWT signing secret was successfully guessed from a small, common "
                    f"wordlist (candidate: '{candidate}'). Anyone who guesses this secret can "
                    f"forge arbitrary valid tokens for any user, including admins."
                ),
                evidence={"cracked_secret": candidate},
                recommendation="Use a long, randomly generated signing secret stored outside source control (environment variable or secrets manager), never a short dictionary word.",
            ))
            return findings  # found it, no need to keep guessing
        except pyjwt.InvalidSignatureError:
            continue
        except pyjwt.PyJWTError:
            continue
    return findings


def check_alg_none(endpoint: dict, client, sample_token: str) -> list:
    findings = []
    try:
        header, payload, _ = sample_token.split(".")
        payload_data = json.loads(base64.urlsafe_b64decode(payload + "=="))
    except Exception:
        return findings

    forged_header = _b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    forged_payload = _b64url_encode(json.dumps(payload_data).encode())
    forged_token = f"{forged_header}.{forged_payload}."

    test_endpoint = endpoint.get("jwt_test", {}).get("test_against", endpoint)
    path = resolve_path(test_endpoint["path"], test_endpoint.get("path_params"))
    resp, record = client.request(
        test_endpoint["method"], path,
        headers={"Authorization": f"Bearer {forged_token}"},
        json_body=test_endpoint.get("body_template"),
    )

    if resp is not None and resp.status_code in range(200, 300):
        findings.append(Finding(
            check="jwt_alg_none",
            endpoint=endpoint["name"],
            severity="Critical",
            title="JWT 'alg=none' bypass accepted",
            description=(
                f"A token with its algorithm set to 'none' and no signature at all was "
                f"accepted by {test_endpoint['method']} {path} (HTTP {resp.status_code}) — "
                f"the server isn't enforcing a fixed, expected signing algorithm."
            ),
            evidence={"forged_token": forged_token, "request": record},
            recommendation="Explicitly specify and enforce the expected algorithm(s) when verifying JWTs (e.g. algorithms=['HS256']); never allow 'none'.",
        ))
    return findings


def run(endpoint: dict, client) -> list:
    findings = []
    jwt_test = endpoint.get("jwt_test")
    if not jwt_test or not jwt_test.get("sample_token"):
        return findings

    sample_token = jwt_test["sample_token"]
    wordlist = jwt_test.get("wordlist", COMMON_WEAK_SECRETS)

    findings.extend(check_weak_secret(endpoint, sample_token, wordlist))
    findings.extend(check_alg_none(endpoint, client, sample_token))
    return findings
