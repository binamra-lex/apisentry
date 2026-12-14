#!/usr/bin/env python3
"""
APISentry — automated "obvious things" testing for a discovered API
endpoint. Point it at a spec file describing the endpoint(s) you found
during recon, and it runs a battery of standard checks automatically:
auth bypass, BOLA, mass assignment, rate limiting, sensitive data
exposure, HTTP method fuzzing, CORS misconfiguration, verbose errors, and
JWT-specific attacks (weak secret, alg=none).

Usage:
    python3 main.py --spec sample-specs/novapay.json --out output/findings.json
"""

import argparse
import json
import os

from core.spec import load_spec
from core.http_client import HttpClient
from checks import (
    auth_bypass, bola, mass_assignment, rate_limit,
    sensitive_data, http_method_fuzz, cors, verbose_errors, jwt_attacks,
)

CHECK_MODULES = [
    auth_bypass, bola, mass_assignment, rate_limit,
    sensitive_data, http_method_fuzz, cors, verbose_errors, jwt_attacks,
]


def run_spec(spec: dict) -> list:
    client = HttpClient(spec["base_url"])
    all_findings = []

    for endpoint in spec["endpoints"]:
        print(f"[*] Testing: {endpoint['method']} {endpoint['path']}  ({endpoint['name']})")
        for module in CHECK_MODULES:
            findings = module.run(endpoint, client)
            for f in findings:
                print(f"    [{f.severity:8}] {f.check:18} {f.title}")
            all_findings.extend(findings)

    return all_findings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--spec", required=True)
    ap.add_argument("--out", default="output/findings.json")
    args = ap.parse_args()

    spec = load_spec(args.spec)
    print(f"[*] Loaded spec: {len(spec['endpoints'])} endpoint(s) against {spec['base_url']}\n")

    findings = run_spec(spec)

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w") as f:
        json.dump([finding.to_dict() for finding in findings], f, indent=2)

    print(f"\n[+] {len(findings)} finding(s) total. Wrote {args.out}")


if __name__ == "__main__":
    main()
