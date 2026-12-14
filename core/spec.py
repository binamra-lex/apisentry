"""
spec.py — loads the JSON file describing which endpoints to test and with
what test data. This is deliberately the ONLY thing a user has to write by
hand to point APISentry at a new target — everything downstream (the HTTP
client, every check module) just consumes this shape.

Expected JSON shape:
{
  "base_url": "http://127.0.0.1:5000",
  "endpoints": [
    {
      "name": "Get account by ID",
      "path": "/api/accounts/{id}",
      "method": "GET",
      "path_params": {"id": 1},
      "auth_token": "<a valid token for a normal, low-privilege test user>",
      "requires_auth": true,
      "owner_id_param": "id",      // which path_param represents "the caller's own resource"
      "foreign_id": 3,              // an ID the token's owner should NOT be able to access
      "body_template": null         // for PUT/POST, a valid example request body
    }
  ]
}
"""

import json


def load_spec(path: str) -> dict:
    with open(path) as f:
        spec = json.load(f)

    if "base_url" not in spec:
        raise ValueError("spec is missing required 'base_url'")
    if "endpoints" not in spec or not isinstance(spec["endpoints"], list):
        raise ValueError("spec is missing required 'endpoints' list")

    for ep in spec["endpoints"]:
        for required in ("name", "path", "method"):
            if required not in ep:
                raise ValueError(f"endpoint missing required field '{required}': {ep}")

    return spec


def resolve_path(path_template: str, path_params: dict) -> str:
    """'/api/accounts/{id}' + {'id': 1} -> '/api/accounts/1'"""
    path = path_template
    for key, value in (path_params or {}).items():
        path = path.replace("{" + key + "}", str(value))
    return path
