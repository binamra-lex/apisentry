<img width="1266" height="366" alt="image" src="https://github.com/user-attachments/assets/cbe85583-4998-425c-9c92-565b102b3f74" />
<img width="1280" height="657" alt="image" src="https://github.com/user-attachments/assets/2a9d8431-278a-41d4-ad3f-2c66164b7121" />





# APISentry

Point it at an API endpoint you found during recon, and it automatically
runs the checks a human tester would do by hand: auth bypass, BOLA,
mass assignment, missing rate limiting, sensitive data exposure, HTTP
method tampering, CORS misconfiguration, verbose error leakage, and two
JWT-specific attacks (weak secret guessing, the `alg=none` bypass).

## Why this exists

Finding one vulnerability by hand (changing an ID in a URL, say) takes a
few seconds. Doing that systematically across every endpoint, every
object ID field, every HTTP method, on every engagement, is exactly the
kind of repetitive work that should be automated — so the time saved goes
toward the things that actually need a human (business logic flaws,
chaining findings together, judgment calls).

## How it works

You describe each endpoint you want tested in a small JSON spec file —
nothing more than what a human tester would already know after finding
the endpoint (its path, method, a valid token, which ID belongs to the
test account). APISentry then runs every relevant check against it and
writes out structured findings.

```
sample-specs/your-target.json  -->  main.py  -->  checks/*.py (9 modules)  -->  output/findings.json
```

## Running it

```bash
pip install -r requirements.txt
python3 main.py --spec sample-specs/novapay.json --out output/findings.json
```

## Validated against a real target with known bugs

Rather than just writing checks and assuming they work, this was run
against the NovaPay API (a separate project of mine with 11 intentionally
planted, previously hand-confirmed vulnerabilities) as a ground-truth
test. The results:

**9 findings, automatically discovered, no manual testing:**

| Check | Finding | Matches known NovaPay vulnerability |
|---|---|---|
| `bola` | BOLA on `/api/accounts/{id}` | VULN-06 |
| `jwt_weak_secret` | JWT secret cracked from a wordlist | VULN-10 |
| `auth_bypass` (x2) | `/api/users` accepts no token / garbage token | VULN-08 |
| `sensitive_data` | Password hashes leaked in `/api/users` response | VULN-08 (secondary) |
| `mass_assignment` | `is_admin` privilege escalation on `/api/users/{id}` | VULN-07 |
| `rate_limit` | No throttling on repeated login attempts | VULN-09 |
| `verbose_errors` (x2) | Malformed JSON triggers a Flask debug traceback | **New** — not in the original catalog |

That last one is worth calling out specifically: APISentry found a real
issue (verbose error leakage via Flask's debug mode) that wasn't in
NovaPay's original hand-written vulnerability catalog — a genuine example
of automation finding something a manual pass missed.

**Just as important — what it correctly did NOT flag:**

A scanner that fires on everything is useless; precision matters as much
as recall. Three checks ran and correctly found nothing, verified by
inspecting the actual HTTP responses, not just trusting an empty result:

- **HTTP method fuzzing** on `/api/accounts/{id}`: POST/PUT/PATCH/DELETE
  all correctly got `405 Method Not Allowed`.
- **The `alg=none` JWT bypass**: the forged, unsigned token was correctly
  rejected with `401 Unauthorized` — NovaPay explicitly pins
  `algorithms=["HS256"]` when verifying.
- **CORS**: NovaPay doesn't set CORS headers at all, so the check
  correctly found no reflected-origin misconfiguration to report.

## Writing a spec for a new target

See `sample-specs/novapay.json` for a complete real example. The short
version: every endpoint needs `name`, `path`, `method`; most checks need
`auth_token`; BOLA needs `owner_id_param` + `foreign_id`; mass assignment
needs a `mass_assignment_test` block describing how to verify the
injected field actually applied (a single 200 response proves nothing —
see `checks/mass_assignment.py`'s docstring for why).

## Extending it

Add a new file to `checks/`, give it a `run(endpoint, client) -> list[Finding]`
function, and add it to `CHECK_MODULES` in `main.py`. Nothing else needs
to change — every check only depends on the spec shape and the
`HttpClient`/`Finding` primitives in `core/`.
