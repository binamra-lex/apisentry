"""
http_client.py — a thin wrapper around `requests` that every check module
uses instead of calling `requests` directly. Two reasons this exists
rather than just using requests everywhere:

1. Every call is recorded (method, url, headers, body, status, response
   snippet) so a Finding can attach real evidence, not just a claim.
2. A single place to add things later (timeouts, retries, proxies through
   Burp) without touching every check module.
"""

import requests


class HttpClient:
    def __init__(self, base_url: str, timeout: int = 10):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.history = []

    def request(self, method: str, path: str, headers: dict = None, json_body=None, params=None):
        url = self.base_url + path
        headers = headers or {}
        try:
            resp = requests.request(
                method, url, headers=headers, json=json_body, params=params,
                timeout=self.timeout,
            )
            record = {
                "method": method, "url": url, "headers": headers, "body": json_body,
                "status": resp.status_code,
                "response_snippet": resp.text[:1000],
            }
            self.history.append(record)
            return resp, record
        except requests.RequestException as e:
            record = {
                "method": method, "url": url, "headers": headers, "body": json_body,
                "status": None, "error": str(e),
            }
            self.history.append(record)
            return None, record
