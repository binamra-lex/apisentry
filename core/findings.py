"""
findings.py — the one shape every check module reports results in.
"""

from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class Finding:
    check: str                 # which check module found this, e.g. "bola"
    endpoint: str               # the endpoint name/path being tested
    severity: str               # Critical | High | Medium | Low | Info
    title: str
    description: str
    evidence: dict = field(default_factory=dict)   # request/response details proving it
    recommendation: str = ""

    def to_dict(self):
        return asdict(self)
