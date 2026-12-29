"""Spans and overlap resolution."""
from __future__ import annotations

from dataclasses import dataclass

TYPES = ("PERSON", "EMAIL", "PHONE", "SSN", "CARD", "IBAN", "IP", "DOB", "ADDRESS", "ID")
# When spans overlap, keep the more specific / more sensitive type.
PRIORITY = {"SSN": 9, "CARD": 9, "IBAN": 9, "EMAIL": 8, "IP": 7, "PHONE": 6, "ID": 5, "DOB": 5, "ADDRESS": 4, "PERSON": 3}


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    type: str
    source: str          # rule | context | claude
    rule: str = ""

    def overlaps(self, other: "Span") -> bool:
        return self.start < other.end and other.start < self.end


def resolve(spans: list[Span]) -> list[Span]:
    """Drop spans that overlap a stronger one (priority, then length); result is sorted and non-overlapping."""
    ranked = sorted(spans, key=lambda s: (-PRIORITY.get(s.type, 0), -(s.end - s.start), s.start))
    kept: list[Span] = []
    for s in ranked:
        if not any(s.overlaps(k) for k in kept):
            kept.append(s)
    return sorted(kept, key=lambda s: s.start)
