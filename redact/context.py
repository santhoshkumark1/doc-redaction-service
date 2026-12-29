"""Offline names pass: people's names found from the words around them.

Catches the common shapes (labelled fields, greetings, sign-offs, titles).
Names in running prose with no cue ("I spoke with Priya Raman") are what
it misses, and what the optional Claude pass is for.
"""
from __future__ import annotations

import re

from .spans import Span

NAME = r"[A-Z][a-z]+(?:[-'][A-Z][a-z]+)?"
FULL = rf"{NAME}(?:[ \t]+{NAME}){{0,2}}"   # spaces only: a name never continues onto the next line

CUES = [
    ("labelled", re.compile(rf"(?im)^(?:patient|name|recipient|customer|employee|contact)\s*:\s*({FULL})")),
    ("greeting", re.compile(rf"(?m)^(?:Dear|Hi|Hello|Hey)\s+({FULL}),")),
    ("signoff", re.compile(rf"(?m)^(?:Regards|Best|Thanks|Cheers|Sincerely|Best regards|Kind regards),?\s*\n({FULL})\s*$")),
    ("title", re.compile(rf"\b(?:Dr|Mr|Mrs|Ms|Mx)\.?\s+({FULL})")),
    ("role", re.compile(rf"\b(?i:patient|recipient|referral from|belongs to|reminder from|spoke with|met with)\s+({FULL})(?=[\s,.:;])")),
]
NOT_NAMES = {"Dr", "Mr", "Mrs", "Ms", "Mx", "The", "This", "Your", "Our", "Please", "Thanks", "Team", "Support", "Billing", "Order", "Invoice", "Ticket"}


def detect(text: str) -> list[Span]:
    out = []
    for name, pattern in CUES:
        for m in pattern.finditer(text):
            value = m.group(1)
            words = value.split()
            while words and words[-1] in NOT_NAMES:  # "Grace Kim Support" -> "Grace Kim"
                words.pop()
            if not words or words[0] in NOT_NAMES:
                continue
            start = m.start(1)
            out.append(Span(start, start + len(" ".join(words)), "PERSON", "context", name))
    return out
