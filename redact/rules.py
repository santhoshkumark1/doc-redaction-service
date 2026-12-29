"""Pattern detectors with validators. High precision; they find formats, not meaning."""
from __future__ import annotations

import re

from .spans import Span


def luhn_ok(number: str) -> bool:
    digits = [int(c) for c in re.sub(r"\D", "", number)][::-1]
    if not 13 <= len(digits) <= 19:
        return False
    total = sum(d if i % 2 == 0 else (d * 2 - 9 if d * 2 > 9 else d * 2) for i, d in enumerate(digits))
    return total % 10 == 0


def iban_ok(raw: str) -> bool:
    s = re.sub(r"\s", "", raw).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", s):
        return False
    moved = s[4:] + s[:4]
    return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1


def ssn_ok(raw: str) -> bool:
    area, group, serial = raw.split("-")
    return area not in ("000", "666") and not area.startswith("9") and group != "00" and serial != "0000"


def ip_ok(raw: str) -> bool:
    return all(0 <= int(p) <= 255 for p in raw.split("."))


DATE = r"(?:\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4}|\d{1,2}\s+[A-Z][a-z]+\s+\d{4}|[A-Z][a-z]+\s+\d{1,2},\s+\d{4})"
STREET = r"(?:Street|St|Avenue|Ave|Road|Rd|Lane|Ln|Drive|Dr|Boulevard|Blvd|Court|Ct|Way|Place|Pl)"

# (name, type, pattern, group to redact, validator)
RULES = [
    ("email", "EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), 0, None),
    ("iban", "IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"), 0, iban_ok),
    ("card", "CARD", re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), 0, luhn_ok),
    ("ssn", "SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), 0, ssn_ok),
    ("ipv4", "IP", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), 0, ip_ok),
    ("phone", "PHONE", re.compile(r"(?<![\w-])(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?![\w-])"), 0, None),
    ("phone_intl", "PHONE", re.compile(r"(?<!\w)\+(?:[2-9]\d{0,2})(?:[\s.-]?\d{2,4}){2,5}(?!\w)"), 0, None),
    ("dob", "DOB", re.compile(rf"(?i:\b(?:DOB|D\.O\.B\.|date of birth|born on|birth ?date)\b)\s*[:\-]?\s*({DATE})"), 1, None),
    ("id_labelled", "ID", re.compile(r"(?i:\b(?:MRN|employee id|member (?:number|no\.?|id)|account|acct|patient id|policy (?:number|no\.?))\b)\s*(?:#|no\.?|number|:)?\s*:?\s*#?([A-Z0-9][A-Z0-9-]{3,})"), 1, None),
    ("street", "ADDRESS", re.compile(rf"\b\d{{1,5}}\s+(?:[A-Z][a-z]+\s+){{1,3}}{STREET}\b(?:\s+(?:West|East|North|South|NW|NE|SW|SE)\b)?"), 0, None),
]


def detect(text: str) -> list[Span]:
    out = []
    for name, typ, pattern, group, validator in RULES:
        for m in pattern.finditer(text):
            value = m.group(group)
            if not value or (validator and not validator(value)):
                continue
            out.append(Span(m.start(group), m.end(group), typ, "rule", name))
    return out
