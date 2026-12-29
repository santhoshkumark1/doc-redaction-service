import pytest

from redact.rules import detect, iban_ok, luhn_ok, ssn_ok


def found(text):
    return {(s.type, text[s.start:s.end]) for s in detect(text)}


def test_validators():
    assert luhn_ok("4111 1111 1111 1111") and not luhn_ok("4111 1111 1111 1112")
    assert iban_ok("GB82 WEST 1234 5698 7654 32") and not iban_ok("GB82 WEST 1234 5698 7654 33")
    assert ssn_ok("412-55-0193") and not ssn_ok("666-12-3456") and not ssn_ok("912-12-3456") and not ssn_ok("123-00-4567")


@pytest.mark.parametrize("text, expected", [
    ("mail a.b+c@example.co.uk now", ("EMAIL", "a.b+c@example.co.uk")),
    ("call (312) 555-0187 today", ("PHONE", "(312) 555-0187")),
    ("call +1 415 555 0134", ("PHONE", "+1 415 555 0134")),
    ("card 5555 5555 5555 4444 on file", ("CARD", "5555 5555 5555 4444")),
    ("SSN: 523-61-7740", ("SSN", "523-61-7740")),
    ("from 203.0.113.42", ("IP", "203.0.113.42")),
    ("DOB: 07/22/1990", ("DOB", "07/22/1990")),
    ("born on 1979-11-02", ("DOB", "1979-11-02")),
    ("MRN 00482913", ("ID", "00482913")),
    ("Account #88213045 belongs", ("ID", "88213045")),
    ("ship to 88 Queen Street West, Toronto", ("ADDRESS", "88 Queen Street West")),
])
def test_detects(text, expected):
    assert expected in found(text)


@pytest.mark.parametrize("text", [
    "order 4111 1111 1111 1112 failed",       # fails Luhn: not a card
    "version 999.300.1.2 released",           # octets > 255
    "appointment on 2026-12-01 confirmed",    # a date without a birth-date cue
    "ticket 4471 closed, 12 seats",
    "SSN-like 666-12-3456",
])
def test_ignores_lookalikes(text):
    assert not detect(text)
