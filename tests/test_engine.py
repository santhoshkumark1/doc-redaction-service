from types import SimpleNamespace

import pytest

from redact.engine import Redactor
from redact.llm import ClaudePass, Finding, Findings, mask
from redact.spans import Span, resolve

SALT = b"test-salt-0123456789"


def redactor(**kw):
    return Redactor(SALT, allowlist=("1-800-555-0100",), **kw)


def test_redacts_with_stable_tags_and_keeps_labels():
    text = "Patient: Maria Lopez\nDOB: 1984-03-12\nMaria said Maria Lopez was fine. Call 1-800-555-0100 or (312) 555-0187."
    r = redactor().redact("d1", text)
    assert r.redacted == "Patient: [PERSON_1]\nDOB: [DOB_1]\n[PERSON_1] said [PERSON_1] was fine. Call 1-800-555-0100 or [PHONE_1]."
    assert r.redaction_map["[PERSON_1]"]["occurrences"] == [[9, 20], [37, 42], [48, 59]]


def test_map_and_audit_never_contain_originals():
    text = "Contact maria.lopez@example.com, SSN 412-55-0193."
    r = redactor().redact("d2", text)
    blob = str(r.redaction_map) + str(r.audit)
    assert "maria" not in blob and "412-55" not in blob
    assert r.audit["counts"] == {"EMAIL": 1, "SSN": 1} and r.reversible == {}
    assert redactor().redact("d2", text, reversible=True).reversible["[SSN_1]"] == "412-55-0193"


def test_fingerprints_link_values_across_docs_only_with_same_salt():
    a = redactor().redact("a", "mail x@example.com").redaction_map["[EMAIL_1]"]["value_hmac"]
    b = redactor().redact("b", "write to X@example.com").redaction_map["[EMAIL_1]"]["value_hmac"]
    c = Redactor(b"other-salt-0123456789").redact("c", "mail x@example.com").redaction_map["[EMAIL_1]"]["value_hmac"]
    assert a == b != c


def test_overlaps_keep_the_stronger_type():
    spans = resolve([Span(0, 10, "PERSON", "context"), Span(2, 12, "EMAIL", "rule"), Span(20, 25, "ID", "rule")])
    assert [(s.type, s.start) for s in spans] == [("EMAIL", 2), ("ID", 20)]


def test_short_salt_rejected():
    with pytest.raises(ValueError):
        Redactor(b"short")


class FakeMessages:
    def __init__(self, resp):
        self.resp, self.calls = resp, []

    def parse(self, **kw):
        self.calls.append(kw)
        return self.resp


def fake(findings, stop="end_turn"):
    m = FakeMessages(SimpleNamespace(parsed_output=findings, stop_reason=stop))
    return SimpleNamespace(beta=SimpleNamespace(messages=m)), m


def test_claude_pass_sees_masked_text_and_only_verbatim_findings_survive():
    text = "Shipping label: Lily Young, 25 Maple Drive, Austin. Mail lily@example.com"
    client, m = fake(Findings(findings=[Finding(text="Lily Young", type="PERSON"), Finding(text="Lilly Yung", type="PERSON")]))
    r = redactor(llm=ClaudePass(client=client)).redact("d3", text)
    assert r.redacted == "Shipping label: [PERSON_1], [ADDRESS_1], Austin. Mail [EMAIL_1]"
    assert r.dropped_llm_findings == ["Lilly Yung"] and r.audit["llm_dropped_findings"] == 1
    sent = m.calls[0]["messages"][0]["content"]
    assert "lily@example.com" not in sent and "[EMAIL]" in sent and "25 Maple Drive" not in sent
    assert m.calls[0]["model"] == "claude-opus-5-5" and m.calls[0]["fallbacks"] == "default"
    assert "claude" in r.redaction_map["[PERSON_1]"]["sources"]


@pytest.mark.parametrize("stop", ["refusal", "max_tokens"])
def test_claude_failure_fails_closed(stop):
    client, _ = fake(None, stop)
    with pytest.raises(RuntimeError):
        redactor(llm=ClaudePass(client=client)).redact("d4", "Lily Young called")


def test_mask():
    assert mask("call 555 and mail a@b.co", [Span(5, 8, "PHONE", "rule"), Span(18, 24, "EMAIL", "rule")]) == "call [PHONE] and mail [EMAIL]"
