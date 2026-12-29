import json

from fastapi.testclient import TestClient

from redact import config
from redact.__main__ import main
from redact.api import create_app
from redact.engine import Redactor
from redact.evaluation import evaluate
from redact.labelled import load, parse


def test_markup_parsing():
    d = parse("x", "Hi {{PERSON|Ann}}, mail {{EMAIL|a@b.co}}.")
    assert d.text == "Hi Ann, mail a@b.co." and [d.text[s:e] for s, e, _ in d.gold] == ["Ann", "a@b.co"]


def test_labelled_sets_load():
    assert len(load("dev")) == 10 and len(load("test")) == 10


def test_rules_alone_are_precise_and_context_raises_recall():
    rules = evaluate(Redactor(b"x" * 16, use_context=False, allowlist=config.allowlist()), load("test"))
    both = evaluate(Redactor(b"x" * 16, allowlist=config.allowlist()), load("test"))
    assert rules["overall"]["precision"] == 1.0 and rules["overall"]["recall"] < 0.7
    assert both["overall"]["recall"] > 0.9 and both["leaked_char_rate"] < 0.05
    assert both["over_redacted_char_rate"] == 0.0
    assert all(m["type"] == "PERSON" for m in both["misses"])  # what's left is names in plain prose


def test_api(tmp_path):
    audit = tmp_path / "audit.jsonl"
    c = TestClient(create_app(Redactor(b"x" * 16), audit_path=audit))
    r = c.post("/redact", json={"doc_id": "a", "text": "SSN: 412-55-0193"})
    assert r.status_code == 200 and r.json()["redacted"] == "SSN: [SSN_1]"
    assert json.loads(audit.read_text())["counts"] == {"SSN": 1}
    assert c.post("/redact", json={"doc_id": "a", "text": "x", "use_llm": True}).status_code == 400
    assert c.post("/redact", json={"doc_id": "a", "text": "x" * 200_001}).status_code == 413


def test_cli_writes_outputs(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("REDACTION_SALT", "cli-test-salt-0123456789")
    src = tmp_path / "note.txt"
    src.write_text("Name: Hannah Schmidt\nSSN: 523-61-7740")
    out, mp, rev, audit = (tmp_path / n for n in ("o.txt", "m.json", "r.json", "a.jsonl"))
    assert main(["file", str(src), "--out", str(out), "--map", str(mp), "--reversible", str(rev), "--audit", str(audit)]) == 0
    assert out.read_text() == "Name: [PERSON_1]\nSSN: [SSN_1]"
    assert "Hannah" not in mp.read_text() + audit.read_text() and "Hannah Schmidt" in rev.read_text()
    assert oct(rev.stat().st_mode)[-3:] == "600"
