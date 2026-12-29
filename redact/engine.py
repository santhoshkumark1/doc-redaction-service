"""Run the detectors, resolve overlaps, replace values with stable tags, and record what happened."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import context, rules
from .spans import Span, resolve

VERSION = "1.0"


@dataclass
class Result:
    doc_id: str
    redacted: str
    spans: list[Span]
    redaction_map: dict          # tag -> {type, value_hmac, length, occurrences, sources}
    reversible: dict             # tag -> original value (only when asked for; keep it under access control)
    dropped_llm_findings: list[str] = field(default_factory=list)
    audit: dict = field(default_factory=dict)


class Redactor:
    def __init__(self, salt: bytes, use_context: bool = True, llm=None, allowlist: tuple[str, ...] = ()):
        if len(salt) < 16:
            raise ValueError("salt must be at least 16 bytes")
        self.salt, self.use_context, self.llm = salt, use_context, llm
        self.allowlist = {a.lower() for a in allowlist}

    def _fingerprint(self, value: str) -> str:
        # Keyed hash: the map can say "these two docs mention the same person" without storing who.
        return hmac.new(self.salt, value.encode(), hashlib.sha256).hexdigest()[:16]

    def detect(self, text: str) -> tuple[list[Span], list[str]]:
        spans = rules.detect(text)
        if self.use_context:
            spans += context.detect(text)
        spans = [s for s in spans if text[s.start:s.end].lower() not in self.allowlist]
        dropped: list[str] = []
        if self.llm is not None:
            extra, dropped = self.llm.detect(text, resolve(spans))
            spans += [s for s in extra if text[s.start:s.end].lower() not in self.allowlist]
        spans = resolve(spans)
        # A name found once is redacted everywhere it recurs in the same document ("Mr. Chen ... Chen said").
        for s in [s for s in spans if s.type == "PERSON"]:
            full = text[s.start:s.end]
            for part in {full, *full.split()}:
                if len(part) < 3:
                    continue
                for m in re.finditer(rf"(?<!\w){re.escape(part)}(?!\w)", text):
                    spans.append(Span(m.start(), m.end(), "PERSON", s.source, f"propagated:{full.lower()}"))
        return resolve(spans), dropped

    def redact(self, doc_id: str, text: str, reversible: bool = False) -> Result:
        spans, dropped = self.detect(text)
        tags: dict[tuple[str, str], str] = {}
        counters: dict[str, int] = {}
        rmap: dict[str, dict] = {}
        originals: dict[str, str] = {}
        out, last = [], 0
        for s in spans:
            value = text[s.start:s.end]
            # "Maria" found by propagation from "Maria Lopez" shares Maria Lopez's tag.
            canonical = s.rule.split(":", 1)[1] if s.rule.startswith("propagated:") else value.lower()
            key = (s.type, canonical)
            if key not in tags:
                counters[s.type] = counters.get(s.type, 0) + 1
                tags[key] = f"[{s.type}_{counters[s.type]}]"
                rmap[tags[key]] = {"type": s.type, "value_hmac": self._fingerprint(value.lower()), "length": len(value),
                                   "occurrences": [], "sources": []}
                originals[tags[key]] = value
            tag = tags[key]
            rmap[tag]["occurrences"].append([s.start, s.end])
            if s.source not in rmap[tag]["sources"]:
                rmap[tag]["sources"].append(s.source)
            out += [text[last:s.start], tag]
            last = s.end
        redacted = "".join(out) + text[last:]
        counts: dict[str, int] = {}
        for s in spans:
            counts[s.type] = counts.get(s.type, 0) + 1
        audit = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "doc_id": doc_id, "engine_version": VERSION,
            "detectors": ["rules"] + (["context"] if self.use_context else []) + ([self.llm.name] if self.llm else []),
            "input_sha256": hashlib.sha256(text.encode()).hexdigest(),
            "output_sha256": hashlib.sha256(redacted.encode()).hexdigest(),
            "counts": counts, "llm_dropped_findings": len(dropped), "reversible_map_written": reversible,
        }
        return Result(doc_id, redacted, spans, rmap, originals if reversible else {}, dropped, audit)


def append_audit(path: Path, record: dict) -> None:
    """One JSON line per document. Never contains the original values."""
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")
