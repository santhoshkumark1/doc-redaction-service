"""Precision / recall per entity type, plus character-level leakage.

An entity counts as found if a predicted span of the same type overlaps it.
Overlap matching hides two failure modes, so both are measured in characters:
  leaked_char_rate         gold PII characters left visible (the one that matters most)
  over_redacted_char_rate  redacted characters that were not PII (labels, ordinary words)
"""
from __future__ import annotations

from .engine import Redactor
from .labelled import Doc
from .spans import TYPES


def evaluate(redactor: Redactor, docs: list[Doc]) -> dict:
    per = {t: {"tp": 0, "fp": 0, "fn": 0} for t in TYPES}
    gold_chars = leaked_chars = redacted_chars = over_chars = 0
    misses, false_pos = [], []
    for d in docs:
        spans, _ = redactor.detect(d.text)
        covered = set()
        for s in spans:
            covered.update(range(s.start, s.end))
        gold_set = {i for gs, ge, _ in d.gold for i in range(gs, ge)}
        redacted_chars += len(covered)
        over_chars += len(covered - gold_set)   # text that wasn't PII but got blacked out (e.g. a field label)
        matched_pred = set()
        for (gs, ge, gt) in d.gold:
            gold_chars += ge - gs
            leaked_chars += sum(1 for i in range(gs, ge) if i not in covered)
            hit = next((i for i, s in enumerate(spans) if s.type == gt and s.start < ge and gs < s.end), None)
            if hit is None:
                per[gt]["fn"] += 1
                misses.append({"doc": d.id, "type": gt, "text": d.text[gs:ge]})
            else:
                per[gt]["tp"] += 1
                matched_pred.add(hit)
        for i, s in enumerate(spans):
            if i in matched_pred:
                continue
            if any(s.start < ge and gs < s.end for gs, ge, _ in d.gold):
                continue  # overlaps a gold entity of another type, or a second span on the same entity: not a false alarm
            per[s.type]["fp"] += 1
            false_pos.append({"doc": d.id, "type": s.type, "text": d.text[s.start:s.end], "rule": s.rule})

    def prf(c):
        p = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else 1.0
        r = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else 1.0
        return {"precision": round(p, 3), "recall": round(r, 3), **c}

    total = {k: sum(c[k] for c in per.values()) for k in ("tp", "fp", "fn")}
    return {"overall": prf(total), "leaked_char_rate": round(leaked_chars / (gold_chars or 1), 4),
            "over_redacted_char_rate": round(over_chars / (redacted_chars or 1), 4),
            "per_type": {t: prf(c) for t, c in per.items() if c["tp"] + c["fp"] + c["fn"]},
            "misses": misses, "false_positives": false_pos}
