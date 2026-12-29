"""Labelled documents written with inline markup: {{PERSON|Maria Lopez}}."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .spans import TYPES

DATA = Path(__file__).resolve().parent.parent / "data"
MARK = re.compile(r"\{\{(\w+)\|(.+?)\}\}")


@dataclass
class Doc:
    id: str
    text: str
    gold: list[tuple[int, int, str]]


def parse(doc_id: str, marked: str) -> Doc:
    text, gold, last, pos = [], [], 0, 0
    for m in MARK.finditer(marked):
        typ, value = m.group(1), m.group(2)
        if typ not in TYPES:
            raise ValueError(f"{doc_id}: unknown type {typ}")
        chunk = marked[last:m.start()]
        text.append(chunk)
        pos += len(chunk)
        gold.append((pos, pos + len(value), typ))
        text.append(value)
        pos += len(value)
        last = m.end()
    text.append(marked[last:])
    return Doc(doc_id, "".join(text), gold)


def load(split: str) -> list[Doc]:
    raw = (DATA / f"{split}.txt").read_text(encoding="utf-8")
    docs = []
    for block in raw.split("=== ")[1:]:
        doc_id, _, body = block.partition("\n")
        docs.append(parse(doc_id.strip(), body.rstrip("\n")))
    return docs
