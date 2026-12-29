"""HTTP service: POST /redact returns redacted text and the (non-reversible) redaction map."""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from .engine import Redactor, append_audit

MAX_CHARS = 200_000


class RedactIn(BaseModel):
    doc_id: str = Field(min_length=1, max_length=200)
    text: str
    use_llm: bool = False


def create_app(redactor: Redactor, llm_redactor: Redactor | None = None, audit_path: Path | None = None) -> FastAPI:
    app = FastAPI(title="doc-redaction-service")

    @app.post("/redact")
    def redact(body: RedactIn):
        if len(body.text) > MAX_CHARS:
            raise HTTPException(413, f"text longer than {MAX_CHARS} characters")
        engine = redactor
        if body.use_llm:
            if llm_redactor is None:
                raise HTTPException(400, "the Claude pass is not configured on this server")
            engine = llm_redactor
        try:
            result = engine.redact(body.doc_id, body.text)
        except RuntimeError as exc:  # model declined or returned nothing usable: fail closed, don't return half-redacted text
            raise HTTPException(502, str(exc))
        if audit_path:
            append_audit(audit_path, result.audit)
        return {"doc_id": result.doc_id, "redacted": result.redacted, "redaction_map": result.redaction_map,
                "counts": result.audit["counts"], "detectors": result.audit["detectors"]}

    @app.get("/healthz")
    def health():
        return {"ok": True}

    return app
