"""CLI.

  python -m redact file notes.txt [--out notes.redacted.txt] [--map map.json] [--audit audit.jsonl] [--llm] [--reversible originals.json]
  python -m redact eval --split dev|test [--no-context] [--llm]
  python -m redact serve --port 8000 [--audit audit.jsonl]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import config
from .engine import Redactor, append_audit
from .evaluation import evaluate
from .labelled import load


def make(args) -> Redactor:
    llm = None
    if getattr(args, "llm", False):
        from .llm import ClaudePass

        llm = ClaudePass()
    return Redactor(config.salt(), use_context=not getattr(args, "no_context", False), llm=llm, allowlist=config.allowlist())


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="redact")
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("file"); f.add_argument("path", type=Path); f.add_argument("--out", type=Path); f.add_argument("--map", type=Path)
    f.add_argument("--audit", type=Path); f.add_argument("--llm", action="store_true")
    f.add_argument("--reversible", type=Path, help="also write tag -> original value here (sensitive: protect this file)")
    e = sub.add_parser("eval"); e.add_argument("--split", choices=["dev", "test"], default="dev")
    e.add_argument("--no-context", action="store_true"); e.add_argument("--llm", action="store_true")
    s = sub.add_parser("serve"); s.add_argument("--port", type=int, default=8000); s.add_argument("--audit", type=Path)
    args = p.parse_args(argv)

    if args.cmd == "eval":
        print(json.dumps(evaluate(make(args), load(args.split)), indent=2))
        return 0
    if args.cmd == "serve":
        import uvicorn

        from .api import create_app
        base = Redactor(config.salt(), allowlist=config.allowlist())
        llm = None
        if os.environ.get("ANTHROPIC_API_KEY") or (Path.home() / ".config" / "anthropic").exists():
            from .llm import ClaudePass
            llm = Redactor(base.salt, llm=ClaudePass(), allowlist=config.allowlist())
        uvicorn.run(create_app(base, llm, args.audit), port=args.port)
        return 0
    try:
        result = make(args).redact(args.path.name, args.path.read_text(encoding="utf-8"), reversible=bool(args.reversible))
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.out:
        args.out.write_text(result.redacted)
    else:
        print(result.redacted)
    if args.map:
        args.map.write_text(json.dumps(result.redaction_map, indent=2))
    if args.reversible:
        args.reversible.write_text(json.dumps(result.reversible, indent=2))
        os.chmod(args.reversible, 0o600)
    if args.audit:
        append_audit(args.audit, result.audit)
    if result.dropped_llm_findings:
        print(f"note: dropped {len(result.dropped_llm_findings)} model findings not found verbatim in the text", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
