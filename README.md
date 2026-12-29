# doc-redaction-service

Finds and redacts personal data (PII) in business documents using **pattern rules with validators**, a **context pass for people's names**, and an **optional Claude pass** for what's left. Each document produces:

- the redacted text, using stable tags such as `[PERSON_1]` and `[EMAIL_1]`;
- a **redaction map**: for each tag, the type, every location and the detector that found it, plus a keyed hash of the value, never the value itself;
- an **audit log** line: detectors used, counts per type, and hashes of the input and output, again without the values.

It runs as a CLI or a FastAPI service and is measured for **precision and recall on a labelled set**. All people, numbers and companies in `data/` are fictional. Card and IBAN numbers are standard documentation test values.

## The design decision that matters most

**Each layer does what it's reliable at, and the model sees as little personal data as possible.**

1. **Rules find formats and validate them**: emails, phones, IPs, SSNs (with invalid-area checks), card numbers (Luhn), IBANs (mod-97), dates of birth (only after a birth-date cue), labelled IDs and street addresses. Validators keep precision high, so a 16-digit order number that fails Luhn is left alone. On the test set the rules have **precision 1.0** but recall 0.58: they miss every name.
2. **A context pass finds names from cue words**: `Name:` fields, greetings, sign-offs, titles, and phrases like "spoke with" or "belongs to". A name found once is redacted everywhere it recurs in the document, and "Maria" shares the tag of "Maria Lopez". That brings test recall to 0.96.
3. **The optional Claude pass is for names in plain prose with no cue**, the one test miss ("Shipping label: Lily Young"). Two guards apply:
   - **Data minimisation.** Before the text is sent, everything the rules already found is replaced with `[EMAIL]`-style tags, so Claude only sees what's left.
   - **Code decides what counts as found.** Claude returns exact substrings, not offsets. Code keeps only strings that occur verbatim in the original and computes positions itself. Invented or paraphrased findings are dropped and counted in the audit log.
   - If the model declines or returns nothing usable, the request **fails closed** with a 502 rather than returning partly redacted text.

## How it works

```mermaid
flowchart LR
    D[document] --> R["rules + validators (Luhn, mod-97, SSN, IP)"]
    D --> C["context pass: names from cues"]
    R --> A{allowlist: org contacts}
    C --> A
    A --> M["mask known PII as [TYPE]"]
    M -->|optional| L["Claude: exact substrings"]
    L --> V["keep only verbatim matches; offsets from code"]
    A --> X[resolve overlaps by type priority + propagate names]
    V --> X
    X --> O["redacted text + map (HMAC of values) + audit line"]
```

## Run it

```bash
python3.11 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export REDACTION_SALT="$(python -c 'import secrets; print(secrets.token_hex(16))')"

python -m redact file samples/clinic_note.txt --map map.json --audit audit.jsonl
python -m redact file note.txt --reversible originals.json     # tag -> original, written with mode 600
python -m redact eval --split test                             # rules + context
python -m redact eval --split test --no-context                # rules only
python -m redact serve --port 8000                             # POST /redact {"doc_id", "text", "use_llm"}
pytest -q                                                      # 31 tests, no network

ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
python -m redact eval --split test --llm
```

## Sample output

`samples/clinic_note.txt` becomes:

```
Patient: [PERSON_1]
DOB: [DOB_1]
MRN [ID_1]
Seen on 2026-11-04. Contact [EMAIL_1] or [PHONE_1].
Card on file [CARD_1]; billing questions go to 1-800-555-0100.
[PERSON_1] asked whether Dr. [PERSON_2] can see her next week.
```

The appointment date stays because it isn't a date of birth. The clinic's own support line stays because it's in `data/allowlist.txt`. "Maria" later in the note gets the same tag as "Maria Lopez".

## Evaluation

There are 20 labelled documents (clinic notes, HR records, billing emails, security alerts, shipping labels), split into `data/dev.txt` and `data/test.txt`. Entities are marked inline as `{{TYPE|value}}`, so gold offsets can't drift. Matching is entity-level with overlap, plus two character-level measures that overlap matching would hide:
- **leaked_char_rate**: the share of PII characters still visible. This is the number that matters most.
- **over_redacted_char_rate**: the share of redacted characters that weren't PII.

| Split | Detectors | Precision | Recall | Leaked PII chars | Over-redacted chars |
|---|---|---|---|---|---|
| dev (28 entities) | rules only | 1.00 | 0.61 | 28.3% | 0% |
| dev | rules + context | 1.00 | 1.00 | 0% | 0% |
| test (24 entities) | rules only | 1.00 | 0.58 | 36.2% | 0% |
| test | rules + context | 1.00 | 0.96 | 3.5% | 0% |

Every format-based type (email, phone, SSN, card, IBAN, IP, DOB, address, ID) scores 1.0 / 1.0 on both splits. All remaining misses are names. The full outputs are in `samples/eval_*.json`.

How to read these numbers:
- **The test set isn't truly held out.** I wrote the documents and the cue list, and some cues ("belongs to", "reminder from") match phrasing in the test documents. Treat these numbers as a regression gate, not an estimate for real documents, which will have far more name shapes.
- **The metric found a bug.** The first context pattern let a name run onto the next line, redacting "Maria Lopez\nDOB" and eating the field label. Entity recall still looked perfect. That's why over-redaction is now measured, and why there's a regression test for it.
- **Claude-pass numbers aren't reported yet** because the eval hasn't been run with an API key: `python -m redact eval --split test --llm`. Its job is the last name-shaped misses. Judge it on whether leaked characters fall without precision dropping.

## Layout

```
redact/
  rules.py       patterns + validators (Luhn, IBAN mod-97, SSN, IPv4)
  context.py     name detection from cue words
  llm.py         optional Claude pass: masked input, verbatim-only findings
  spans.py       span type, overlap resolution by type priority
  engine.py      Redactor: detect, propagate names, tag, map (HMAC), audit record
  labelled.py    {{TYPE|value}} markup parser and dataset loader
  evaluation.py  precision/recall per type, leaked and over-redacted characters
  api.py         FastAPI: POST /redact, GET /healthz
  config.py      salt and allowlist
data/            dev.txt, test.txt, allowlist.txt
```

## Production notes

- **Claude call.** `client.beta.messages.parse(output_format=Findings)` on `claude-opus-5-5` at `effort: "low"`, since this is span spotting. Server-side refusal fallbacks are on. Only text already masked by the rules is sent. If sending documents to an external model isn't allowed at all, leave the pass off. The rules and context layers stand alone.
- **The map is not a key.** By default the map stores an HMAC of each value, so analysts can tell that two documents mention the same person without learning who. `REDACTION_SALT` is the secret that makes this safe. Rotate it per data-sharing agreement. `--reversible` writes originals to a separate mode-600 file: keep it in a vault, never next to the redacted output.
- **Fail closed.** The API returns 413 for oversized input and 502 when the model pass fails, never partly redacted text. Callers should treat any non-200 response as "not safe to share".
- **Next steps.** Add a name dictionary or NER model before the Claude pass to cut cost. Handle PDFs and DOCX by extracting text with character offsets and drawing redaction boxes from the same spans. Track leaked_char_rate per document type in production by sampling outputs for human review.
