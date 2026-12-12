# Repo-Scale Security Auditor — powered by SubQ Savant

Feed an **entire codebase** to [SubQ Savant](https://subq.ai) in **one
request** — no RAG, no chunking, no embeddings — and get back candidate
security findings that are then deduplicated and **verified against the
local code** before anyone calls them real.

Built for the SubQ Contextmaxxing contest (`#BuiltWithSavant`).

## Why one giant prompt?

Classic code scanners look at one file (or one function) at a time, and
RAG-based LLM tools retrieve a few "relevant" chunks. Both miss the thing
that decides whether code is actually vulnerable: **cross-file context**.

- The injectable query is in `db.py`, but is the input sanitized in the
  route handler in `app.py`? (Here: no.)
- The `urlopen(user_url)` looks like SSRF — but did another module check
  the host against an allowlist first? (One call site does, one doesn't.)
- The invoice endpoint looks fine until you compare it with the order
  endpoint that *does* check ownership.

Savant's multi-million-token context window lets us skip retrieval
entirely: bundle every source file with `===== FILE: path =====` markers
and line numbers, send it all at once, and let the model trace data flow
across the whole repo. The same approach was used on a real ~31,600-line
codebase review: 58 candidate findings in, 24 false positives filtered by
verification, 0 duplicates.

## The funnel

```
repo ──▶ bundle ──▶ ONE Savant request ──▶ candidate findings (JSON)
                                                │
                          known-findings catalogue + internal dedup
                                                │
                          verify each candidate against local code
                          (file exists? line in range? evidence verbatim?)
                                                │
                          report.md + report.json + run-log.json
```

1. **Bundle** — walk the repo, skip binaries / `.git` / `node_modules` /
   oversized files, emit every source file with markers and line numbers.
2. **Audit** — a single `chat/completions` call to `subq-savant-1.4`
   asking for structured JSON findings (title, category, severity, file,
   line, verbatim evidence, explanation). The prompt explicitly tells the
   model not to flag patterns protected elsewhere in the codebase
   (parameterized queries, escaping, allowlists, constant-time compares…).
3. **Dedup** — drop internal duplicates and anything already in an
   optional known-findings catalogue (`--known catalogue.json`), so repeat
   audits only surface *new* issues.
4. **Verify** — every remaining candidate is checked against the local
   code: cited file must exist, line must be in range, and the quoted
   evidence must actually appear at/near that line. Each candidate is
   labelled `confirmed`, `false_positive`, or `unverifiable`.
   "Confirmed" means location + evidence check out verbatim;
   exploitability still deserves a human look before filing.
5. **Report** — Markdown + JSON with funnel statistics
   (candidates → duplicates removed → confirmed / false positives).

## Quickstart

Python 3.9+, standard library only — nothing to install.

```bash
export SUBQ_API_KEY=...        # your SubQ API key
python3 savant_auditor.py ./my-repo --out-dir ./audit-out
```

Options:

| Flag | Meaning |
|---|---|
| `--known catalogue.json` | JSON list of already-known findings to deduplicate against |
| `--exclude GLOB` | Exclude files from the bundle (repeatable) |
| `--max-file-bytes N` | Per-file size cap (default 512,000) |
| `--max-total-bytes N` | Total bundle cap (default 16,000,000) |
| `--max-tokens N` | Max completion tokens (default 32,000) |
| `--model NAME` | Savant model (default `subq-savant-1.4`) |
| `--dry-run` | Build the bundle/prompt and print stats without calling the API |
| `--via-helper` | Local mode: call Savant through a `subq_chat.py` helper that injects credentials itself (used for the demo run below, where no API key is present in the environment) |

## Demo: synthetic target with planted vulnerabilities

[`demo-target/`](demo-target/) is a synthetic multi-file Flask-style
storefront (11 files, ~1,400 lines) with **16 deliberately planted
vulnerabilities** — SQL injection, reflected/stored/DOM XSS, hardcoded
secrets, path traversal, IDOR, JWT signature never verified, an
`X-Admin: true` header backdoor, `eval`, `pickle.loads`, SSRF, command
injection, MD5 password hashing, weak reset tokens, open redirect —
plus a set of **safe-but-scary-looking patterns** (parameterized queries,
escaped output, PBKDF2, `ast.literal_eval`, allowlisted fetching,
`shell=False`, path containment checks…) as false-positive bait. Ground
truth is documented in [`demo-target/PLANTED.md`](demo-target/PLANTED.md),
which is **excluded from the audit bundle** so the model never sees the
answers.

The demo was run for real against Savant, in one request:

```bash
python3 savant_auditor.py demo-target --via-helper \
    --exclude PLANTED.md \
    --known known-duplicates.example.json \
    --out-dir examples --max-tokens 32000
```

Real output lives in [`examples/`](examples/): `report.md`, `report.json`,
`run-log.json`, the raw model reply, and
[`examples/RESULTS.md`](examples/RESULTS.md) scoring the run against the
planted ground truth.

> **Result: 16/16 planted vulnerabilities caught, 0 false positives.**
> 11 files / 1,408 lines bundled into one 15,282-prompt-token request;
> 18 candidates → 1 known duplicate removed → 17 confirmed against the
> local code, 0 false positives, 0 unverifiable — and none of the
> safe-but-scary patterns was flagged. (Two planted items were each
> reported as two findings, hence 18 candidates for 16 planted issues.)

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Offline unit tests cover bundling, JSON parsing, deduplication, and
verification (no API calls).

## Layout

```
savant_auditor.py              the auditor (stdlib only)
demo-target/                   synthetic vulnerable storefront + PLANTED.md
known-duplicates.example.json  example dedup catalogue
examples/                      real demo run output + RESULTS.md
tests/test_auditor.py          offline unit tests
```

## Notes & limits

- Verification confirms that a finding's location and evidence are real;
  it does not prove exploitability. Treat `confirmed` as "worth a human
  look", not "file it blind".
- Only audit code you own or are authorized to test.
- The demo target is synthetic and must not be deployed.
