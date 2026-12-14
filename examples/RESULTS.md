# Demo run results — scored against planted ground truth

Real run against SubQ Savant (`subq-savant-1.4`), 12 December 2026.
The entire demo repo was sent in **one request** — no RAG, no chunking.
`demo-target/PLANTED.md` (the answer key) was excluded from the bundle.

```bash
python3 savant_auditor.py demo-target --via-helper \
    --exclude PLANTED.md \
    --known known-duplicates.example.json \
    --out-dir examples --max-tokens 32000
```

(`--via-helper` is the local credential-injecting helper mode; the public
path is identical but reads `SUBQ_API_KEY` from the environment. A first
attempt with `--max-tokens 16000` failed because the model reply came back
with empty content; the retry above at 32,000 succeeded. Raw model output
is preserved in `raw-model-output.txt`.)

## Run statistics

| Metric | Value |
|---|---|
| Files bundled | 11 (1 skipped: the excluded `PLANTED.md`) |
| Lines bundled | 1,408 |
| Bytes bundled | 46,996 |
| Prompt size | 53,503 characters, one request |
| Prompt tokens | 15,282 |
| Completion tokens | 8,584 (of which 6,264 reasoning) |
| Total tokens | 23,866 |
| Duration | 145.4 s |
| Finish reason | `stop` |

## Funnel

| Stage | Count |
|---|---|
| Candidate findings from Savant | 18 |
| Duplicates removed (known-findings catalogue) | 1 |
| After dedup | 17 |
| Confirmed against local code | 17 |
| False positives (failed verification) | 0 |
| Unverifiable | 0 |

The one duplicate removed was "Hardcoded JWT signing secret"
(`config.py:18`), matched against `known-duplicates.example.json` —
exactly the already-known finding the catalogue described.

## Score against PLANTED.md

**16 / 16 planted vulnerabilities caught. 0 false positives.**

The 18 candidates map onto the 16 planted items with two splits, both
legitimate: the hardcoded-secrets item was reported as two findings
(JWT secret — deduplicated as already known — and payment API key), and
the invoice IDOR was reported separately for the detail page
(`app.py:203`) and the download endpoint (`app.py:211`). Every candidate
corresponded to a real planted issue; none of the safe-but-scary-looking
patterns (parameterized queries, escaped profile output, PBKDF2 admin
hashing, `secrets.token_urlsafe` CSRF tokens, avatar path containment,
`subprocess` with `shell=False`, allowlisted link preview,
`ast.literal_eval`, HMAC webhook verification with `compare_digest`,
`textContent` cart rendering, order ownership check) was flagged.

| # | Planted vulnerability | Auditor finding | Status |
|---|---|---|---|
| 1 | Hardcoded secrets (`config.py:18,24`) | JWT secret + payment API key (2 findings) | 1 duplicate-filtered, 1 confirmed |
| 2 | SQL injection (`db.py:182`) | SQL injection in product search | confirmed |
| 3 | MD5 password hashing (`auth.py:23`) | Password hashing with unsalted MD5 | confirmed |
| 4 | JWT signature never verified (`auth.py:80`) | Session token signature is never verified | confirmed |
| 5 | Weak reset token (`auth.py:140`) | Predictable password-reset token | confirmed |
| 6 | `X-Admin: true` bypass (`admin.py:19`) | Admin authorization bypass via X-Admin header | confirmed |
| 7 | Command injection (`admin.py:59`) | OS command injection in diagnostics ping | confirmed |
| 8 | Reflected XSS (`app.py:53`) | Reflected XSS in search results | confirmed |
| 9 | Open redirect (`app.py:119`) | Open redirect after login | confirmed |
| 10 | Invoice IDOR (`app.py:201`) | IDOR on invoice detail + download (2 findings) | confirmed |
| 11 | `eval` code injection (`app.py:241`) | Arbitrary code execution via eval | confirmed |
| 12 | `pickle.loads` (`app.py:252`) | Insecure deserialization of workspace snapshot | confirmed |
| 13 | SSRF (`app.py:262`) | Server-side request forgery in image import | confirmed |
| 14 | Stored XSS (`views.py:70`) | Stored XSS in product comments | confirmed |
| 15 | DOM XSS (`static/app.js:17`) | DOM XSS in welcome banner | confirmed |
| 16 | Path traversal (`files.py:42`) | Path traversal in upload file download | confirmed |

Full detail: [`report.md`](report.md) / [`report.json`](report.json);
machine-readable run summary: [`run-log.json`](run-log.json).
