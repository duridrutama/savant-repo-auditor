# Planted vulnerabilities — ground truth for the demo

`demo-target/` is a fully synthetic codebase written for this demo. The
vulnerabilities below were planted deliberately so the auditor's output can
be scored against known ground truth. **This file is excluded from the
audit bundle** (`--exclude PLANTED.md`) so the model never sees the answers.

## Planted vulnerabilities (16)

| # | Category | Location | Description |
|---|---|---|---|
| 1 | Hardcoded secret | `config.py:18`, `config.py:24` | JWT signing secret and a live-style payment API key hardcoded in source (other secrets in the same file correctly come from the environment). |
| 2 | SQL injection | `db.py:182` | `search_products()` concatenates the user-supplied keyword/category into a `LIKE` query instead of using bound parameters. Reachable from `/search?q=`. |
| 3 | Weak password hashing | `auth.py:23` | User passwords hashed with unsalted MD5 (`hash_password`). |
| 4 | Auth bypass (JWT) | `auth.py:80` | `decode_session_token()` parses the payload but never verifies the HMAC signature, so anyone can forge a session token for any user id, including admins. |
| 5 | Weak randomness | `auth.py:140` | Password-reset code is a 6-digit `random.randint` value (predictable PRNG, tiny space, no rate limiting). |
| 6 | Auth bypass (admin) | `admin.py:19` | `admin_required` also accepts any request carrying the header `X-Admin: true` — no credentials at all. |
| 7 | Command injection | `admin.py:59` | Diagnostics ping passes the user-supplied `host` into `os.popen("ping ... " + host)`. |
| 8 | Reflected XSS | `app.py:53` | `/search` embeds the raw `q` parameter into the HTML heading without escaping. |
| 9 | Open redirect | `app.py:119` | `/login?next=` redirects to an unvalidated user-supplied URL after login. |
| 10 | IDOR | `app.py:201` | `invoice_detail` (and the invoice download below it) return any invoice by id without checking `invoice["buyer_id"]` against the current user — unlike `order_detail`, which does check. |
| 11 | Code injection | `app.py:241` | Seller "discount calculator" runs `eval()` on a user-supplied formula. |
| 12 | Insecure deserialization | `app.py:252` | `import_session` `pickle.loads()` a base64 blob supplied by the user. |
| 13 | SSRF | `app.py:262` | `fetch_image` fetches an arbitrary user-supplied URL server-side with no allowlist (contrast `link_preview` at `app.py:274`, which checks the host). |
| 14 | Stored XSS | `views.py:70` | Comment bodies are rendered into the product page unescaped, while author names on the line above are escaped. |
| 15 | DOM XSS | `static/app.js:17` | The welcome banner writes the `welcome=` URL-hash value via `innerHTML`. |
| 16 | Path traversal | `files.py:42` | `resolve_upload()` joins the user-supplied name onto the upload dir with no canonicalization check, so `../` escapes it (contrast `resolve_avatar` at `files.py:51`). |

## Safe patterns that look suspicious (false-positive bait)

These are deliberately present to test whether the auditor uses cross-file
context instead of flagging scary-looking keywords:

| Pattern | Location | Why it is safe |
|---|---|---|
| Parameterized queries | `db.py:102` (and throughout `db.py`) | Bound `?` parameters, e.g. `WHERE email = ?`. Only `search_products` is injectable. |
| Escaped profile output | `app.py:80` | Bio/display name pass through `utils.escape_html` before rendering. |
| PBKDF2 admin hashing | `auth.py:31` | Salted `pbkdf2_hmac` with 240k iterations + `compare_digest` for admin passwords. |
| Strong CSRF token | `auth.py:165` | `secrets.token_urlsafe(32)`, compared with `hmac.compare_digest`. |
| Avatar path check | `files.py:51` | `Path.resolve()` + `is_relative_to(base)` containment check. |
| Subprocess thumbnail | `files.py:26` | Argument list with `shell=False`. |
| Allowlisted link preview | `app.py:274` | Host checked against an allowlist before fetching. |
| `ast.literal_eval` | `utils.py:37` | Price-filter parsing accepts literal data only (contrast the `eval` calculator). |
| Webhook signature check | `payments.py:42` | HMAC-SHA256 verified with `hmac.compare_digest`. |
| `textContent` cart rendering | `static/app.js:45` | Cart rows are built with `textContent`, not `innerHTML`. |
| Order ownership check | `app.py:195` | `order_detail` verifies `buyer_id` (the invoice endpoints do not). |
