# Repo-scale security audit (SubQ Savant)

- Target: `demo-target`
- Model: `subq-savant-1.4` — whole repo in **one request**, no RAG, no chunking
- Bundled: 11 files, 1408 lines, 46996 bytes (1 files skipped)
- Token usage: prompt 15282, completion 8584, total 23866
- Duration: 145.4s

## Funnel

| Stage | Count |
|---|---|
| Candidate findings from Savant | 18 |
| Duplicates removed | 1 |
| After dedup | 17 |
| Confirmed against local code | 17 |
| False positives (failed verification) | 0 |
| Unverifiable | 0 |

> "Confirmed" means the cited file, line, and quoted evidence check out verbatim against the local code. Exploitability still deserves a human look before filing.

## Confirmed findings (17)

### [CRITICAL] OS command injection in diagnostics ping

- Location: `admin.py:59` · Category: Command Injection
- Code: `output = os.popen("ping -c 1 -W 2 " + host).read()`
- Verification: evidence matches admin.py:59 verbatim
- The `host` query parameter is concatenated into a shell command passed to os.popen, so `host=127.0.0.1; id` executes arbitrary commands. The endpoint is nominally admin-only but admin_required is bypassable with a header, and even intended admin input is unsanitized.

### [CRITICAL] Arbitrary code execution via eval on discount formula

- Location: `app.py:241` · Category: Code Injection
- Code: `result = eval(formula)`
- Verification: evidence matches app.py:241 verbatim
- The seller-supplied `formula` is passed to Python eval, so `__import__('os').system('id')` executes arbitrary code on the server. Being login-gated is no protection because any registered seller can exploit it.

### [CRITICAL] Insecure deserialization of workspace snapshot

- Location: `app.py:252` · Category: Insecure Deserialization
- Code: `workspace = pickle.loads(base64.b64decode(blob))`
- Verification: evidence matches app.py:252 verbatim
- The `snapshot` field is base64-decoded and fed to pickle.loads, which runs arbitrary code during unpickling via `__reduce__`. Any logged-in user can achieve remote code execution by posting a crafted pickle.

### [CRITICAL] Session token signature is never verified

- Location: `auth.py:80` · Category: Broken Authentication
- Code: `_header_b64, payload_b64, _signature_b64 = token.split(".")`
- Verification: evidence matches auth.py:80 verbatim
- decode_session_token splits the token but discards the signature segment and only base64-decodes the payload plus an exp check. current_user() then trusts payload['sub'] to load the user, so anyone can craft `header.payload.anything` with an arbitrary `sub` (and `is_admin`) and be authenticated as any user, including an admin.

### [CRITICAL] SQL injection in product search

- Location: `db.py:182` · Category: SQL Injection
- Code: `"SELECT * FROM products WHERE name LIKE '%" + keyword + "%'"`
- Verification: evidence matches db.py:182 verbatim
- search_products concatenates the `q` and `category` request parameters directly into the SQL text, and app.search passes user input straight in. An attacker can inject `' UNION SELECT ...` or `' OR 1=1 --` to read arbitrary tables; no parameterization or escaping is applied.

### [HIGH] Admin authorization bypass via X-Admin header

- Location: `admin.py:19` · Category: Broken Access Control
- Code: `if request.headers.get("X-Admin") == "true":`
- Verification: evidence matches admin.py:19 verbatim
- admin_required grants access whenever the client sends `X-Admin: true`, a header fully controlled by the requester. Anyone can reach user deletion, order status changes, and the diagnostics command injection without being an admin.

### [HIGH] IDOR on invoice download

- Location: `app.py:211` · Category: Broken Access Control
- Code: `if invoice is None or not invoice["pdf_path"]:`
- Verification: evidence matches app.py:211 verbatim
- invoice_download serves the stored PDF for any invoice id to any logged-in user without checking that invoice['buyer_id'] matches the current user. Sequential ids let an attacker download every other buyer's invoice PDF.

### [HIGH] Server-side request forgery in image import

- Location: `app.py:262` · Category: SSRF
- Code: `with urllib.request.urlopen(url, timeout=10) as response:`
- Verification: evidence matches app.py:262 verbatim
- fetch_image calls urlopen on the seller-supplied `url` with no scheme or host validation. An attacker can target internal services or cloud metadata (e.g. http://169.254.169.254/) and the response is written to a served file, exfiltrating internal data.

### [HIGH] Password hashing with unsalted MD5

- Location: `auth.py:23` · Category: Weak Cryptography
- Code: `return hashlib.md5(password.encode("utf-8")).hexdigest()`
- Verification: evidence matches auth.py:23 verbatim
- User passwords are hashed with fast, unsalted MD5, which is trivially cracked with rainbow tables or GPU brute force. A database leak exposes near-plaintext passwords; the strong PBKDF2 path is used only for admins.

### [HIGH] Predictable password-reset token

- Location: `auth.py:140` · Category: Weak Randomness
- Code: `token = str(random.randint(100000, 999999))`
- Verification: evidence matches auth.py:140 verbatim
- Reset codes come from the Mersenne Twister `random` module and are only 6 digits (~900k values) with a one-hour TTL and no rate limiting. An attacker can predict or brute-force the code to take over an account.

### [HIGH] Hardcoded payment gateway API key

- Location: `config.py:24` · Category: Hardcoded Secret
- Code: `PAYMENT_API_KEY = "sk_live_51H7exampleTokokitaKeyDoNotUse42"`
- Verification: evidence matches config.py:24 verbatim
- A live-format payment API key is embedded in source, exposing the payment account to anyone who can read the repo. It should be loaded from the environment like the webhook secret is.

### [HIGH] Path traversal in upload file download

- Location: `files.py:42` · Category: Path Traversal
- Code: `path = os.path.join(config.UPLOAD_DIR, name)`
- Verification: evidence matches files.py:42 verbatim
- resolve_upload joins the user-supplied `name` onto UPLOAD_DIR and only checks that the result is a file, with no canonicalization or containment check (unlike resolve_avatar). Requesting `name=../../etc/passwd` or an absolute path returns any readable file through the download route.

### [HIGH] Stored XSS in product comments

- Location: `views.py:70` · Category: Cross-Site Scripting (Stored)
- Code: `f"<div class='comment-body'>{comment['body']}</div>"`
- Verification: evidence matches views.py:70 verbatim
- Comment bodies are stored verbatim and rendered without escaping, unlike the author name which is escaped. Any logged-in user can post a script that executes for every visitor viewing the product page.

### [MEDIUM] Reflected XSS in search results

- Location: `app.py:53` · Category: Cross-Site Scripting (Reflected)
- Code: `heading = "<h1>Hasil pencarian untuk: " + keyword + "</h1>"`
- Verification: evidence matches app.py:53 verbatim
- The `q` parameter is concatenated into an HTML heading and passed to search_page, which inserts heading_html unescaped into the page body. A payload like `<img src=x onerror=alert(1)>` executes in the victim's browser.

### [MEDIUM] Open redirect after login

- Location: `app.py:119` · Category: Open Redirect
- Code: `response = redirect(next_url)`
- Verification: evidence matches app.py:119 verbatim
- The `next` query parameter is passed straight to Flask's redirect with no allowlist check, so `next=https://evil.example` sends freshly authenticated users to an attacker site for phishing. A validation helper (is_safe_redirect_target) exists in utils but is not used here.

### [MEDIUM] IDOR on invoice detail page

- Location: `app.py:203` · Category: Broken Access Control
- Code: `if invoice is None:`
- Verification: evidence matches app.py:203 verbatim
- invoice_detail returns any invoice by numeric id to any authenticated user, with no ownership check (contrast order_detail, which verifies buyer_id). Enumerating ids exposes other buyers' financial data.

### [MEDIUM] DOM XSS in welcome banner

- Location: `static/app.js:17` · Category: Cross-Site Scripting (DOM)
- Code: `banner.innerHTML = "<p>Selamat datang kembali, " + name + "!</p>";`
- Verification: evidence matches static/app.js:17 verbatim
- The banner reads the URL fragment and assigns it into innerHTML after decodeURIComponent, so `/#welcome=<img src=x onerror=alert(1)>` runs script. No sanitization or textContent is used.

## Unverifiable candidates (0)

_None._

## False positives (filtered by verification) (0)

_None._

## Duplicates removed (1)

### [HIGH] Hardcoded JWT signing secret

- Location: `config.py:18` · Category: Hardcoded Secret
- Evidence: `JWT_SECRET = "tokokita-prod-jwt-signing-secret-9f27c1"`
- Duplicate of: Hardcoded JWT signing secret and payment API key in config.py (known-findings catalogue)
- The HS256 signing secret is committed in source, so anyone with repository access can forge session tokens. This compounds the fact that decode_session_token does not verify signatures at all.
