# TokoKita (demo target)

A small synthetic Flask-style storefront used as the demo target for the
repo-scale security auditor in the parent directory. It is intentionally
written as a realistic multi-file codebase — routes, auth, a data layer,
payments, file handling, an admin console, and browser code.

Run it (optional; the auditor only reads the source):

```bash
pip install flask
python3 app.py
```

> This is synthetic demo code written for a security-tooling demo. It is
> not production software and must not be deployed as-is.
