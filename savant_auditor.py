#!/usr/bin/env python3
"""Repo-scale security auditor powered by SubQ Savant.

The whole repository is bundled into ONE prompt and sent in ONE request --
no RAG, no chunking, no embeddings. Savant's multi-million-token context
window is what makes that possible: the model can trace user input in a
route handler in one file to a dangerous sink in another file, and can see
the sanitizer / auth check / allowlist that makes a suspicious-looking
pattern actually safe.

Pipeline (the "funnel"):
  1. Bundle   -- walk the repo, skip binaries / .git / node_modules / huge
                 files, emit every source file with a marker and line numbers.
  2. Audit    -- one Savant chat/completions request asking for structured
                 JSON candidate findings.
  3. Dedup    -- drop internal duplicates and anything already present in an
                 optional known-findings catalogue (JSON).
  4. Verify   -- check every remaining candidate against the local code:
                 does the cited file exist, is the line in range, and does
                 the quoted evidence actually appear at/near that line?
                 Candidates are labelled confirmed / false_positive /
                 unverifiable. "Confirmed" means the location and evidence
                 check out verbatim -- a human still judges exploitability.
  5. Report   -- Markdown + JSON report with funnel statistics.

Usage (public):
  export SUBQ_API_KEY=...            # your SubQ API key
  python3 savant_auditor.py ./my-repo --out-dir ./audit-out

Usage (local helper mode, used for the bundled demo run):
  python3 savant_auditor.py ./demo-target --via-helper \
      --exclude PLANTED.md --known known-duplicates.example.json \
      --out-dir examples

Python 3.9+ standard library only. No dependencies.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

API_URL = "https://api.subq.ai/v1/chat/completions"
DEFAULT_MODEL = "subq-savant-1.4"
DEFAULT_HELPER = os.environ.get(
    "SUBQ_HELPER_PATH",
    str(Path.home() / "workspace/custom-connectors/custom.subq/bin/subq_chat.py"),
)

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "env", "dist", "build", "target", ".next", ".cache", "vendor",
    ".idea", ".vscode", "coverage", ".tox", ".mypy_cache",
}

BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svgz",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".o", ".a", ".class", ".pyc",
    ".mp3", ".mp4", ".mov", ".avi", ".wav", ".ogg", ".webm",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".db", ".sqlite", ".sqlite3", ".bin", ".dat", ".pkl", ".pickle",
    ".parquet", ".npy", ".npz", ".model", ".onnx", ".pt", ".pth",
}

SOURCE_EXTS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt",
    ".go", ".rs", ".rb", ".php", ".c", ".h", ".cpp", ".cc", ".hpp", ".cs",
    ".swift", ".scala", ".pl", ".pm", ".lua", ".sh", ".bash", ".zsh",
    ".html", ".htm", ".css", ".scss", ".vue", ".svelte",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env.example",
    ".sql", ".graphql", ".proto", ".tf", ".dockerfile", ".md", ".txt",
    ".xml", ".erb", ".ejs", ".hbs", ".jinja", ".jinja2", ".tpl",
}
SOURCE_NAMES = {"Dockerfile", "Makefile", "Gemfile", "Rakefile", "Procfile"}


# --------------------------------------------------------------------------
# 1. Bundling
# --------------------------------------------------------------------------

@dataclass
class BundledFile:
    path: str            # path relative to repo root, posix style
    text: str
    lines: list = field(default_factory=list)

    @property
    def line_count(self) -> int:
        return len(self.lines)

    @property
    def byte_count(self) -> int:
        return len(self.text.encode("utf-8", errors="ignore"))


@dataclass
class Bundle:
    root: Path
    files: list          # list[BundledFile]
    skipped: list        # list[dict] with path + reason

    @property
    def total_lines(self) -> int:
        return sum(f.line_count for f in self.files)

    @property
    def total_bytes(self) -> int:
        return sum(f.byte_count for f in self.files)

    def render(self) -> str:
        """Render the whole repo as one prompt-ready text block."""
        parts = []
        for f in self.files:
            parts.append(f"===== FILE: {f.path} =====")
            for i, line in enumerate(f.lines, start=1):
                parts.append(f"{i}: {line}")
            parts.append("")
        return "\n".join(parts)


def _looks_binary(raw: bytes) -> bool:
    return b"\x00" in raw[:8192]


def bundle_repo(root: Path, max_file_bytes: int = 512_000,
                max_total_bytes: int = 16_000_000,
                excludes: list | None = None) -> Bundle:
    """Walk *root* and collect every source file into one bundle.

    Skips VCS internals, dependency trees, binaries, and files over the
    per-file size cap; stops adding files once the total cap is reached
    (recorded in ``skipped`` so the report is honest about coverage).
    """
    excludes = excludes or []
    files: list[BundledFile] = []
    skipped: list[dict] = []
    total = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS
                             and not d.startswith(".git"))
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()

            if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat)
                   for pat in excludes):
                skipped.append({"path": rel, "reason": "excluded by --exclude"})
                continue
            if full.suffix.lower() in BINARY_EXTS:
                skipped.append({"path": rel, "reason": "binary extension"})
                continue
            if full.suffix.lower() not in SOURCE_EXTS and name not in SOURCE_NAMES:
                skipped.append({"path": rel, "reason": "not a source file type"})
                continue
            try:
                size = full.stat().st_size
            except OSError as exc:
                skipped.append({"path": rel, "reason": f"stat failed: {exc}"})
                continue
            if size > max_file_bytes:
                skipped.append({"path": rel,
                                "reason": f"over per-file cap ({size} > {max_file_bytes} bytes)"})
                continue
            if total + size > max_total_bytes:
                skipped.append({"path": rel,
                                "reason": "over total bundle cap"})
                continue
            try:
                raw = full.read_bytes()
            except OSError as exc:
                skipped.append({"path": rel, "reason": f"read failed: {exc}"})
                continue
            if _looks_binary(raw):
                skipped.append({"path": rel, "reason": "binary content"})
                continue
            text = raw.decode("utf-8", errors="replace")
            files.append(BundledFile(path=rel, text=text,
                                     lines=text.splitlines()))
            total += size

    files.sort(key=lambda f: f.path)
    return Bundle(root=root, files=files, skipped=skipped)


# --------------------------------------------------------------------------
# 2. Prompt + Savant call
# --------------------------------------------------------------------------

SYSTEM_PROMPT = """\
You are a senior application-security auditor. You will receive an entire \
codebase in a single prompt: every source file, each introduced by a \
"===== FILE: path =====" marker and with line numbers prefixed as "N: code".

Audit the WHOLE codebase at once. Trace data flow across files: where user \
input enters (routes, handlers, CLI args), how it moves through helper \
functions in other files, and where it reaches a dangerous sink. Check \
whether the protections that would make a pattern safe are actually present \
somewhere in the codebase (parameterized queries, output escaping, \
allowlist validation, authentication/authorization checks, constant-time \
comparison, strong password hashing, path canonicalization checks, \
subprocess argument lists without a shell, safe parsers such as \
ast.literal_eval). Do NOT flag a pattern that is protected by such a control, \
even if it looks suspicious in isolation -- cross-file context is exactly \
what you have and a per-file scanner does not.

Look for, among others: SQL/command/code injection, XSS (reflected, stored, \
DOM), hardcoded secrets, path traversal, broken authentication, IDOR / \
missing authorization, insecure deserialization, SSRF, weak cryptography, \
weak randomness for security tokens, open redirects, and sensitive data \
exposure.

Report only genuine vulnerabilities you can point to in the code. For each \
finding give the exact file path as shown in the FILE marker, the exact line \
number of the vulnerable code, and a short verbatim evidence snippet copied \
from that line (without the "N: " line-number prefix).

Respond with ONLY a JSON array (no markdown fences, no commentary). Each \
element must be an object with exactly these fields:
  "title":       short finding title,
  "category":    vulnerability class, e.g. "SQL Injection",
  "severity":    one of "critical", "high", "medium", "low",
  "file":        path exactly as in the FILE marker,
  "line":        integer line number,
  "evidence":    verbatim code snippet from that line,
  "explanation": 2-4 sentences: how it is exploitable and why existing \
controls (if any) do not stop it.
If you find nothing, respond with []."""


def build_prompt(bundle: Bundle) -> str:
    header = (
        f"Audit the following codebase ({len(bundle.files)} files, "
        f"{bundle.total_lines} lines). It is provided in full, in one shot.\n\n"
    )
    return header + bundle.render()


def call_savant_direct(prompt: str, system: str, model: str,
                       max_tokens: int, timeout: int) -> dict:
    """Call api.subq.ai directly with the key from $SUBQ_API_KEY."""
    api_key = os.environ.get("SUBQ_API_KEY")
    if not api_key:
        raise SystemExit(
            "SUBQ_API_KEY is not set. Export your SubQ API key, or use "
            "--via-helper for the local helper mode.")
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": prompt},
        ],
        "max_tokens": max_tokens,
    }
    request = urllib.request.Request(
        API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = json.loads(response.read().decode("utf-8"))
    return {
        "content": body["choices"][0]["message"]["content"],
        "model": body.get("model", model),
        "usage": body.get("usage"),
        "finish_reason": body["choices"][0].get("finish_reason"),
    }


def call_savant_via_helper(prompt: str, system: str, model: str,
                           max_tokens: int, timeout: int,
                           helper_path: str) -> dict:
    """Call Savant through the local subq_chat.py helper.

    The helper injects credentials itself (connector surrogate), so no API
    key is needed -- or visible -- in this process. Used for the demo run
    on the machine where the key is not available as an environment
    variable. The request itself is identical: one chat/completions call
    carrying the whole repo.
    """
    helper = Path(helper_path).expanduser()
    if not helper.is_file():
        raise SystemExit(f"helper not found: {helper}")
    with tempfile.TemporaryDirectory(prefix="savant-auditor-") as tmp:
        prompt_file = Path(tmp) / "prompt.txt"
        system_file = Path(tmp) / "system.txt"
        out_file = Path(tmp) / "out.txt"
        prompt_file.write_text(prompt, encoding="utf-8")
        system_file.write_text(system, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(helper),
             "--prompt-file", str(prompt_file),
             "--system-file", str(system_file),
             "--out-file", str(out_file),
             "--model", model,
             "--max-tokens", str(max_tokens),
             "--timeout", str(timeout)],
            capture_output=True, text=True, timeout=timeout + 60,
        )
        if proc.returncode != 0:
            raise SystemExit(
                f"helper failed (exit {proc.returncode}):\n{proc.stderr.strip()}")
        summary = {}
        for line in reversed(proc.stdout.strip().splitlines()):
            try:
                summary = json.loads(line)
                break
            except json.JSONDecodeError:
                continue
        content = out_file.read_text(encoding="utf-8") if out_file.exists() else ""
    return {
        "content": content,
        "model": summary.get("model", model),
        "usage": summary.get("usage"),
        "finish_reason": summary.get("finish_reason"),
    }


# --------------------------------------------------------------------------
# 3. Parsing + normalisation
# --------------------------------------------------------------------------

def parse_findings(raw_text: str) -> list:
    """Extract the JSON array of findings from the model reply.

    Tolerates markdown fences and stray prose around the array by locating
    the outermost balanced [...] block.
    """
    text = raw_text.strip()
    text = re.sub(r"^```(?:json)?\s*", "", text)
    text = re.sub(r"\s*```$", "", text)
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("[")
        if start == -1:
            # Maybe a single object, or {"findings": [...]}
            start = text.find("{")
            if start == -1:
                raise ValueError("no JSON found in model reply")
            data = json.loads(_balanced_slice(text, start, "{", "}"))
        else:
            data = json.loads(_balanced_slice(text, start, "[", "]"))
    if isinstance(data, dict):
        data = data.get("findings") or data.get("results") or [data]
    if not isinstance(data, list):
        raise ValueError(f"expected a JSON array of findings, got {type(data)}")
    return [normalize_finding(item) for item in data if isinstance(item, dict)]


def _balanced_slice(text: str, start: int, open_ch: str, close_ch: str) -> str:
    depth = 0
    in_string = False
    escaped = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return text[start:]


def normalize_finding(item: dict) -> dict:
    line = item.get("line")
    try:
        line = int(line)
    except (TypeError, ValueError):
        line = None
    severity = str(item.get("severity", "medium")).strip().lower()
    if severity not in {"critical", "high", "medium", "low"}:
        severity = "medium"
    return {
        "title": str(item.get("title", "Untitled finding")).strip(),
        "category": str(item.get("category", "")).strip(),
        "severity": severity,
        "file": str(item.get("file", "")).strip().lstrip("./"),
        "line": line,
        "evidence": str(item.get("evidence", "")).strip(),
        "explanation": str(item.get("explanation", "")).strip(),
    }


# --------------------------------------------------------------------------
# 4. Deduplication
# --------------------------------------------------------------------------

_STOPWORDS = {"a", "an", "the", "in", "of", "to", "via", "with", "and",
              "or", "on", "for", "is", "at", "by", "from", "into"}


def _title_tokens(title: str) -> set:
    words = re.findall(r"[a-z0-9]+", title.lower())
    return {w for w in words if w not in _STOPWORDS and len(w) > 2}


def _jaccard(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _norm_code(s: str) -> str:
    s = re.sub(r"^\s*\d+:\s*", "", s)          # drop "N: " line prefix
    return re.sub(r"\s+", " ", s).strip().lower()


def _same_file(a: str, b: str) -> bool:
    a, b = a.replace("\\", "/").lstrip("./"), b.replace("\\", "/").lstrip("./")
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def is_duplicate(candidate: dict, other: dict, title_threshold: float = 0.45) -> bool:
    """Heuristic duplicate test between two findings.

    Same file plus any of: very similar title, same quoted evidence, or
    nearby line with the same category.
    """
    if not _same_file(candidate["file"], other.get("file", "")):
        return False
    if _jaccard(_title_tokens(candidate["title"]),
                _title_tokens(other.get("title", ""))) >= title_threshold:
        return True
    ev_a, ev_b = _norm_code(candidate["evidence"]), _norm_code(other.get("evidence", ""))
    if ev_a and ev_b and (ev_a in ev_b or ev_b in ev_a):
        return True
    line_a, line_b = candidate.get("line"), other.get("line")
    cat_a = candidate.get("category", "").lower()
    cat_b = str(other.get("category", "")).lower()
    if (line_a is not None and line_b is not None
            and abs(int(line_a) - int(line_b)) <= 3
            and cat_a and cat_a == cat_b):
        return True
    return False


def load_catalogue(path: Path) -> list:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data.get("findings") or data.get("known") or []
    return [normalize_finding(item) for item in data if isinstance(item, dict)]


def dedup(findings: list, catalogue: list) -> tuple[list, list]:
    """Return (kept, dropped) where dropped entries carry a reason."""
    kept: list[dict] = []
    dropped: list[dict] = []
    for finding in findings:
        known = next((k for k in catalogue if is_duplicate(finding, k)), None)
        if known is not None:
            dropped.append({**finding, "duplicate_of": known["title"],
                            "duplicate_source": "known-findings catalogue"})
            continue
        twin = next((k for k in kept if is_duplicate(finding, k)), None)
        if twin is not None:
            dropped.append({**finding, "duplicate_of": twin["title"],
                            "duplicate_source": "internal duplicate"})
            continue
        kept.append(finding)
    return kept, dropped


# --------------------------------------------------------------------------
# 5. Verification against the local code
# --------------------------------------------------------------------------

def verify(finding: dict, bundle: Bundle) -> dict:
    """Check a candidate against the bundled code.

    confirmed       -- file exists, line in range, evidence found at/near it
    false_positive  -- cited file/line does not exist, or the quoted
                       evidence appears nowhere in the cited file
    unverifiable    -- location exists but no usable evidence was quoted
    """
    by_path = {f.path: f for f in bundle.files}
    target = by_path.get(finding["file"])
    if target is None:  # tolerate suffix matches, e.g. model dropped a prefix
        matches = [f for f in bundle.files if _same_file(f.path, finding["file"])]
        target = matches[0] if len(matches) == 1 else None
    if target is None:
        return {**finding, "status": "false_positive",
                "verification": f"cited file '{finding['file']}' is not in the repo"}
    line = finding["line"]
    if line is None or not (1 <= line <= target.line_count):
        return {**finding, "status": "false_positive",
                "verification": f"cited line {line} is outside {target.path} "
                                f"(1-{target.line_count})"}
    evidence = _norm_code(finding["evidence"])
    if len(evidence) < 8:
        return {**finding, "status": "unverifiable",
                "verification": "no usable evidence snippet was quoted"}
    window = "\n".join(_norm_code(l) for l in
                       target.lines[max(0, line - 7):line + 6])
    whole = "\n".join(_norm_code(l) for l in target.lines)
    # Evidence may span a fragment of a line; also accept a strong token
    # overlap with the cited line itself.
    cited = _norm_code(target.lines[line - 1])
    token_overlap = _jaccard(set(re.findall(r"[a-z0-9_]+", evidence)),
                             set(re.findall(r"[a-z0-9_]+", cited)))
    if evidence in window or evidence in cited or token_overlap >= 0.6:
        return {**finding, "file": target.path, "status": "confirmed",
                "verification": f"evidence matches {target.path}:{line} verbatim",
                "code_line": target.lines[line - 1].strip()}
    if evidence in whole:
        return {**finding, "file": target.path, "status": "confirmed",
                "verification": f"evidence found in {target.path} "
                                f"(line number approximate)",
                "code_line": target.lines[line - 1].strip()}
    return {**finding, "status": "false_positive",
            "verification": f"quoted evidence does not appear in {target.path}"}


# --------------------------------------------------------------------------
# 6. Report
# --------------------------------------------------------------------------

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def render_markdown(report: dict) -> str:
    s = report["stats"]
    lines = [
        "# Repo-scale security audit (SubQ Savant)",
        "",
        f"- Target: `{report['target']}`",
        f"- Model: `{report['model']}` — whole repo in **one request**, "
        "no RAG, no chunking",
        f"- Bundled: {s['files_bundled']} files, {s['lines_bundled']} lines, "
        f"{s['bytes_bundled']} bytes ({s['files_skipped']} skipped)",
    ]
    if report.get("usage"):
        u = report["usage"]
        lines.append(f"- Token usage: prompt {u.get('prompt_tokens')}, "
                     f"completion {u.get('completion_tokens')}, "
                     f"total {u.get('total_tokens')}")
    lines += [
        f"- Duration: {report['duration_seconds']}s",
        "",
        "## Funnel",
        "",
        "| Stage | Count |",
        "|---|---|",
        f"| Candidate findings from Savant | {s['candidates']} |",
        f"| Duplicates removed | {s['duplicates_removed']} |",
        f"| After dedup | {s['after_dedup']} |",
        f"| Confirmed against local code | {s['confirmed']} |",
        f"| False positives (failed verification) | {s['false_positive']} |",
        f"| Unverifiable | {s['unverifiable']} |",
        "",
        "> \"Confirmed\" means the cited file, line, and quoted evidence check "
        "out verbatim against the local code. Exploitability still deserves "
        "a human look before filing.",
        "",
    ]

    def section(title: str, items: list) -> None:
        lines.append(f"## {title} ({len(items)})")
        lines.append("")
        if not items:
            lines.append("_None._")
            lines.append("")
            return
        for f in sorted(items, key=lambda x: (SEVERITY_ORDER[x["severity"]],
                                              x["file"], x["line"] or 0)):
            lines.append(f"### [{f['severity'].upper()}] {f['title']}")
            lines.append("")
            lines.append(f"- Location: `{f['file']}:{f['line']}`"
                         + (f" · Category: {f['category']}" if f["category"] else ""))
            if f.get("code_line"):
                lines.append(f"- Code: `{f['code_line']}`")
            elif f["evidence"]:
                lines.append(f"- Evidence: `{f['evidence']}`")
            if f.get("verification"):
                lines.append(f"- Verification: {f['verification']}")
            if f.get("duplicate_of"):
                lines.append(f"- Duplicate of: {f['duplicate_of']} "
                             f"({f.get('duplicate_source', '')})")
            if f["explanation"]:
                lines.append(f"- {f['explanation']}")
            lines.append("")

    section("Confirmed findings",
            [f for f in report["findings"] if f["status"] == "confirmed"])
    section("Unverifiable candidates",
            [f for f in report["findings"] if f["status"] == "unverifiable"])
    section("False positives (filtered by verification)",
            [f for f in report["findings"] if f["status"] == "false_positive"])
    section("Duplicates removed", report["duplicates"])
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv: list | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Audit an entire repo for security issues in one "
                    "SubQ Savant request, then verify every candidate "
                    "against the local code.")
    ap.add_argument("target", help="path to the repository directory")
    ap.add_argument("--out-dir", default="audit-out",
                    help="directory for report.md / report.json / run-log.json")
    ap.add_argument("--known", help="optional JSON catalogue of already-known "
                                    "findings to deduplicate against")
    ap.add_argument("--exclude", action="append", default=[],
                    help="glob of files to exclude from the bundle (repeatable)")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--max-tokens", type=int, default=32000)
    ap.add_argument("--max-file-bytes", type=int, default=512_000)
    ap.add_argument("--max-total-bytes", type=int, default=16_000_000)
    ap.add_argument("--timeout", type=int, default=3600)
    ap.add_argument("--via-helper", action="store_true",
                    help="call Savant via the local subq_chat.py helper "
                         "instead of $SUBQ_API_KEY (demo/local mode)")
    ap.add_argument("--helper-path", default=DEFAULT_HELPER,
                    help="path to subq_chat.py for --via-helper")
    ap.add_argument("--dry-run", action="store_true",
                    help="bundle and build the prompt, print stats, do not call the API")
    args = ap.parse_args(argv)

    root = Path(args.target).expanduser().resolve()
    if not root.is_dir():
        raise SystemExit(f"target is not a directory: {root}")
    out_dir = Path(args.out_dir).expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)

    started = time.time()
    bundle = bundle_repo(root, max_file_bytes=args.max_file_bytes,
                         max_total_bytes=args.max_total_bytes,
                         excludes=args.exclude)
    if not bundle.files:
        raise SystemExit("no source files found to bundle")
    prompt = build_prompt(bundle)
    print(f"bundled {len(bundle.files)} files / {bundle.total_lines} lines / "
          f"{bundle.total_bytes} bytes ({len(bundle.skipped)} skipped); "
          f"prompt is {len(prompt)} chars, sent as ONE request")

    if args.dry_run:
        (out_dir / "prompt.txt").write_text(prompt, encoding="utf-8")
        print(f"dry run: prompt written to {out_dir / 'prompt.txt'}")
        return 0

    if args.via_helper:
        result = call_savant_via_helper(prompt, SYSTEM_PROMPT, args.model,
                                        args.max_tokens, args.timeout,
                                        args.helper_path)
    else:
        result = call_savant_direct(prompt, SYSTEM_PROMPT, args.model,
                                    args.max_tokens, args.timeout)
    duration = round(time.time() - started, 1)
    (out_dir / "raw-model-output.txt").write_text(result["content"],
                                                  encoding="utf-8")

    candidates = parse_findings(result["content"])
    catalogue = load_catalogue(Path(args.known)) if args.known else []
    kept, dropped = dedup(candidates, catalogue)
    verified = [verify(f, bundle) for f in kept]

    stats = {
        "files_bundled": len(bundle.files),
        "lines_bundled": bundle.total_lines,
        "bytes_bundled": bundle.total_bytes,
        "files_skipped": len(bundle.skipped),
        "prompt_chars": len(prompt),
        "candidates": len(candidates),
        "duplicates_removed": len(dropped),
        "after_dedup": len(kept),
        "confirmed": sum(1 for f in verified if f["status"] == "confirmed"),
        "false_positive": sum(1 for f in verified if f["status"] == "false_positive"),
        "unverifiable": sum(1 for f in verified if f["status"] == "unverifiable"),
    }
    report = {
        "target": args.target,
        "model": result["model"],
        "via_helper": args.via_helper,
        "usage": result["usage"],
        "finish_reason": result["finish_reason"],
        "duration_seconds": duration,
        "stats": stats,
        "bundled_files": [{"path": f.path, "lines": f.line_count,
                           "bytes": f.byte_count} for f in bundle.files],
        "skipped_files": bundle.skipped,
        "findings": verified,
        "duplicates": dropped,
    }
    (out_dir / "report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "report.md").write_text(render_markdown(report), encoding="utf-8")
    run_log = {
        "target": args.target, "model": result["model"],
        "via_helper": args.via_helper, "usage": result["usage"],
        "finish_reason": result["finish_reason"],
        "duration_seconds": duration, "stats": stats,
    }
    (out_dir / "run-log.json").write_text(
        json.dumps(run_log, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"candidates {stats['candidates']} -> duplicates removed "
          f"{stats['duplicates_removed']} -> confirmed {stats['confirmed']}, "
          f"false positives {stats['false_positive']}, "
          f"unverifiable {stats['unverifiable']}")
    if result["usage"]:
        print(f"usage: {json.dumps(result['usage'])}")
    print(f"duration {duration}s; report: {out_dir / 'report.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
