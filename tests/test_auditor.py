"""Unit tests for the offline parts of savant_auditor (no API calls)."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import savant_auditor as auditor


def make_repo(files):
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    return tmp, root


class BundleTests(unittest.TestCase):
    def test_skips_binaries_and_vcs(self):
        tmp, root = make_repo({
            "app.py": "print('hi')\n",
            "logo.png": b"\x89PNG\x00\x01",
            ".git/config": "[core]\n",
            "node_modules/pkg/index.js": "module.exports = 1;\n",
            "notes.md": "# hi\n",
        })
        self.addCleanup(tmp.cleanup)
        bundle = auditor.bundle_repo(root)
        paths = [f.path for f in bundle.files]
        self.assertIn("app.py", paths)
        self.assertIn("notes.md", paths)
        self.assertNotIn("logo.png", paths)
        self.assertFalse(any(p.startswith(".git") for p in paths))
        self.assertFalse(any("node_modules" in p for p in paths))

    def test_exclude_and_render_markers(self):
        tmp, root = make_repo({
            "app.py": "x = 1\ny = 2\n",
            "PLANTED.md": "answers\n",
        })
        self.addCleanup(tmp.cleanup)
        bundle = auditor.bundle_repo(root, excludes=["PLANTED.md"])
        rendered = bundle.render()
        self.assertIn("===== FILE: app.py =====", rendered)
        self.assertIn("1: x = 1", rendered)
        self.assertNotIn("answers", rendered)


class ParseTests(unittest.TestCase):
    def test_parses_fenced_json(self):
        raw = """```json
        [{"title": "SQLi", "category": "SQL Injection", "severity": "high",
          "file": "db.py", "line": 10, "evidence": "execute(q)",
          "explanation": "bad"}]
        ```"""
        findings = auditor.parse_findings(raw)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["line"], 10)

    def test_parses_prose_wrapped_json(self):
        raw = 'Here you go: [{"title": "XSS", "file": "a.py", "line": "3"}] done'
        findings = auditor.parse_findings(raw)
        self.assertEqual(findings[0]["line"], 3)
        self.assertEqual(findings[0]["severity"], "medium")  # defaulted


class DedupTests(unittest.TestCase):
    def finding(self, title, file="db.py", line=10, evidence="execute(query)"):
        return auditor.normalize_finding({
            "title": title, "category": "SQL Injection", "severity": "high",
            "file": file, "line": line, "evidence": evidence,
            "explanation": "x",
        })

    def test_internal_duplicate_removed(self):
        a = self.finding("SQL injection in search_products")
        b = self.finding("SQL injection in search_products function", line=11)
        kept, dropped = auditor.dedup([a, b], [])
        self.assertEqual(len(kept), 1)
        self.assertEqual(len(dropped), 1)
        self.assertEqual(dropped[0]["duplicate_source"], "internal duplicate")

    def test_catalogue_duplicate_removed(self):
        a = self.finding("SQL injection in search_products")
        known = [self.finding("SQL injection in product search", line=9)]
        kept, dropped = auditor.dedup([a], known)
        self.assertEqual(len(kept), 0)
        self.assertEqual(dropped[0]["duplicate_source"],
                         "known-findings catalogue")

    def test_different_files_not_duplicates(self):
        a = self.finding("SQL injection in search", file="db.py")
        b = self.finding("SQL injection in search", file="other.py")
        kept, dropped = auditor.dedup([a, b], [])
        self.assertEqual(len(kept), 2)
        self.assertEqual(len(dropped), 0)


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp, root = make_repo({
            "db.py": "def search(q):\n    return conn.execute(q)\n",
        })
        self.addCleanup(self.tmp.cleanup)
        self.bundle = auditor.bundle_repo(root)

    def finding(self, **kw):
        base = {"title": "SQLi", "category": "SQL Injection",
                "severity": "high", "file": "db.py", "line": 2,
                "evidence": "return conn.execute(q)", "explanation": "x"}
        base.update(kw)
        return auditor.normalize_finding(base)

    def test_confirmed(self):
        result = auditor.verify(self.finding(), self.bundle)
        self.assertEqual(result["status"], "confirmed")

    def test_missing_file_is_false_positive(self):
        result = auditor.verify(self.finding(file="nope.py"), self.bundle)
        self.assertEqual(result["status"], "false_positive")

    def test_bad_line_is_false_positive(self):
        result = auditor.verify(self.finding(line=999), self.bundle)
        self.assertEqual(result["status"], "false_positive")

    def test_fabricated_evidence_is_false_positive(self):
        result = auditor.verify(
            self.finding(evidence="os.system(user_input)"), self.bundle)
        self.assertEqual(result["status"], "false_positive")

    def test_no_evidence_is_unverifiable(self):
        result = auditor.verify(self.finding(evidence=""), self.bundle)
        self.assertEqual(result["status"], "unverifiable")


if __name__ == "__main__":
    unittest.main()
