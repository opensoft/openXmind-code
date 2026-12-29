from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import openxmind
from openxmind import assess, decide
from openxmind.__main__ import example

DATA = Path(openxmind.__file__).parent / "data"


class TrackingTests(unittest.TestCase):
    def test_tracking_corpus(self):
        suite = json.loads((DATA / "tracking-vectors.json").read_bytes())
        table = json.loads((DATA / "tracking.json").read_bytes())
        self.assertEqual(len(suite["cases"]), 35)
        for case in suite["cases"]:
            with self.subTest(case=case["id"]):
                fields = suite["base"] | case["patch"]
                request = example()["tracking"]
                request["state"] = {k: v for k, v in fields.items() if k not in table["policy"]}
                request["policy"] = {k: fields[k] for k in table["policy"]}
                if case["expected"] is None:
                    with self.assertRaises(ValueError):
                        decide(request)
                    continue
                decision = decide(request)
                self.assertEqual(decision["decision"] + ":" + decision["reason"], case["expected"])
                self.assertEqual(decision["effects"], 0)
                wait = decision["decision"] in {"poll", "retry"}
                self.assertEqual(decision["delay"], fields["delay"] if wait else 0)
                node = "access"
                for step in decision["trace"]:
                    self.assertEqual(step["node"], node)
                    row = table["nodes"][node]
                    self.assertEqual(step["field"], row[0])
                    node = row[3 if step["held"] else 4]
                self.assertEqual(node, case["expected"])

    def test_access_before_retry(self):
        request = example()["tracking"]
        request["state"].update(authorized=False, status="lost-ack")
        result = decide(request)
        self.assertEqual(result["decision"], "refuse")
        self.assertEqual(result["reason"], "unauthorized")
        self.assertEqual(result["trace"], [dict(node="access", field="authorized", held=False)])

    def test_tracking_selection(self):
        request = example()["tracking"]
        for change in [dict(table="worker"), dict(table=[]), dict(edition=True),
                       dict(digest="0" * 64), dict(policy={}), dict(decision="retry"),
                       dict(state=request["state"] | {"attempt": False})]:
            with self.assertRaises(ValueError):
                decide(request | change)

    def test_table_integrity(self):
        request = example()["tracking"]
        with patch.object(Path, "read_bytes", return_value=b"{}"):
            with self.assertRaises(RuntimeError):
                decide(request)

    def test_provenance(self):
        root = Path(__file__).resolve().parents[1]
        metadata = json.loads((root / "provenance.json").read_bytes())
        for entry in metadata["files"]:
            if entry["mode"] == "exact":
                raw = (root / entry["destination"]).read_bytes()
                self.assertEqual(sha256(raw).hexdigest(), entry["sha256"])
                if entry["destination"].endswith(".json"):
                    self.assertEqual((DATA / Path(entry["destination"]).name).read_bytes(), raw)

    def test_wire_limit_and_duplicate_valid_section(self):
        section = json.dumps(example()["review"]).encode()
        member = b'"review":' + section
        single = b"{" + member + b"}"
        padded = single.ljust(1048576, b" ")
        self.assertEqual(assess(padded)["review"]["required_seats"], ["owner", "api"])
        for invalid in (padded + b" ", b"{" + member + b"," + member + b"}"):
            with self.assertRaises(ValueError):
                assess(invalid)

    def test_invalid_unicode_is_not_echoed(self):
        for key in ("facts", "patterns"):
            review = example()["review"]
            bad = ["marker/\ud800"]
            if key == "facts":
                review["facts"]["pr_facts"]["changed_paths"] = bad
            else:
                review["conditions"][0]["parameters"]["protected_paths"] = bad
            raw = json.dumps({"review": review}).encode()
            for function, value in [(assess, raw), (openxmind.plan, review)]:
                with self.assertRaises(ValueError) as refused:
                    function(value)
                self.assertNotIn("marker", repr(refused.exception))
                self.assertNotIn("marker", repr(refused.exception.args))

    def test_strict_input(self):
        for raw in [b"", b"null", b"[]", b"{}", b"\xff", b'{"review":{},"review":{}}',
                    b"[" * 2000, b" " * 1048577, b'{"tracking":-0}', b'{"review":1.2}',
                    b'{"execute":true}', b'{"approval":true}', b'{"tracking":NaN}']:
            with self.assertRaises(ValueError):
                assess(raw)

    def test_cli_delivers_only_complete_results(self):
        def run(*args, raw=b""):
            return subprocess.run([sys.executable, "-I", "-B", "-m", "openxmind", *args],
                                  capture_output=True, input=raw, check=False, timeout=10)

        sample = run("--sample-input")
        self.assertEqual(sample.returncode, 0)
        result = run(raw=sample.stdout)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), assess(sample.stdout))
        invalid = example() | {"tracking": {"bad": "sensitive"}}
        error = run(raw=json.dumps(invalid).encode())
        self.assertEqual(error.returncode, 2)
        self.assertEqual(error.stdout, b"")
        self.assertEqual(error.stderr, b'{"error":"invalid request"}\n')
