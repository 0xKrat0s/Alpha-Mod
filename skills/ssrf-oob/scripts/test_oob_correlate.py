#!/usr/bin/env python3
"""Offline unittest suite for oob_correlate.py (ssrf-oob skill).

Run:  python3 -m unittest test_oob_correlate.py -v
"""

import json
import pathlib
import tempfile
import unittest

import oob_correlate as oc


class UnitTests(unittest.TestCase):
    def test_split_payload(self):
        self.assertEqual(oc.split_payload("t01-basic.oast.pro"),
                         ("t01-basic", "oast.pro"))
        self.assertEqual(oc.split_payload("no-dots"), ("", ""))
        self.assertEqual(oc.split_payload(""), ("", ""))

    def test_classify_line(self):
        self.assertEqual(oc.classify_line('{"protocol": "dns"}'), "dns")
        self.assertEqual(oc.classify_line('{"protocol":"http"}'), "http")
        self.assertEqual(oc.classify_line('{"x": 1}'), "other")

    def test_verdict_constants(self):
        self.assertEqual(oc.CONFIRMED, "CONFIRMED")
        self.assertEqual(oc.CHECK, "CHECK")
        self.assertEqual(oc.INCONCLUSIVE, "INCONCLUSIVE")


class EndToEndTests(unittest.TestCase):
    def _run(self, interaction_lines, tests_body):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            inter = tmp / "interactions.json"
            inter.write_text("\n".join(interaction_lines) + "\n", encoding="utf-8")
            tests = tmp / "tests.tsv"
            tests.write_text(tests_body, encoding="utf-8")
            return oc.correlate(str(inter), str(tests))

    def test_confirmed_dns_and_http(self):
        meta = self._run(
            [
                json.dumps({"protocol": "dns", "full-id": "t01-basic.oast.pro"}),
                json.dumps({"protocol": "http", "full-id": "t02-redirect.oast.pro"}),
            ],
            "test_id\tpayload\tnote\n"
            "t01-basic\tt01-basic.oast.pro\tbaseline\n"
            "t02-redirect\tt02-redirect.oast.pro\tredirects\n",
        )
        by_id = {t["test_id"]: t for t in meta["tests"]}
        self.assertEqual(by_id["t01-basic"]["verdict"], oc.CONFIRMED)
        self.assertEqual(by_id["t02-redirect"]["protocols"], ["http"])

    def test_silent_test_is_check_when_domain_noise_exists(self):
        meta = self._run(
            [json.dumps({"protocol": "dns", "full-id": "other.oast.pro"})],
            "t-a\tt-a.oast.pro\tnote\n",
        )
        self.assertEqual(meta["tests"][0]["verdict"], oc.CHECK)
        self.assertEqual(meta["domain_only_interactions"], 1)

    def test_all_silent_is_inconclusive(self):
        meta = self._run([], "t-a\tt-a.oast.pro\tnote\n")
        self.assertEqual(meta["tests"][0]["verdict"], oc.INCONCLUSIVE)

    def test_malformed_lines_are_skipped(self):
        meta = self._run(
            ["not json", json.dumps([1, 2]), json.dumps({"protocol": "dns",
                                                          "full-id": "t9.oast.pro"})],
            "t9\tt9.oast.pro\tnote\n",
        )
        self.assertEqual(meta["interaction_lines"], 1)
        self.assertEqual(meta["tests"][0]["verdict"], oc.CONFIRMED)

    def test_empty_tests_file_fails_clean(self):
        with tempfile.TemporaryDirectory() as td:
            inter = pathlib.Path(td) / "i.json"
            inter.write_text("", encoding="utf-8")
            tests = pathlib.Path(td) / "t.tsv"
            tests.write_text("test_id\tpayload\tnote\n", encoding="utf-8")
            self.assertIsNone(oc.correlate(str(inter), str(tests)))


class CliTests(unittest.TestCase):
    def test_selftest_entry_point(self):
        self.assertEqual(oc.selftest(), 0)

    def test_write_out_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "correlations.json"
            meta = {"interaction_lines": 1, "domain_only_interactions": 0,
                    "tests": [{"test_id": "t", "payload": "t.oast.pro",
                               "note": "", "verdict": oc.INCONCLUSIVE,
                               "protocols": [], "interactions": []}]}
            oc.write_out(meta, str(out))
            loaded = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(loaded["tests"][0]["verdict"], oc.INCONCLUSIVE)


if __name__ == "__main__":
    unittest.main()
