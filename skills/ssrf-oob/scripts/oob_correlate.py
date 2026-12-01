#!/usr/bin/env python3
"""oob_correlate.py — match interactsh-client interaction logs back to per-test SSRF payloads.

Phase 4 of the ssrf-oob skill: each test sends a payload URL whose subdomain
embeds a unique test id (t01-basic.<correlation-domain>). This script reads the
interactsh-client JSON-lines interaction log (-o interactions.json -json) and a
tests.tsv mapping (test_id · payload · note), and emits correlations.json with a
per-test verdict:

  CONFIRMED    interaction(s) matched the exact test subdomain
  CHECK        correlation-domain traffic seen, but no exact test-id match
  INCONCLUSIVE no callback after the test window (ruling stays with the analyst)

The parser is schema-tolerant on purpose: interactsh-client's JSON key set has
changed between releases, so every JSON object line is matched as text against
the test tokens instead of relying on specific field names. Anything that is
not a JSON object is skipped with a warning line on stderr.

Usage:
  python3 oob_correlate.py interactions.json tests.tsv --out correlations.json

Offline self-test (no network, no fixtures on disk):
  python3 oob_correlate.py --selftest
"""

import argparse
import json
import pathlib
import sys

CONFIRMED = "CONFIRMED"
CHECK = "CHECK"
INCONCLUSIVE = "INCONCLUSIVE"

# Domain part after the per-test label is the correlation domain; matching the
# bare domain without a test id is what CHECK rows are made of.
def split_payload(payload):
    """Return (test_label, rest) where payload = '<label>.<rest>' (first label)."""
    parts = payload.strip().lower().split(".")
    if len(parts) < 2:
        return "", ""
    return parts[0], ".".join(parts[1:])


def classify_line(line):
    """Best-effort interaction classification from a raw log line.

    Returns one of dns / http / smtp / other. Uses the 'protocol'-style key
    when present, else sniffs the line text.
    """
    lower = line.lower()
    for proto in ("dns", "http", "smtp"):
        if f'"protocol": "{proto}"' in lower or f'"protocol":"{proto}"' in lower:
            return proto
    if '"dns"' in lower or '"dns,"' in lower:
        return "dns"
    if '"http"' in lower or '"http,"' in lower:
        return "http"
    if '"smtp"' in lower or '"smtp,"' in lower:
        return "smtp"
    return "other"


def correlate(interactions_path, tests_path):
    tests = []
    with open(tests_path, encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            raw = raw.rstrip("\n")
            if not raw or raw.startswith("#") or raw.startswith("test_id\t"):
                continue
            cols = raw.split("\t")
            if len(cols) < 2:
                print(f"warning: tests.tsv line {lineno}: expected 2+ tab columns",
                      file=sys.stderr)
                continue
            test_id, payload = cols[0], cols[1]
            label, domain = split_payload(payload)
            tests.append({
                "test_id": test_id,
                "payload": payload,
                "note": cols[2] if len(cols) > 2 else "",
                "label": label,
                "domain": domain,
                "interactions": [],
            })
    if not tests:
        print("error: no usable rows in tests.tsv", file=sys.stderr)
        return None

    seen_lines = 0
    domain_only_hits = 0
    with open(interactions_path, encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                obj = json.loads(raw)
                if not isinstance(obj, dict):
                    print(f"warning: line {lineno}: not a JSON object, skipped",
                          file=sys.stderr)
                    continue
            except json.JSONDecodeError:
                print(f"warning: line {lineno}: not JSON, skipped", file=sys.stderr)
                continue
            seen_lines += 1
            text = json.dumps(obj, ensure_ascii=False).lower()
            proto = classify_line(text)
            matched = False
            for t in tests:
                if t["label"] and t["label"] in text:
                    t["interactions"].append({"protocol": proto, "line": obj})
                    matched = True
            if not matched and any(t["domain"] and t["domain"] in text for t in tests):
                domain_only_hits += 1

    out = []
    for t in tests:
        if t["interactions"]:
            verdict = CONFIRMED
            protos = sorted({i["protocol"] for i in t["interactions"]})
        else:
            verdict = CHECK if domain_only_hits else INCONCLUSIVE
            protos = []
        out.append({
            "test_id": t["test_id"],
            "payload": t["payload"],
            "note": t["note"],
            "verdict": verdict,
            "protocols": protos,
            "interactions": [i["line"] for i in t["interactions"]],
        })
    meta = {
        "interaction_lines": seen_lines,
        "domain_only_interactions": domain_only_hits,
        "tests": out,
    }
    return meta


def write_out(meta, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)
        fh.write("\n")


def selftest():
    """Offline end-to-end run against fixture data in a temp dir."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        interactions = tmp / "interactions.json"
        lines = [
            json.dumps({"protocol": "dns", "full-id": "t01-basic.oast.pro",
                        "unique-id": "t01-basic", "remote-address": "203.0.113.7"}),
            json.dumps({"protocol": "http", "full-id": "t02-import-redirect.oast.pro",
                        "unique-id": "t02-import-redirect",
                        "raw-request": "GET /t02 HTTP/1.1"}),
            json.dumps({"protocol": "dns", "full-id": "unrelated.oast.pro",
                        "unique-id": "unrelated"}),
            "not json at all",
            json.dumps(["not", "an", "object"]),
        ]
        interactions.write_text("\n".join(lines) + "\n", encoding="utf-8")

        tests = tmp / "tests.tsv"
        tests.write_text(
            "test_id\tpayload\tnote\n"
            "t01-basic\tt01-basic.oast.pro\tbaseline fetch\n"
            "t02-import-redirect\tt02-import-redirect.oast.pro\tredirect chain\n"
            "t03-silent\tt03-silent.oast.pro\texpected no callback\n",
            encoding="utf-8")

        meta = correlate(str(interactions), str(tests))
        assert meta is not None, "correlate returned None"
        assert meta["interaction_lines"] == 3, meta["interaction_lines"]
        assert meta["domain_only_interactions"] == 1
        by_id = {t["test_id"]: t for t in meta["tests"]}
        assert by_id["t01-basic"]["verdict"] == CONFIRMED, by_id["t01-basic"]
        assert by_id["t01-basic"]["protocols"] == ["dns"]
        assert by_id["t02-import-redirect"]["verdict"] == CONFIRMED
        assert by_id["t02-import-redirect"]["protocols"] == ["http"]
        assert by_id["t03-silent"]["verdict"] == CHECK, by_id["t03-silent"]

        out = tmp / "correlations.json"
        write_out(meta, str(out))
        loaded = json.loads(out.read_text(encoding="utf-8"))
        assert len(loaded["tests"]) == 3

        # unit-ish checks
        assert split_payload("t01-basic.oast.pro") == ("t01-basic", "oast.pro")
        assert split_payload("no-dots") == ("", "")
        assert classify_line('{"protocol": "dns"}') == "dns"
        assert classify_line('{"foo": "bar"}') == "other"
    print("selftest: all assertions passed")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("interactions", nargs="?", help="interactsh-client JSON-lines log")
    ap.add_argument("tests", nargs="?", help="tests.tsv (test_id · payload · note)")
    ap.add_argument("--out", default="correlations.json", help="output JSON path")
    ap.add_argument("--selftest", action="store_true", help="run offline self-test")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()
    if not args.interactions or not args.tests:
        ap.error("interactions log and tests.tsv are required (or use --selftest)")

    meta = correlate(args.interactions, args.tests)
    if meta is None:
        return 2
    write_out(meta, args.out)
    counts = {}
    for t in meta["tests"]:
        counts[t["verdict"]] = counts.get(t["verdict"], 0) + 1
    print(f"tests: {len(meta['tests'])}  "
          f"interaction lines: {meta['interaction_lines']}  "
          f"verdicts: {counts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
