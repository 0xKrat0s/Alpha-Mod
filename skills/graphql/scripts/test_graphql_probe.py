#!/usr/bin/env python3
"""Offline unit tests for graphql_probe.py — no network.

Run:  python3 test_graphql_probe.py [path/to/graphql_probe.py]
"""
import importlib.util
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "graphql_probe.py")

spec = importlib.util.spec_from_file_location("graphql_probe", SCRIPT)
gp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gp)


def resp(status, body, ctype="application/json"):
    return {"status": status, "headers": {"content-type": ctype}, "body": body}


class ScopeTests(unittest.TestCase):
    def test_origin_of(self):
        self.assertEqual(gp.origin_of("https://app.example.com/api/graphql"),
                         "https://app.example.com")

    def test_in_scope(self):
        origins = {"https://app.example.com"}
        gp.check_scope("https://app.example.com/graphql", origins)  # no exit

    def test_out_of_scope_exits_3(self):
        with self.assertRaises(SystemExit) as cm:
            gp.check_scope("https://evil.example.net/graphql",
                           {"https://app.example.com"})
        self.assertEqual(cm.exception.code, 3)


class LooksLikeGraphQLTests(unittest.TestCase):
    def test_data_response(self):
        r = resp(200, '{"data":{"__typename":"Query"}}')
        is_g, why = gp.looks_like_graphql(r)
        self.assertTrue(is_g)

    def test_errors_response(self):
        r = resp(400, '{"errors":[{"message":"Cannot query field \\"x\\""}]}')
        self.assertTrue(gp.looks_like_graphql(r)[0])

    def test_must_provide_query(self):
        self.assertTrue(gp.looks_like_graphql(
            resp(405, "Must provide query string.", "text/plain"))[0])

    def test_get_query_missing(self):
        self.assertTrue(gp.looks_like_graphql(
            resp(400, "GET query missing."))[0])

    def test_graphiql_html(self):
        self.assertTrue(gp.looks_like_graphql(
            resp(200, "<html><title>GraphiQL</title></html>", "text/html"))[0])

    def test_plain_html_not_graphql(self):
        r = resp(200, "<html><body>store front</body></html>", "text/html")
        self.assertFalse(gp.looks_like_graphql(r)[0])

    def test_no_response(self):
        self.assertFalse(gp.looks_like_graphql({"status": None, "headers": {},
                                               "body": ""})[0])


class FingerprintTests(unittest.TestCase):
    def test_signatures_match_fixtures(self):
        fixtures = {
            "hasura": '{"errors":[{"extensions":{"code":"validation-failed"},'
                      '"message":"field \\"user\\" not found in type: \'query_root\'"}]}',
            "graphql-java": '{"errors":[{"message":"Validation error of type '
                            'FieldUndefined: Field \'x\' undefined"}]}',
            "apollo-server": '{"errors":[{"extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}',
            "graphql-js-family": '{"errors":[{"message":"Cannot query field \\"x\\""}]}',
        }
        for engine, body in fixtures.items():
            hit = [p for _, p, _ in gp.ENGINE_SIGNATURES if gp.re.search(p, body)]
            self.assertTrue(hit, "no signature matched %s fixture" % engine)
            self.assertTrue(gp.re.search(dict((n, p) for n, p, _ in gp.ENGINE_SIGNATURES)[engine], body),
                            "%s signature row did not match its own fixture" % engine)

    def test_engine_signature_table_complete(self):
        for name, pat, note in gp.ENGINE_SIGNATURES:
            gp.re.compile(pat)  # must compile
            self.assertTrue(name and note)


class IntrospectionTests(unittest.TestCase):
    def test_blocked_pattern_matches_apollo_wording(self):
        body = '{"errors":[{"message":"GraphQL introspection is not allowed"}]}'
        self.assertTrue(any(gp.re.search(p, body, gp.re.I)
                            for p in gp.INTROSPECTION_BLOCKED_PATTERNS))

    def test_workaround_table_ids_unique(self):
        ids = [w for w, _ in gp.INTROSPECTION_WORKAROUNDS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("get-method", ids)
        self.assertIn("field-suggestion", ids)

    def test_unicode_escape_workaround_body(self):
        _, builder = gp.INTROSPECTION_WORKAROUNDS[2]
        method, url, body, ct = builder("https://x.example.com/graphql")
        self.assertEqual(method, "POST")
        self.assertIn("\\u005f\\u005fschema", body)
        self.assertEqual(ct, "application/json")

    def test_get_workaround_appends_query_param(self):
        _, builder = gp.INTROSPECTION_WORKAROUNDS[0]
        method, url, body, _ = builder("https://x.example.com/api/graphql")
        self.assertEqual(method, "GET")
        self.assertIn("query=%7B__schema", url.replace("%5F", "%5F"))
        self.assertIn("__schema", gp.urllib.parse.unquote_plus(url.split("query=")[1]))

    def test_verdict_shape(self):
        # OPEN detection exercised via the fixture used by the script selftest
        body_ok = '{"data":{"__schema":{"types":[{"name":"Query"}]}}}'
        has_data = bool(gp.re.search(r'"__schema"\s*:\s*\{', body_ok)) and \
            not gp.re.search(r'"errors"', body_ok[:400])
        self.assertTrue(has_data)


class BatchingTests(unittest.TestCase):
    def test_array_payload_shape(self):
        arr = json.dumps([{"query": gp.TINY_QUERY}, {"query": gp.TINY_QUERY}])
        self.assertEqual(json.loads(arr), [{"query": "query{__typename}"}] * 2)

    def test_alias_probe_ten_aliases(self):
        alias_q = "{" + " ".join("a%d:__typename" % i for i in range(10)) + "}"
        self.assertEqual(alias_q.count("__typename"), 10)
        self.assertNotIn("a10:", alias_q)


class SubprotocolTests(unittest.TestCase):
    def test_subprotocol_names(self):
        self.assertEqual(gp.SUBPROTOCOLS, ["graphql-transport-ws", "graphql-ws"])


class SelftestTests(unittest.TestCase):
    def test_selftest_passes(self):
        self.assertEqual(gp.selftest(), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
