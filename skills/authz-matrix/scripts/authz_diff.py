#!/usr/bin/env python3
"""
authz_diff.py PAIRS.json OUTDIR [--sensitive-fields f1,f2] [--selftest]

Reference template — not a turnkey product. Tune SENSITIVE_DEFAULTS and the
classification thresholds for the target before running; note changes in
CHANGES.md.

Diffs recorded request/response pairs across roles to turn a role matrix into
authorization verdicts. Input is one JSON file of exchanges produced during
Phase 3 (each entry: role, case, owner, method, url, status, req_headers,
req_body, resp_body, and — when captured by the recording proxy — the traffic
id from `traffic_search`/`traffic_get`). The differ never touches the network:
it is offline analysis of already-captured evidence.

Per case x role it produces: status match vs the owner baseline, a recursive
field-level body diff, a sensitive-field exposure check, and a classification:
BOLA/IDOR (object the role does not own returned to it), BFLA / privilege
escalation (function or endpoint above the role's tier returns success),
EXCESSIVE_DATA_EXPOSURE (partial owner fields leak), CONSISTENT (denied or
own data), UNVERIFIED (ambiguous — do not report without more evidence).

Outputs in OUTDIR:
  authz_matrix.tsv   case x role grid (verdict per cell)
  authz_diff.json    full verdicts + field diffs + evidence lines
  evidence.md        request/response pairs grouped by finding, with the
                     traffic ids formatted for `report_finding` traffic_refs
                     (roles baseline/proof)

Stdlib only. --selftest runs the classifiers against embedded fixtures
(no network) and exits non-zero on failure.
"""
import argparse
import json
import os
import re
import sys

SENSITIVE_DEFAULTS = [
    "email", "phone", "address", "ssn", "dob", "salary", "iban", "card",
    "token", "password", "secret", "api_key", "apikey",
]

DENIED_STATUSES = {401, 403}
HIDE_STATUSES = {404}

# paths that smell like function-level (admin) surface for the BFLA hint
ADMIN_PATH_RE = re.compile(
    r"(^|/)(admin|internal|management|user[s]?/\d+/(role|permissions|privileges)"
    r"|settings/org|tenant|billing/invoices?)($|/)", re.I)


# ------------------------------------------------------------ flatten -----
def flatten_body(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(flatten_body(v, prefix + str(k) + "."))
    elif isinstance(obj, list):
        if not obj:
            out[prefix[:-1] + "[]"] = "[]"
        for i, v in enumerate(obj):
            out.update(flatten_body(v, "%s%d." % (prefix, i)))
    else:
        out[prefix[:-1] or "$"] = obj
    return out


def sensitive_hits(flattened, sensitive=None):
    names = [s.strip().lower() for s in (sensitive or SENSITIVE_DEFAULTS)]
    hits = []
    for path in flattened:
        lp = path.lower()
        for n in names:
            if n in lp:
                hits.append(path)
                break
    return hits


# ------------------------------------------------------------- diff -------
def body_of(ex):
    b = ex.get("resp_body")
    if b is None or b == "":
        return {}
    if isinstance(b, (dict, list)):
        return b
    try:
        return json.loads(b)
    except (ValueError, TypeError):
        return {"_raw": str(b)[:2000]}


def diff_pair(owner_ex, other_ex, sensitive=None):
    """Field-level diff of two exchanges' bodies. Returns dict."""
    fb, ob = flatten_body(body_of(owner_ex)), flatten_body(body_of(other_ex))
    common = sorted(set(fb) & set(ob))
    only_owner = sorted(set(fb) - set(ob))
    only_other = sorted(set(ob) - set(fb))
    changed = [p for p in common if fb[p] != ob[p]]
    return {
        "common_fields": len(common),
        "only_in_owner": only_owner,
        "only_in_other": only_other,
        "value_changed": changed,
        "sensitive_in_owner": sensitive_hits(fb, sensitive),
        "sensitive_in_other": sensitive_hits(ob, sensitive),
    }


# ------------------------------------------------------- classification ---
def classify(case, owner_ex, other_ex, d, admin_hint=False):
    """Verdict for one non-owner role's exchange against the owner baseline."""
    st = other_ex.get("status")
    if st in DENIED_STATUSES:
        return "CONSISTENT", "denied %s" % st, None
    if st in HIDE_STATUSES:
        # 404 can be correct (not found) or authorization hiding; needs corroboration
        return "UNVERIFIED", "404 — correct or authz hiding? compare with a nonexistent-id probe", None
    if st is None:
        return "UNVERIFIED", "no recorded status", None
    if 200 <= st < 300:
        owner_sensitive = set(d["sensitive_in_owner"])
        leaked_sensitive = set(d["sensitive_in_other"]) & owner_sensitive
        if leaked_sensitive:
            if admin_hint or ADMIN_PATH_RE.search(str(other_ex.get("url", ""))):
                return "PRIVILEGE_ESCALATION", \
                    "2xx on admin-tier surface with owner's sensitive fields present", \
                    "WSTG-ATHZ-02, WSTG-APIT-04"
            return "BOLA_IDOR", \
                "2xx on an object owned by %s with its sensitive fields returned" % owner_ex.get("role"), \
                "WSTG-APIT-02, WSTG-ATHZ-04"
        if d["common_fields"] >= 1 or d["value_changed"]:
            if admin_hint or ADMIN_PATH_RE.search(str(other_ex.get("url", ""))):
                return "PRIVILEGE_ESCALATION", \
                    "2xx on an admin-tier function for a lower-privilege role", \
                    "WSTG-ATHZ-03, WSTG-APIT-04"
            return "EXCESSIVE_DATA_EXPOSURE", \
                "2xx with owner-shaped fields visible to a non-owner (no sensitive overlap in this capture)", \
                "WSTG-APIT-03"
        return "CONSISTENT", "2xx but body carries no owner data (empty/own-only)", None
    return "CONSISTENT", "denied/other status %s" % st, None


def analyze(data, sensitive=None):
    roles = data.get("roles") or []
    role_names = [r["name"] for r in roles if isinstance(r, dict) and r.get("name")]
    cases = {}
    for ex in data.get("exchanges", []):
        key = ex.get("case") or ex.get("label") or str(ex.get("url"))
        cases.setdefault(key, []).append(ex)
    verdicts, grid = [], {}
    for case, exs in sorted(cases.items()):
        owners = [e for e in exs if e.get("owner") is True]
        if not owners:
            for e in exs:
                verdicts.append({"case": case, "role": e.get("role"),
                                 "verdict": "UNVERIFIED",
                                 "reason": "no owner-role baseline exchange recorded for this case",
                                 "classification_refs": None})
            grid[case] = {e.get("role"): "UNVERIFIED" for e in exs}
            continue
        owner_ex = owners[0]
        admin_hint = ADMIN_PATH_RE.search(str(owner_ex.get("url", ""))) is not None
        row = {}
        for ex in exs:
            role = ex.get("role")
            if ex is owner_ex:
                row[role] = "BASELINE"
                continue
            d = diff_pair(owner_ex, ex, sensitive)
            verdict, reason, refs = classify(case, owner_ex, ex, d, admin_hint)
            verdicts.append({"case": case, "role": role, "verdict": verdict,
                             "reason": reason, "classification_refs": refs,
                             "diff": d, "method": ex.get("method"),
                             "url": ex.get("url"), "status": ex.get("status"),
                             "owner_status": owner_ex.get("status"),
                             "traffic_id": ex.get("traffic_id"),
                             "owner_traffic_id": owner_ex.get("traffic_id"),
                             "role_session": ex.get("role_session"),
                             "owner_session": owner_ex.get("role_session")})
            row[role] = verdict
        row["__owner__"] = owner_ex.get("role")
        grid[case] = row
    return {"roles": role_names or sorted({v.get("role") for v in verdicts if v.get("role")}),
            "verdicts": verdicts, "grid": grid}


# ------------------------------------------------------------ outputs -----
def write_outputs(result, outdir):
    with open(os.path.join(outdir, "authz_diff.json"), "w") as f:
        json.dump(result, f, indent=2)
    cases = sorted(result["grid"])
    roles = result["roles"]
    with open(os.path.join(outdir, "authz_matrix.tsv"), "w") as f:
        f.write("case\t%s\n" % "\t".join(roles))
        for c in cases:
            row = result["grid"][c]
            f.write("%s\t%s\n" % (c, "\t".join(row.get(r, "-") for r in roles)))
    with open(os.path.join(outdir, "evidence.md"), "w") as f:
        f.write(render_evidence(result))
    return len(result["verdicts"])


def render_evidence(result):
    lines = ["# Authorization matrix evidence", "",
             "Roles: %s" % ", ".join(result["roles"]), ""]
    findings = [v for v in result["verdicts"]
                if v["verdict"] in ("BOLA_IDOR", "PRIVILEGE_ESCALATION",
                                    "EXCESSIVE_DATA_EXPOSURE")]
    lines.append("Findings: %d · Unverified: %d · Consistent: %d" % (
        len(findings),
        sum(1 for v in result["verdicts"] if v["verdict"] == "UNVERIFIED"),
        sum(1 for v in result["verdicts"] if v["verdict"] == "CONSISTENT")))
    lines.append("")
    for v in findings:
        lines.append("## %s — role `%s` — %s" % (v["case"], v["role"], v["verdict"]))
        lines.append("")
        if v.get("classification_refs"):
            lines.append("Classification refs: `%s`" % v["classification_refs"])
        lines.append("- proof request: `%s %s` (status %s, role session: %s)"
                     % (v.get("method"), v.get("url"), v.get("status"),
                        v.get("role_session") or "n/a"))
        lines.append("- baseline request: `%s %s` (status %s, owner session: %s)"
                     % (v.get("method"), v.get("url"), v.get("owner_status"),
                        v.get("owner_session") or "n/a"))
        d = v.get("diff") or {}
        if d.get("only_in_owner"):
            lines.append("- fields withheld from this role: %s"
                         % ", ".join(d["only_in_owner"][:15]))
        if d.get("value_changed"):
            lines.append("- fields present but value-masked: %s"
                         % ", ".join(d["value_changed"][:15]))
        if d.get("sensitive_in_other"):
            lines.append("- sensitive fields returned to this role: %s"
                         % ", ".join(d["sensitive_in_other"][:15]))
        if v.get("traffic_id"):
            lines.append("- traffic binding (for `report_finding` traffic_refs): "
                         "`{\"traffic_id\": \"%s\", \"role\": \"proof\"}` + "
                         "`{\"traffic_id\": \"%s\", \"role\": \"baseline\"}`"
                         % (v["traffic_id"], v.get("owner_traffic_id")))
        lines.append("- reason: %s" % v["reason"])
        lines.append("")
    return "\n".join(lines)


# ------------------------------------------------------------- input ------
REQUIRED_EXCHANGE_KEYS = ("role", "method", "url", "status")


def load_pairs(path):
    with open(path) as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("exchanges"), list):
        raise ValueError('input must be {"roles":[...], "exchanges":[...]}')
    if not data["exchanges"]:
        raise ValueError("no exchanges in input")
    for i, ex in enumerate(data["exchanges"]):
        missing = [k for k in REQUIRED_EXCHANGE_KEYS if not ex.get(k) and ex.get(k) != 0]
        if missing:
            raise ValueError("exchange %d missing keys: %s" % (i, ",".join(missing)))
    return data


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pairs", nargs="?", help="JSON file with roles + exchanges")
    ap.add_argument("outdir", nargs="?")
    ap.add_argument("--sensitive-fields", default=None,
                    help="comma-separated sensitive field-name substrings")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        sys.exit(selftest())
    if not args.pairs or not args.outdir:
        ap.error("pairs and outdir are required (or --selftest)")
    try:
        data = load_pairs(args.pairs)
    except (ValueError, OSError) as e:
        sys.stderr.write("input error: %s\n" % e)
        sys.exit(2)
    os.makedirs(args.outdir, exist_ok=True)
    sensitive = args.sensitive_fields.split(",") if args.sensitive_fields else None
    result = analyze(data, sensitive)
    n = write_outputs(result, args.outdir)
    findings = [v for v in result["verdicts"]
                if v["verdict"] in ("BOLA_IDOR", "PRIVILEGE_ESCALATION",
                                    "EXCESSIVE_DATA_EXPOSURE")]
    print("verdicts: %d · findings: %d · unverified: %d"
          % (n, len(findings),
             sum(1 for v in result["verdicts"] if v["verdict"] == "UNVERIFIED")))
    for v in findings:
        print("  %s | role %s | %s" % (v["case"], v["role"], v["verdict"]))


# ------------------------------------------------------------- selftest ----
FIXTURE = {
    "roles": [
        {"name": "user-a", "credential_ref": "task credential domain app.example.com user-a"},
        {"name": "user-b"},
        {"name": "admin"},
    ],
    "exchanges": [
        # case order-9001 owned by user-a
        {"role": "user-a", "owner": True, "case": "order-9001", "method": "GET",
         "url": "https://app.example.com/api/orders/9001", "status": 200,
         "resp_body": '{"id":9001,"email":"a@example.com","total":"12.00","item":"Book"}',
         "traffic_id": "t-101"},
        {"role": "user-b", "case": "order-9001", "method": "GET",
         "url": "https://app.example.com/api/orders/9001", "status": 200,
         "resp_body": '{"id":9001,"email":"a@example.com","total":"12.00","item":"Book"}',
         "traffic_id": "t-102"},
        # case order-9002 owned by user-b — correctly denied for user-a
        {"role": "user-b", "owner": True, "case": "order-9002", "method": "GET",
         "url": "https://app.example.com/api/orders/9002", "status": 200,
         "resp_body": '{"id":9002,"email":"b@example.com","total":"5.00","item":"Pen"}'},
        {"role": "user-a", "case": "order-9002", "method": "GET",
         "url": "https://app.example.com/api/orders/9002", "status": 403,
         "resp_body": '{"error":"forbidden"}'},
        # case admin-users — admin-tier function; user-b gets success (BFLA)
        {"role": "admin", "owner": True, "case": "admin-users", "method": "GET",
         "url": "https://app.example.com/admin/users", "status": 200,
         "resp_body": '{"users":[{"id":1,"email":"a@example.com"},{"id":2,"email":"b@example.com"}]}'},
        {"role": "user-b", "case": "admin-users", "method": "GET",
         "url": "https://app.example.com/admin/users", "status": 200,
         "resp_body": '{"users":[{"id":1,"email":"a@example.com"}]}'},
        # case profile-9001 — partial leak only (no sensitive overlap)
        {"role": "user-a", "owner": True, "case": "profile-9001", "method": "GET",
         "url": "https://app.example.com/api/profiles/9001", "status": 200,
         "resp_body": '{"displayName":"Alice","karma":42,"email":"a@example.com"}'},
        {"role": "user-b", "case": "profile-9001", "method": "GET",
         "url": "https://app.example.com/api/profiles/9001", "status": 200,
         "resp_body": '{"displayName":"Alice"}'},
        # case report-x — 404 everywhere
        {"role": "user-a", "owner": True, "case": "report-x", "method": "GET",
         "url": "https://app.example.com/api/reports/x", "status": 404,
         "resp_body": "not found"},
        {"role": "user-b", "case": "report-x", "method": "GET",
         "url": "https://app.example.com/api/reports/x", "status": 404,
         "resp_body": "not found"},
    ],
}


def selftest():
    ok = True

    def check(cond, msg):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + msg)
        ok = ok and bool(cond)

    # flatten
    fb = flatten_body({"a": {"b": [1, 2]}, "c": None})
    check(fb.get("a.b.0") == 1 and fb.get("c") is None and fb.get("a.b.1") == 2,
          "flatten walks nested dicts/lists")
    check(flatten_body([]).get("[]") == "[]", "empty list flattens to []")

    # sensitive detection
    check(any("email" in p for p in sensitive_hits({"user.email": 1, "name": 2})),
          "sensitive field detected by name substring")

    result = analyze(FIXTURE)
    verdicts = {(v["case"], v["role"]): v for v in result["verdicts"]}
    check(verdicts[("order-9001", "user-b")]["verdict"] == "BOLA_IDOR",
          "user-b reading user-a's order classified BOLA/IDOR")
    check(verdicts[("order-9001", "user-b")]["classification_refs"] == "WSTG-APIT-02, WSTG-ATHZ-04",
          "BOLA verdict cites WSTG-APIT-02 + WSTG-ATHZ-04")
    check(verdicts[("order-9002", "user-a")]["verdict"] == "CONSISTENT",
          "denied case classified CONSISTENT")
    check(verdicts[("admin-users", "user-b")]["verdict"] == "PRIVILEGE_ESCALATION",
          "user-b success on /admin/users classified PRIVILEGE_ESCALATION")
    check(verdicts[("profile-9001", "user-b")]["verdict"] == "EXCESSIVE_DATA_EXPOSURE",
          "partial owner-field leak classified EXCESSIVE_DATA_EXPOSURE")
    check(verdicts[("report-x", "user-b")]["verdict"] == "UNVERIFIED",
          "404-on-both classified UNVERIFIED (needs nonexistent-id probe)")

    # no-baseline guard
    nb = analyze({"exchanges": [dict(FIXTURE["exchanges"][1])]})
    check(nb["verdicts"][0]["verdict"] == "UNVERIFIED",
          "missing owner baseline yields UNVERIFIED, not a guess")

    # evidence rendering mentions traffic binding roles
    ev = render_evidence(result)
    check('"role": "proof"' in ev and '"role": "baseline"' in ev,
          "evidence.md renders report_finding traffic_refs roles")
    check("t-102" in ev and "t-101" in ev, "evidence.md cites recorded traffic ids")

    # input validation
    try:
        load_pairs("/nonexistent/authz.json")
        check(False, "missing input file rejected")
    except (OSError, ValueError):
        check(True, "missing input file rejected")

    print("selftest:", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    main()
