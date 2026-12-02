#!/usr/bin/env python3
"""Build the extended OPERATOR-LOCAL deep intel pack (knowledge/data/deep_intel.json).

This is the private companion to hexbrain_convert.py: where the public pack
keeps a capped, head-clipped slice, the deep pack carries the full material.
It is NOT committed and NOT embedded by default — the deploy-time loader patch
(see deploy_v3.sh) embeds it alongside data/hexbrain.json.

Sources:

- ``HB-<id>`` (reports): ALL disclosed HexBrain reports (15k+, not the 400 cap),
  description = summary + full write-up body (body capped at MAX_BODY_CHARS,
  HTML stripped). Tags: weakness class, program, severity, plus the bypass
  library's protection tags (report_tags: waf, csp, 2fa, rate limit, ...) and
  CVE exploitation bands.
- ``HB-P<sid>`` (passages): the bypass-library passages (``sections`` table,
  built by HexBrain's ``ingest:index``) — headed, payload-bearing snippets of
  report write-ups. Capped at MAX_PASSAGE_ENTRIES, bypass-tagged reports and
  headed passages first.
- ``HB-T<tid>`` (bypass library payloads): the ``techniques`` table —
  PayloadsAllTheThings passages with class ids (SQLI/XSS/SSRF/...), the same
  passages HexBrain's hexbrain_find_payloads tool serves.
- ``PS-<slug>`` (PortSwigger research): every article in
  portswigger.net/sitemap.xml under /research/, condensed to the technique
  facts (head of the article + payload/step-bearing lines), never the full
  verbatim prose.
- ``BBW-<class>-<aspect>`` (bugbounty.wiki): the /lessons/<class>/<aspect>
  pages (bypass, root_cause, fix, ...), condensed to the numbered technique
  statements the page serves.

Incremental: a state file (scripts/knowledge/cache/deep_intel/state.json)
records the highest report id seen and the db ``meta.data_at`` watermark;
a re-run only converts newer reports and refetches web pages whose caches
aged out. Article/passage caches are per-id, so an interrupted run resumes.

Bounds: MAX_TOTAL_ENTRIES (20k) and the size budget are enforced by capping
passages first, then the web sources. The db is opened read-only; the script
skips cleanly (exit 0) when the db is missing or empty.

License posture: operator-local, private. Report text (c) the original
reporters and HackerOne; PortSwigger and bugbounty.wiki content is condensed
technique extraction for internal research use, not redistribution.

Usage:
    python3 scripts/knowledge/deep_intel.py [--db PATH] [--refresh] [--offline]
Env:
    ARTEX_HEXDB_PATH  default db location
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import html as html_mod
import json
import os
import re
import sqlite3
import sys
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ingest_intel  # noqa: E402  (shared clip/fetch/write_json/update_manifest)

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "knowledge" / "data"
STATE = ROOT / "scripts" / "knowledge" / "cache" / "deep_intel" / "state.json"

DEFAULT_DB = Path.home() / "tmp" / "Forked-tmp" / "hexbrainai.com" / "data" / "hexbrain.db"

# ---- bounds (pack target: <= 40 MB, <= 20k entries) ----
MAX_BODY_CHARS = 20_000
MAX_PASSAGE_CHARS = 4_000
MAX_TECHNIQUE_CHARS = 6_000
MAX_WEB_DESCRIPTION = 4_500
MAX_PASSAGE_ENTRIES = 2_800
MAX_PS_ENTRIES = 200
MAX_BBW_ENTRIES = 450
MAX_TOTAL_ENTRIES = 20_000

PS_SITEMAP_URL = "https://portswigger.net/sitemap.xml"
PS_BASE = "https://portswigger.net"
BBW_BASE = "https://bugbounty.wiki"
BBW_LESSONS = BBW_BASE + "/lessons"
# aspects under /lessons/<class|technique>/<...> that carry the technique facts
BBW_ASPECTS = ("bypass", "root_cause", "fix", "evolution", "try", "where", "tip")
WEB_TTL_HOURS = 24 * 30  # slow-moving research; caches keep re-runs cheap

UA = "alpha-mod-deep-intel/1 (operator-local knowledge ingest)"

META = {
    "title": "Deep bug-bounty intel pack (local HexBrain db + PortSwigger/bugbounty.wiki technique extracts)",
    "license": "operator-local, PRIVATE; report text (c) the original reporters and HackerOne; "
               "PortSwigger/bugbounty.wiki content condensed to technique facts, internal use only",
    "license_url": "https://github.com/hackerspider1/hexbrainai.com",
    "source_url": "https://portswigger.net/research",
}


# --------------------------------------------------------------------- helpers

def open_db(path: Path) -> sqlite3.Connection:
    uri = "file:" + urllib.request.pathname2url(str(path)) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.execute("PRAGMA query_only = ON")
    conn.row_factory = sqlite3.Row
    return conn


def load_state() -> dict:
    if STATE.exists():
        try:
            return json.loads(STATE.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            pass
    return {}


def load_existing(data_path: Path) -> list[dict]:
    if not data_path.exists():
        return []
    try:
        return list(json.loads(data_path.read_text(encoding="utf-8")).get("entries", []))
    except (json.JSONDecodeError, OSError):
        return []


def html_to_text(raw: str) -> str:
    """Report bodies are markdown-ish HTML fragments: drop tags, unescape,
    keep the line structure."""
    if not raw:
        return ""
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", raw)
    text = re.sub(r"(?i)<br\s*/?>", "\n", text)
    text = re.sub(r"(?i)</(p|div|li|h[1-6]|pre|tr)>", "\n", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html_mod.unescape(text)
    # collapse runs of spaces but keep single newlines
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r" ?\n ?", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def web_fetch(url: str, cache_name: str, offline: bool = False):
    """Fetch a web page with a long-lived per-page cache (resume-friendly).
    Returns text or None when the fetch fails and no cache exists."""
    got = ingest_intel.fetch(url, WEB_TTL_HOURS, cache_name, offline,
                             binary=False, missing_ok=True)
    if got is None:
        return None
    return got[0]


# ---------------------------------------------------------------- db: reports

BAND_LABELS = {0: "exploited", 1: "ready check"}


def weakness_expr(cols: set[str]) -> str:
    if "weakness_guess" in cols:
        return "COALESCE(weakness, NULLIF(weakness_guess, ''), 'Unclassified')"
    return "COALESCE(weakness, 'Unclassified')"


def report_tag_map(conn: sqlite3.Connection) -> dict[int, list[str]]:
    tags: dict[int, list[str]] = {}
    for row in conn.execute("SELECT report_id, tag FROM report_tags ORDER BY report_id, tag"):
        tags.setdefault(row["report_id"], []).append(row["tag"])
    return tags


def cve_band_map(conn: sqlite3.Connection, cve_ids: list[str]) -> dict[str, int]:
    bands: dict[str, int] = {}
    ids = list(dict.fromkeys(cve_ids))
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        marks = ",".join("?" * len(chunk))
        for row in conn.execute(f"SELECT id, band FROM cve_map WHERE id IN ({marks})", chunk):
            bands[row["id"]] = row["band"]
    return bands


def report_cves(raw: str | None) -> list[str]:
    try:
        parsed = json.loads(raw) if raw else []
    except json.JSONDecodeError:
        return []
    return [c for c in parsed if isinstance(c, str)] if isinstance(parsed, list) else []


def build_report_entries(conn: sqlite3.Connection, after_id: int,
                         protection_tags: dict[int, list[str]]) -> list[dict]:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(reports)")}
    we = weakness_expr(cols)
    rows = conn.execute(
        f"SELECT id, title, program, program_name, severity, cve_ids, bounty, "
        f"summary, body, {we} AS weakness_cls FROM reports "
        f"WHERE id > ? ORDER BY id", (after_id,))
    entries: list[dict] = []
    pending_cves: list[str] = []
    batch: list[sqlite3.Row] = []
    def flush(batch: list[sqlite3.Row]) -> None:
        bands = cve_band_map(conn, pending_cves.copy()) if pending_cves else {}
        for r in batch:
            rid = r["id"]
            program = (r["program_name"] or r["program"] or "").strip() or "unknown program"
            weakness = r["weakness_cls"] or "Unclassified"
            severity = (r["severity"] or "unrated").strip().lower() or "unrated"
            try:
                bounty = float(r["bounty"] or 0)
            except (TypeError, ValueError):
                bounty = 0.0
            bounty_part = f", bounty ${bounty:,.0f}" if bounty > 0 else ""
            head = (f"Disclosed HackerOne report on the {program} program (weakness: "
                    f"{weakness}, severity: {severity}{bounty_part}).")
            parts = [head]
            summary = html_to_text(r["summary"] or "")
            body = html_to_text(r["body"] or "")
            if summary:
                parts.append(summary)
            if body:
                parts.append(body[:MAX_BODY_CHARS])
            description, truncated = ingest_intel.clip(" ".join(parts),
                                                       MAX_BODY_CHARS + 500)
            name, name_trunc = ingest_intel.clip(r["title"] or f"HB-{rid}", 140)
            category = [weakness, program, severity]
            category += protection_tags.get(rid, [])
            seen = set(category)
            for band in sorted({bands[c] for c in report_cves(r["cve_ids"]) if c in bands}):
                label = BAND_LABELS.get(band)
                if label and label not in seen:
                    category.append(label)
            entries.append({
                "id": f"HB-{rid}",
                "name": name,
                "category": category[:12],
                "description": description,
                "truncated": truncated or name_trunc or len(body) > MAX_BODY_CHARS,
                "url": f"https://hackerone.com/reports/{rid}",
            })
    for r in rows:
        batch.append(r)
        pending_cves += report_cves(r["cve_ids"])
        if len(batch) >= 200:
            flush(batch)
            batch, pending_cves = [], []
    flush(batch)
    return entries


def build_passage_entries(conn: sqlite3.Connection, after_id: int,
                          protection_tags: dict[int, list[str]],
                          used_slots: int, budget: int | None = None) -> list[dict]:
    """Bypass-library passages (sections) for reports newer than the watermark,
    bypass-tagged and headed first, bounded by the remaining entry budget."""
    if budget is None:
        budget = MAX_PASSAGE_ENTRIES - used_slots
    budget = max(0, budget)
    if budget <= 0:
        return []
    tagged = set(protection_tags)
    rows = conn.execute(
        "SELECT s.id, s.report_id, s.heading, s.text, "
        "COALESCE(r.title, '') AS title, COALESCE(r.weakness, r.weakness_guess, '') AS weakness "
        "FROM sections s LEFT JOIN reports r ON r.id = s.report_id "
        "WHERE s.report_id > ? "
        "ORDER BY (s.report_id IN (SELECT report_id FROM report_tags)) DESC, "
        "(s.heading IS NOT NULL AND s.heading != '') DESC, s.id",
        (after_id,))
    entries: list[dict] = []
    for row in rows:
        if len(entries) >= budget:
            break
        text = html_to_text(row["text"] or "")
        if len(text) < 60:
            continue
        description, truncated = ingest_intel.clip(text, MAX_PASSAGE_CHARS)
        heading = (row["heading"] or "").strip()
        base = heading or (row["title"] or f"passage of report {row['report_id']}")
        name, name_trunc = ingest_intel.clip(base, 140)
        category = protection_tags.get(row["report_id"], [])
        if row["weakness"] and row["weakness"] not in category:
            category = [row["weakness"]] + category
        entries.append({
            "id": f"HB-P{row['id']}",
            "name": name,
            "category": (category or ["passage"])[:10],
            "description": description,
            "truncated": truncated or name_trunc,
            "url": f"https://hackerone.com/reports/{row['report_id']}",
        })
    return entries


def build_technique_entries(conn: sqlite3.Connection, seen: set[str]) -> list[dict]:
    """The bypass-library payload passages (techniques table)."""
    entries: list[dict] = []
    for row in conn.execute("SELECT id, topic, class_id, path, text, url FROM techniques ORDER BY id"):
        entry_id = f"HB-T{row['id']}"
        if entry_id in seen:
            continue
        description, truncated = ingest_intel.clip(row["text"] or "", MAX_TECHNIQUE_CHARS)
        name, name_trunc = ingest_intel.clip(f"{row['topic']} — {row['path']}", 140)
        category = [c for c in (row["class_id"], row["topic"], "payload", "bypass-library") if c]
        entries.append({
            "id": entry_id,
            "name": name,
            "category": category,
            "description": description,
            "truncated": truncated or name_trunc,
            "url": row["url"] or "https://github.com/swisskyrepo/PayloadsAllTheThings",
        })
    return entries


# ------------------------------------------------------------- web: portswigger

PS_STOP_HUBS = {
    "rss", "newssitemap", "archive", "black-hat", "articles", "talks", "http2",
    "cross-site-scripting-research", "request-smuggling", "template-injection",
    "top-10-web-hacking-techniques", "james-kettle", "gareth-heyes",
    "zakhar-fedotkin", "tom-stacey", "alex-craig",
}


def ps_is_article(slug: str) -> bool:
    return not (slug in PS_STOP_HUBS
                or slug.startswith("top-10-web-hacking-techniques"))


# line looks like a payload / technique fragment rather than prose
PAYLOAD_RE = re.compile(
    r"[<{}];|javascript:|onerror|onload|= *\x27|\x27 *;|SELECT |UNION |%00|\.\./|"
    r"https?://\S+\.\S+|\\x[0-9a-f]{2}|Content-Security|Content-Type|Set-Cookie|"
    r"Content-Length|Transfer-Encoding|X-\w[-\w]*", re.I)


def ps_enumerate(offline: bool) -> list[tuple[str, str]]:
    """(slug, url) for every /research/ article in the sitemap."""
    raw = web_fetch(PS_SITEMAP_URL, "deep_intel/ps/sitemap.xml", offline)
    if not raw:
        return []
    urls = re.findall(r"<loc>([^<]+)</loc>", raw)
    out = []
    for u in urls:
        if "/research/" not in u:
            continue
        slug = u.rstrip("/").rsplit("/", 1)[-1]
        if not ps_is_article(slug):
            continue
        out.append((slug, u))
    out.sort()
    return out


def ps_extract(raw_html: str) -> tuple[str, str, bool]:
    """Condense a PortSwigger article to its technique facts: title, author
    line, then the article head plus payload/step-bearing lines."""
    title_m = re.search(r"(?is)<title>([^<]+)</title>", raw_html)
    title = html_mod.unescape(title_m.group(1)).replace(" | PortSwigger Research", "").strip() if title_m else ""
    body = re.sub(r"(?is)<(script|style|svg|nav|footer|head)[^>]*>.*?</\1>", " ", raw_html)
    body = re.sub(r"(?is)<pre[^>]*>(.*?)</pre>",
                  lambda m: "\n```\n" + re.sub(r"<[^>]+>", "", m.group(1)) + "\n```\n", body)
    text = html_mod.unescape(re.sub(r"<[^>]+>", "\n", body))
    lines = [ln.strip() for ln in text.split("\n") if ln.strip()]
    # article content: from the byline/publication marker to the footer
    start = 0
    for i, ln in enumerate(lines):
        if ln in ("Researcher",) or ln.startswith("Published:"):
            start = i
            break
    end = len(lines)
    for i in range(start, len(lines)):
        if lines[i] in ("POSTED BY", "Posted by") or lines[i].startswith(("Subscribe", "RELATED", "Related")):
            end = i
            break
    content = lines[start:end]
    facts, payload_bits = [], []
    for ln in content:
        if PAYLOAD_RE.search(ln) and len(ln) < 300:
            payload_bits.append(ln)
        elif len(ln) > 40:
            facts.append(ln)
    keep = facts[:24] + ["…"] + payload_bits[:24]
    description, truncated = ingest_intel.clip("\n".join(keep), MAX_WEB_DESCRIPTION)
    return title, description, truncated


def build_ps_entries(offline: bool, seen: set[str]) -> tuple[list[dict], int]:
    slugs = ps_enumerate(offline)
    slugs = slugs[:MAX_PS_ENTRIES]
    entries: list[dict] = []
    fetched = 0
    for slug, url in slugs:
        entry_id = "PS-" + re.sub(r"[^A-Za-z0-9]+", "-", slug).strip("-").upper()
        if entry_id in seen:
            continue
        raw = web_fetch(url, f"deep_intel/ps/{entry_id}.html", offline)
        if raw is None:
            continue
        fetched += 1
        title, description, truncated = ps_extract(raw)
        if not title:
            title = slug.replace("-", " ")
        entries.append({
            "id": entry_id,
            "name": title,
            "category": ["portswigger", "research", "technique"],
            "description": description,
            "truncated": truncated,
            "url": url,
        })
    return entries, fetched, len(slugs)


# ------------------------------------------------------------- web: bugbounty.wiki

def bbw_enumerate(offline: bool) -> list[tuple[str, str]]:
    """(slug, url) for /lessons/<class>/<aspect> and
    /lessons/technique/<name>/<aspect> pages."""
    page = web_fetch(BBW_LESSONS, "deep_intel/bbw/lessons.html", offline)
    if not page:
        return []
    classes = sorted(set(re.findall(r'href="(/lessons/[a-z0-9-]+)"', page)))
    techniques = sorted(set(re.findall(r'href="(/lessons/technique/[a-z0-9-]+)"', page)))
    out = []
    for base in classes + techniques:
        name = base.strip("/").split("/")[-1]
        prefix = "technique-" if base.startswith("/lessons/technique/") else ""
        for aspect in BBW_ASPECTS:
            out.append((prefix + name + "-" + aspect, BBW_BASE + base + "/" + aspect))
    return out


def bbw_extract(raw_html: str) -> tuple[str, str, bool]:
    """Condense a lesson page to its numbered technique statements."""
    title_m = re.search(r"(?is)<title>([^<]+)</title>", raw_html)
    title = html_mod.unescape(title_m.group(1)).replace(" | bugbounty.wiki", "").strip() if title_m else ""
    body = re.sub(r"(?is)<(script|style|svg|nav|footer|head)[^>]*>.*?</\1>", " ", raw_html)
    text = html_mod.unescape(re.sub(r"<[^>]+>", "\n", body))
    lines = [ln.strip() for ln in text.split("\n") if ln.strip()]
    facts: list[str] = []
    i = 0
    while i < len(lines):
        if re.fullmatch(r"\d{1,4}", lines[i]) and i + 1 < len(lines):
            stmt = lines[i + 1]
            if 30 < len(stmt) < 600 and not stmt.startswith(("Back", "Seen in", "of")):
                facts.append(stmt)
            i += 2
        else:
            i += 1
    if not facts:
        # fallback: prose head
        prose = [ln for ln in lines if len(ln) > 60][:15]
        facts = prose
    description, truncated = ingest_intel.clip(
        "\n".join(f"{n+1}. {s}" for n, s in enumerate(facts[:30])), MAX_WEB_DESCRIPTION)
    return title, description, truncated


def build_bbw_entries(offline: bool, seen: set[str]) -> tuple[list[dict], int, int]:
    pages = bbw_enumerate(offline)
    pages = pages[:MAX_BBW_ENTRIES]
    entries: list[dict] = []
    fetched = 0
    for slug, url in pages:
        entry_id = "BBW-" + re.sub(r"[^A-Za-z0-9]+", "-", slug).strip("-").upper()
        if entry_id in seen:
            continue
        raw = web_fetch(url, f"deep_intel/bbw/{entry_id}.html", offline)
        if raw is None:
            continue
        fetched += 1
        title, description, truncated = bbw_extract(raw)
        if not title:
            title = slug.replace("-", " ")
        cls = slug.rsplit("-", 1)[0] if "-" in slug else slug
        entries.append({
            "id": entry_id,
            "name": title,
            "category": ["bugbounty-wiki", "lesson", cls],
            "description": description,
            "truncated": truncated,
            "url": url,
        })
    return entries, fetched, len(pages)


# ------------------------------------------------------------------------ main

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--db", default=None, help="path to the HexBrain SQLite db")
    ap.add_argument("--data-dir", default=None, help="output dir (default knowledge/data)")
    ap.add_argument("--offline", action="store_true", help="never touch the network; cached pages only")
    ap.add_argument("--refresh", action="store_true", help="ignore the state file; refetch web caches")
    ap.add_argument("--skip-web", action="store_true", help="db sources only (no PortSwigger/bugbounty.wiki)")
    args = ap.parse_args()

    db_path = (Path(args.db).expanduser() if args.db
               else Path(os.environ.get("ARTEX_HEXDB_PATH") or DEFAULT_DB).expanduser())
    data_dir = Path(args.data_dir) if args.data_dir else DATA
    data_path = data_dir / "deep_intel.json"

    if not db_path.is_file() or db_path.stat().st_size == 0:
        print(f"deep_intel: db not found or empty at {db_path}; skipping")
        return 0

    conn = open_db(db_path)
    try:
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
        if "reports" not in tables:
            print(f"deep_intel: {db_path} has no reports table; skipping")
            return 0
        data_at = ""
        if "meta" in tables:
            row = conn.execute("SELECT v FROM meta WHERE k = 'data_at'").fetchone()
            data_at = row[0] if row else ""

        state = {} if args.refresh else load_state()
        after_id = int(state.get("max_report_id") or 0)
        existing = load_existing(data_path)
        seen = {e["id"] for e in existing}
        old_reports = [e for e in existing if re.fullmatch(r"HB-\d+", e["id"])]
        old_passages = [e for e in existing if e["id"].startswith("HB-P")]
        old_techniques = [e for e in existing if e["id"].startswith("HB-T")]
        old_web = [e for e in existing if e["id"].startswith(("PS-", "BBW-"))]
        protection_tags = report_tag_map(conn)

        # --- db sources
        new_reports = build_report_entries(conn, after_id, protection_tags)
        new_reports = [e for e in new_reports if e["id"] not in seen]
        # passage budget: its own cap, and never push the total bound out
        used_slots = len(old_passages)
        total_budget = MAX_TOTAL_ENTRIES - (len(old_reports) + len(new_reports)
                                            + len(old_techniques) + len(old_web))
        budget = min(MAX_PASSAGE_ENTRIES - used_slots, total_budget)
        new_passages = build_passage_entries(conn, after_id, protection_tags,
                                             len(old_passages), budget)
        new_passages = [e for e in new_passages if e["id"] not in seen]
        new_techniques = build_technique_entries(conn, seen)

        reports = old_reports + new_reports
        passages = old_passages + new_passages
        techniques = old_techniques + new_techniques
        web = old_web

        # --- web sources (cached; a refresh re-extracts from the caches)
        if not args.skip_web:
            fresh_web = [e for e in web] if not args.refresh else []
            keep_ids = {e["id"] for e in fresh_web}
            ps_entries, ps_fetched, ps_total = build_ps_entries(args.offline, keep_ids)
            bbw_entries, bbw_fetched, bbw_total = build_bbw_entries(args.offline, keep_ids)
            web = fresh_web + ps_entries + bbw_entries
            print(f"deep_intel: web pages fetched {ps_fetched + bbw_fetched} "
                  f"(ps listed {ps_total}, bbw listed {bbw_total}); "
                  f"new ps {len(ps_entries)}, new bbw {len(bbw_entries)}")

        entries = reports + passages + techniques + web

        # enforce the total-entry bound: drop passage tail first, then web tail
        overflow = len(entries) - MAX_TOTAL_ENTRIES
        if overflow > 0:
            drop = passages[len(passages) - overflow:] if overflow <= len(passages) else []
            passages = passages[:len(passages) - len(drop)]
            entries = reports + passages + techniques + web
        overflow = len(entries) - MAX_TOTAL_ENTRIES
        if overflow > 0:
            entries = entries[:MAX_TOTAL_ENTRIES]

        ids_only = [e["id"] for e in entries]
        if len(ids_only) != len(set(ids_only)):
            dupes = [i for i, c in collections.Counter(ids_only).items() if c > 1]
            raise SystemExit(f"deep_intel: duplicate entry ids: {dupes[:5]}")

        n_new = len(new_reports) + len(new_passages) + len(new_techniques) + \
            len(web) - len(old_web)
        max_report_id = conn.execute("SELECT COALESCE(MAX(id), 0) FROM reports").fetchone()[0]
        if n_new == 0 and max_report_id <= after_id and existing:
            print(f"deep_intel: no rows newer than report id {after_id} "
                  f"(data_at {data_at or 'n/a'}); {len(entries)} entries unchanged")
            return 0
        if not entries:
            print("deep_intel: conversion produced no entries; skipping")
            return 0

        raw = json.dumps(entries, ensure_ascii=False, sort_keys=True).encode("utf-8")
        sha = hashlib.sha256(raw).hexdigest()
        data_dir.mkdir(parents=True, exist_ok=True)
        (data_dir / "deep_intel.json").write_text(
            json.dumps({
                "source": "deep_intel",
                "title": META["title"],
                "license": META["license"],
                "license_url": META["license_url"],
                "source_url": META["source_url"],
                "retrieved_at": date.today().isoformat(),
                "sha256": sha,
                "entries": entries,
            }, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8", newline="\n")
        ingest_intel.MANIFEST_META["deep_intel"] = META
        ingest_intel.update_manifest("deep_intel", sha, len(entries))

        size_mb = (data_dir / "deep_intel.json").stat().st_size / 1_048_576
        STATE.parent.mkdir(parents=True, exist_ok=True)
        STATE.write_text(json.dumps({
            "max_report_id": max_report_id,
            "data_at": data_at,
            "entries": len(entries),
            "size_mb": round(size_mb, 1),
            "generated_at": date.today().isoformat(),
        }, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"deep_intel: {len(entries)} entries ({len(reports)} reports, "
              f"{len(passages)} passages, {len(techniques)} bypass-library payloads, "
              f"{len([e for e in web if e['id'].startswith('PS-')])} portswigger, "
              f"{len([e for e in web if e['id'].startswith('BBW-')])} bbw), "
              f"{size_mb:.1f} MB, watermark report id {max_report_id}, "
              f"data_at {data_at or 'n/a'} ({n_new} new)")
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
