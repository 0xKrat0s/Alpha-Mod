#!/usr/bin/env python3
"""Ingest bug-bounty precedent sources into the knowledge pack.

Complements scripts/knowledge/build.py (ATT&CK/WSTG/CWE taxonomies) with three
precedent sources:

- pat: PayloadsAllTheThings technique playbooks (MIT) — one entry per weakness
  class, description clipped from the technique README, url at the GitHub dir.
- h1: disclosed HackerOne report metadata from the InsiderPhD/hackerone-reports
  community dataset — title, weakness type, program and bounty for real,
  publicly disclosed findings (top entries by community upvotes).
- kev: CISA Known Exploited Vulnerabilities catalog (daily feed) enriched with
  FIRST EPSS exploitability scores (batch API) — one entry per CVE, keyed to
  vendor/product and CWE ids.
- hacktricks: technique pages from a local HackTricks-wiki/hacktricks clone
  (src/pentesting-web; default ~/tmp/hacktricks, override with the
  ARTEX_HACKTRICKS_PATH env var) — the verbatim markdown head of each page,
  length-capped. The source skips cleanly when no clone is present.

Everything is bounded (per-source entry caps, description caps), resumable
(raw responses are cached under scripts/knowledge/cache/ and reused until they
age out; PAT READMEs are cached per technique), and offline-friendly (a fetch
failure falls back to the cache; --offline never touches the network).

Usage:
    python3 scripts/knowledge/build.py          # taxonomy sources (upstream)
    python3 scripts/knowledge/ingest_intel.py   # these sources (default: all)
    python3 scripts/knowledge/ingest_intel.py --source pat --offline
    python3 scripts/knowledge/ingest_intel.py --refresh
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "knowledge" / "data"
CACHE = ROOT / "scripts" / "knowledge" / "cache"

PAT_API = "https://api.github.com/repos/swisskyrepo/PayloadsAllTheThings/contents"
PAT_RAW = "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master"
PAT_LICENSE_URL = "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/LICENSE"
H1_CSV_URL = "https://raw.githubusercontent.com/InsiderPhD/hackerone-reports/master/data.csv"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
EPSS_SITE = "https://www.first.org/epss/"
HT_REPO_URL = "https://github.com/HackTricks-wiki/hacktricks"
HT_LICENSE_URL = "https://github.com/HackTricks-wiki/hacktricks#license--disclaimer"
HT_SRC_DIR = "src/pentesting-web"

# Bounds: the pack is embedded in the binary, so entries and descriptions are
# capped. A cap also bounds a misbehaving source.
MAX_PAT_ENTRIES = 120
MAX_H1_ENTRIES = 400
MAX_KEV_ENTRIES = 400
MAX_PAT_DESCRIPTION = 400
MAX_H1_DESCRIPTION = 300
MAX_KEV_DESCRIPTION = 300
MAX_HACKTRICKS_ENTRIES = 150
MAX_HACKTRICKS_DESCRIPTION = 400

# Cache freshness: KEV/EPSS refresh daily, the GitHub datasets are slow-moving.
CACHE_TTL_HOURS = {"pat": 24 * 14, "h1": 24 * 14, "kev": 24, "epss": 24}

UA = "alpha-mod-knowledge-ingest/1"

EPSS_BATCH = 100  # FIRST API accepts up to 100 cve= values per request


def fetch(url: str, ttl_hours: float, cache_name: str, offline: bool = False,
          refresh: bool = False, binary: bool = False, missing_ok: bool = False):
    """Fetch a URL with a cache-first policy.

    Returns (bytes, sha256, from_cache), or None when the fetch fails and
    missing_ok is set (used for optional per-technique files). Raw responses
    are cached under scripts/knowledge/cache/ and reused until they age out,
    so a re-run is resumable and a network failure falls back to the last
    good copy.
    """
    path = CACHE / cache_name
    if path.exists() and not refresh and cache_age_hours(path) < ttl_hours:
        raw = path.read_bytes()
        return (raw if binary else raw.decode("utf-8", "replace"),
                hashlib.sha256(raw).hexdigest(), True)
    if offline:
        if not path.exists():
            if missing_ok:
                return None
            raise SystemExit(f"offline: no cached copy of {url} at {path}")
        raw = path.read_bytes()
        return (raw if binary else raw.decode("utf-8", "replace"),
                hashlib.sha256(raw).hexdigest(), True)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            raw = resp.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        if path.exists():
            print(f"warn: fetch {url} failed ({exc}); using cached copy", file=sys.stderr)
            raw = path.read_bytes()
        elif missing_ok:
            print(f"warn: fetch {url} failed ({exc}); skipping", file=sys.stderr)
            return None
        else:
            raise SystemExit(f"fetch {url} failed and no cached copy exists: {exc}") from exc
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return (raw if binary else raw.decode("utf-8", "replace"),
            hashlib.sha256(raw).hexdigest(), False)


def cache_age_hours(path: Path) -> float:
    mtime = path.stat().st_mtime
    return max(0.0, (time.time() - mtime) / 3600.0)


def clip(text: str, limit: int) -> tuple[str, bool]:
    text = " ".join((text or "").split())
    if len(text) <= limit:
        return text, False
    return text[: limit - 1].rstrip() + "…", True


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8", newline="\n")


# --------------------------------------------------------------------------- pat

def pat_slug(name: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-").upper()
    return "PAT-" + slug


def strip_markdown(text: str) -> str:
    text = re.sub(r"!\[[^\]]*\]\([^)]*\)", " ", text)          # images
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)        # links -> label
    text = re.sub(r"<[^>]+>", " ", text)                        # raw html
    text = re.sub(r"[#>*`|]+", " ", text)                       # md punctuation
    return text


def ingest_pat(offline: bool, refresh: bool) -> tuple[list[dict], str, int]:
    """One entry per technique directory. READMEs are cached per technique, so
    an interrupted run continues where it stopped."""
    listing_raw, listing_sha, _ = fetch(PAT_API, CACHE_TTL_HOURS["pat"],
                                        "pat/listing.json", offline, refresh)
    listing = json.loads(listing_raw)
    dirs = [item["name"] for item in listing
            if item.get("type") == "dir" and not item["name"].startswith((".", "_"))]
    entries: list[dict] = []
    raw_parts = [listing_raw.encode("utf-8")]
    for name in sorted(dirs)[:MAX_PAT_ENTRIES]:
        cache_name = "pat/readme/" + pat_slug(name) + ".md"
        readme = fetch(f"{PAT_RAW}/{urllib.parse.quote(name)}/README.md",
                       CACHE_TTL_HOURS["pat"], cache_name, offline, refresh,
                       missing_ok=True)
        if readme is None:
            continue
        raw_parts.append(readme[0].encode("utf-8"))
        intro, truncated = clip(strip_markdown(readme[0]), MAX_PAT_DESCRIPTION)
        entries.append({
            "id": pat_slug(name),
            "name": name,
            "category": ["technique"],
            "description": intro,
            "truncated": truncated,
            "url": f"https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/{urllib.parse.quote(name)}",
        })
    digest = hashlib.sha256(b"\n".join(raw_parts)).hexdigest()
    return entries, digest, len(dirs)


# --------------------------------------------------------------------------- h1

def ingest_h1(offline: bool, refresh: bool) -> tuple[list[dict], str]:
    raw, sha, _ = fetch(H1_CSV_URL, CACHE_TTL_HOURS["h1"], "h1/data.csv",
                        offline, refresh)
    rows = list(csv.DictReader(io.StringIO(raw, newline="")))
    parsed: list[dict] = []
    seen: set[str] = set()
    for row in rows:
        link = (row.get("link") or "").strip()
        num = (re.search(r"(\d{5,})/?$", link) or [None, None])[1]
        title = (row.get("title") or "").strip()
        vuln = (row.get("vuln_type") or "").strip()
        if not num or not title or num in seen:
            continue
        seen.add(num)
        program = (row.get("program") or "").strip()
        try:
            upvotes = int((row.get("upvotes") or "0").strip() or 0)
        except ValueError:
            upvotes = 0
        try:
            bounty = float((row.get("bounty") or "0").strip() or 0)
        except ValueError:
            bounty = 0.0
        bounty_part = f", bounty ${bounty:,.0f}" if bounty > 0 else ""
        desc, truncated = clip(
            f"Disclosed HackerOne report on the {program} program (community "
            f"upvotes: {upvotes}{bounty_part}). Title as filed: “{title}”. "
            f"Precedent showing how this weakness ({vuln or 'uncategorized'}) "
            "was found and reported on a real bug-bounty program.",
            MAX_H1_DESCRIPTION)
        parsed.append({
            "id": f"H1-{num}",
            "name": title,
            "category": [vuln] if vuln else [],
            "description": desc,
            "truncated": truncated,
            "url": f"https://{link.removeprefix('https://')}",
            "_upvotes": upvotes,
        })
    parsed.sort(key=lambda e: (-e["_upvotes"], e["id"]))
    entries = [{k: v for k, v in e.items() if k != "_upvotes"}
               for e in parsed[:MAX_H1_ENTRIES]]
    return entries, sha


# -------------------------------------------------------------------------- kev

def ingest_kev(offline: bool, refresh: bool) -> tuple[list[dict], str]:
    raw, sha, _ = fetch(KEV_URL, CACHE_TTL_HOURS["kev"], "kev/feed.json",
                        offline, refresh)
    feed = json.loads(raw)
    vulns = feed.get("vulnerabilities", [])
    vulns.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
    selected = vulns[:MAX_KEV_ENTRIES]

    epss: dict[str, dict] = {}
    missing_cache = CACHE / "kev/epss.json"
    if not offline or missing_cache.exists():
        cves = [v["cveID"] for v in selected]
        chunks = [cves[i:i + EPSS_BATCH] for i in range(0, len(cves), EPSS_BATCH)]
        epss_raw_parts: list[bytes] = []
        for chunk in chunks:
            query = EPSS_API + "?cve=" + ",".join(chunk)
            body, _, _ = fetch(query, CACHE_TTL_HOURS["epss"],
                               "kev/epss/" + hashlib.sha256(",".join(chunk).encode()).hexdigest()[:16] + ".json",
                               offline, refresh)
            epss_raw_parts.append(body.encode("utf-8"))
            try:
                for row in json.loads(body).get("data", []):
                    epss[row["cve"]] = row
            except json.JSONDecodeError:
                pass
        if epss_raw_parts:
            missing_cache.parent.mkdir(parents=True, exist_ok=True)
            missing_cache.write_text(json.dumps(epss), encoding="utf-8", newline="\n")
    elif missing_cache.exists():
        epss = json.loads(missing_cache.read_text(encoding="utf-8"))

    entries: list[dict] = []
    for v in selected:
        cve = v.get("cveID", "")
        vendor = (v.get("vendorProject") or "").strip()
        product = (v.get("product") or "").strip()
        short = (v.get("shortDescription") or "").strip()
        parts = []
        if vendor or product:
            parts.append(f"{vendor} {product}".strip() + " —")
        parts.append(short)
        parts.append(f"Added to KEV {v.get('dateAdded', '')}.")
        score = epss.get(cve)
        if score:
            parts.append(f"EPSS {float(score.get('epss', 0)):.3f} "
                         f"(percentile {float(score.get('percentile', 0)):.3f}, "
                         f"{score.get('date', '')}).")
        desc, truncated = clip(" ".join(parts), MAX_KEV_DESCRIPTION)
        entries.append({
            "id": cve,
            "name": (v.get("vulnerabilityName") or "").strip() or cve,
            "category": list(v.get("cwes") or []),
            "status": "known exploited",
            "description": desc,
            "truncated": truncated,
            "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
        })
    return entries, sha


# ------------------------------------------------------------------- hacktricks

HT_STOPWORDS = {"the", "and", "for", "with", "via", "using", "basic", "advanced",
                "methodology", "pentesting", "web", "guide", "how", "into", "from"}
HT_WEAKNESS_PATTERNS = [
    "xss", "cross-site scripting", "sql injection", "sqli", "ssrf", "csrf",
    "idor", "graphql", "xxe", "ssti", "template injection", "deserialization",
    "open redirect", "clickjacking", "path traversal", "file inclusion",
    "file upload", "jwt", "oauth", "sso", "websocket", "prototype pollution",
    "request smuggling", "crlf", "cors", "cache poisoning", "cache deception",
    "race condition", "2fa", "mfa", "otp", "account takeover",
    "subdomain takeover", "command injection", "dos", "bypass", "injection",
    "traversal", "privilege escalation",
]


def hacktricks_root() -> Path:
    override = os.environ.get("ARTEX_HACKTRICKS_PATH")
    if override:
        return Path(override).expanduser()
    return Path.home() / "tmp" / "hacktricks"


def ht_slug(name: str) -> str:
    stem = name.removesuffix(".md")
    slug = re.sub(r"[^A-Za-z0-9]+", "-", stem).strip("-").upper()
    return "HT-" + slug


def ht_heading(text: str) -> str:
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return ""


def ht_tags(title: str, filename: str) -> list[str]:
    """Technique name tokens plus the weakness keywords found in the
    title/filename."""
    hay = f"{title} {filename}".lower()
    tags: list[str] = []
    for token in re.split(r"[^A-Za-z0-9]+", hay):
        if len(token) > 2 and token not in HT_STOPWORDS and token not in tags:
            tags.append(token)
    for pattern in HT_WEAKNESS_PATTERNS:
        if pattern in hay and pattern not in tags:
            tags.append(pattern)
    return tags[:8]


def ingest_hacktricks() -> tuple[list[dict], str, int] | tuple[None, None, int]:
    """One entry per technique page: every top-level markdown page in
    src/pentesting-web plus the README of every top-level technique folder.

    Content is kept verbatim from the markdown (only the gitbook banner
    include directives and front matter are dropped) and length-capped from
    the head of the page. Per-page copies are cached under
    scripts/knowledge/cache/hacktricks/ the same way the network sources
    cache raw responses, so the digest and a re-run do not depend on the
    clone staying put. When the clone is missing the source skips
    gracefully instead of failing the run.
    """
    root = hacktricks_root()
    base = root / "src" / "pentesting-web"
    if not base.is_dir():
        print(f"warn: no HackTricks clone at {root} "
              f"(git clone https://github.com/HackTricks-wiki/hacktricks there, "
              f"or set ARTEX_HACKTRICKS_PATH); skipping hacktricks", file=sys.stderr)
        return None, None, 0
    pages: list[tuple[str, Path]] = []
    for child in sorted(base.iterdir(), key=lambda p: p.name.lower()):
        if child.is_file() and child.suffix == ".md":
            pages.append((child.name, child))
        elif child.is_dir() and (child / "README.md").is_file():
            pages.append((child.name, child / "README.md"))
    total = len(pages)
    raw_parts: list[bytes] = []
    entries: list[dict] = []
    for name, page in pages[:MAX_HACKTRICKS_ENTRIES]:
        text = page.read_text(encoding="utf-8", errors="replace")
        text = re.sub(r"\{\{#include [^}]*\}\}\n?", "", text)  # gitbook banner includes
        if text.startswith("---"):                                  # front matter
            end = text.find("\n---", 3)
            if end != -1:
                text = text[end + 4:]
        text = text.lstrip("\n")
        raw = text.encode("utf-8")
        raw_parts.append(raw)
        cache_path = CACHE / "hacktricks" / "pages" / (ht_slug(name) + ".md")
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_bytes(raw)
        title = ht_heading(text) or name.removesuffix(".md").replace("-", " ")
        desc, truncated = text, False
        if len(text) > MAX_HACKTRICKS_DESCRIPTION:
            desc = text[:MAX_HACKTRICKS_DESCRIPTION - 1].rstrip() + "…"
            truncated = True
        rel = page.relative_to(base)
        if page.name == "README.md":
            gh, kind = "/".join(rel.parts[:-1]), "tree"
        else:
            gh, kind = rel.as_posix(), "blob"
        url = f"{HT_REPO_URL}/{kind}/master/{HT_SRC_DIR}/{urllib.parse.quote(gh)}"
        entries.append({
            "id": ht_slug(name),
            "name": title,
            "category": ht_tags(title, name),
            "description": desc,
            "truncated": truncated,
            "url": url,
        })
    digest = hashlib.sha256(b"\n".join(raw_parts)).hexdigest()
    return entries, digest, total


# ----------------------------------------------------------------------- output

MANIFEST_META = {
    "pat": {
        "title": "PayloadsAllTheThings technique playbooks",
        "license": "MIT",
        "license_url": PAT_LICENSE_URL,
        "source_url": "https://github.com/swisskyrepo/PayloadsAllTheThings",
    },
    "h1": {
        "title": "HackerOne disclosed reports (community dataset)",
        "license": "public disclosed-report metadata; report text © the original reporters and HackerOne",
        "license_url": "https://github.com/InsiderPhD/hackerone-reports",
        "source_url": H1_CSV_URL,
    },
    "kev": {
        "title": "CISA Known Exploited Vulnerabilities + FIRST EPSS",
        "license": "U.S. Government work, public domain (KEV); FIRST EPSS open data, attribution required",
        "license_url": EPSS_SITE,
        "source_url": KEV_URL,
    },
    "hacktricks": {
        "title": "HackTricks pentesting-web technique pages",
        "license": "CC BY-NC-SA 4.0 (HackTricks) — internal use with attribution; "
                   "not for redistribution in commercial products",
        "license_url": HT_LICENSE_URL,
        "source_url": HT_REPO_URL,
    },
}


def update_manifest(source: str, sha256: str, count: int) -> None:
    manifest_path = DATA / "sources.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {"generated_at": date.today().isoformat(), "sources": []}
    manifest["generated_at"] = date.today().isoformat()
    meta = MANIFEST_META[source]
    entry = {
        "source": source,
        "title": meta["title"],
        "license": meta["license"],
        "license_url": meta["license_url"],
        "source_url": meta["source_url"],
        "retrieved_at": date.today().isoformat(),
        "sha256": sha256,
        "entries": count,
        "data_file": f"data/{source}.json",
    }
    manifest["sources"] = [s for s in manifest.get("sources", []) if s.get("source") != source]
    manifest["sources"].append(entry)
    manifest["sources"].sort(key=lambda s: s.get("source", ""))
    write_json(manifest_path, manifest)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--source", choices=["all", "pat", "h1", "kev", "hacktricks"],
                    default="all")
    ap.add_argument("--offline", action="store_true",
                    help="use only cached data; never touch the network")
    ap.add_argument("--refresh", action="store_true",
                    help="refetch everything, ignoring cache freshness")
    args = ap.parse_args()

    wanted = ["pat", "h1", "kev", "hacktricks"] if args.source == "all" else [args.source]
    totals = {}
    for source in wanted:
        if source == "pat":
            entries, sha, n_dirs = ingest_pat(args.offline, args.refresh)
            print(f"pat: {len(entries)} of {n_dirs} technique dirs kept "
                  f"(cap {MAX_PAT_ENTRIES})")
        elif source == "h1":
            entries, sha = ingest_h1(args.offline, args.refresh)
            print(f"h1: {len(entries)} entries (cap {MAX_H1_ENTRIES})")
        elif source == "kev":
            entries, sha = ingest_kev(args.offline, args.refresh)
            print(f"kev: {len(entries)} entries (cap {MAX_KEV_ENTRIES})")
        else:
            entries, sha, n_pages = ingest_hacktricks()
            if entries is None:
                print("hacktricks: skipped (no clone)")
                continue
            print(f"hacktricks: {len(entries)} of {n_pages} technique pages kept "
                  f"(cap {MAX_HACKTRICKS_ENTRIES})")
        if entries is not None and not entries:
            raise SystemExit(f"{source}: ingest produced no entries")
        ids = [e["id"] for e in entries]
        if len(ids) != len(set(ids)):
            raise SystemExit(f"{source}: duplicate entry ids")
        meta = MANIFEST_META[source]
        write_json(DATA / f"{source}.json", {
            "source": source,
            "title": meta["title"],
            "license": meta["license"],
            "license_url": meta["license_url"],
            "source_url": meta["source_url"],
            "retrieved_at": date.today().isoformat(),
            "sha256": sha,
            "entries": entries,
        })
        update_manifest(source, sha, len(entries))
        totals[source] = len(entries)

    print(f"updated {DATA} and data/sources.json; "
          + ", ".join(f"{k}={v}" for k, v in totals.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
