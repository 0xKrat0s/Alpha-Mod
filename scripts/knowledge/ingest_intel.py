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

# Bounds: the pack is embedded in the binary, so entries and descriptions are
# capped. A cap also bounds a misbehaving source.
MAX_PAT_ENTRIES = 120
MAX_H1_ENTRIES = 400
MAX_KEV_ENTRIES = 400
MAX_PAT_DESCRIPTION = 400
MAX_H1_DESCRIPTION = 300
MAX_KEV_DESCRIPTION = 300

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
    ap.add_argument("--source", choices=["all", "pat", "h1", "kev"], default="all")
    ap.add_argument("--offline", action="store_true",
                    help="use only cached data; never touch the network")
    ap.add_argument("--refresh", action="store_true",
                    help="refetch everything, ignoring cache freshness")
    args = ap.parse_args()

    wanted = ["pat", "h1", "kev"] if args.source == "all" else [args.source]
    totals = {}
    for source in wanted:
        if source == "pat":
            entries, sha, n_dirs = ingest_pat(args.offline, args.refresh)
            print(f"pat: {len(entries)} of {n_dirs} technique dirs kept "
                  f"(cap {MAX_PAT_ENTRIES})")
        elif source == "h1":
            entries, sha = ingest_h1(args.offline, args.refresh)
            print(f"h1: {len(entries)} entries (cap {MAX_H1_ENTRIES})")
        else:
            entries, sha = ingest_kev(args.offline, args.refresh)
            print(f"kev: {len(entries)} entries (cap {MAX_KEV_ENTRIES})")
        if not entries:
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
