#!/usr/bin/env python3
"""Convert a self-host HexBrain (hexbrainai.com) SQLite database into a
knowledge pack source.

The db is opened read-only (``PRAGMA query_only``) and converted into
``knowledge/data/hexbrain.json`` in the same schema as the other pack
sources, plus a ``sources.json`` manifest entry. Incremental: a small state
file (``scripts/knowledge/cache/hexbrain/state.json``) records the highest
report id already seen and the db's ``meta.data_at`` watermark, so a re-run
only converts reports newer than the last run; previously converted entries
are kept as-is.

Entries:
- ``HB-<report id>``: one entry per disclosed report, most-upvoted first,
  capped (400 total, 40 per weakness class). The description carries the
  report summary plus the first 3000 characters of the report body. Weakness
  class falls back ``weakness -> weakness_guess -> Unclassified`` (severity
  and weakness are often NULL in real data).
- ``HB-CVE-<name>``: CVE entries from the ``cve_map`` table, FILTERED TO THE
  ACTIONABLE BANDS ONLY — band 0 (exploited in the wild) and band 1 (a
  ready-to-run check exists). cve_map ids are CVE ids, so the id collapses
  to ``HB-<CVE id>``. cve_map holds every registered CVE (400k+ rows;
  bands 2-4 are the non-actionable "likely"/"possible"/"unlikely" classes),
  so bands 2-4 are dropped and the remainder is capped to the top 250 by
  EPSS score. Names and products are joined from ``cves`` (fallback
  ``cve_info``); ``meta`` is a k/v table, not columns.

Skips cleanly (exit 0, nothing written) when the db file is missing or empty.

The converted file is operator-local data — report text remains © the
original reporters and HackerOne (see knowledge/NOTICE) — and is NOT
embedded in the binary by default. To embed it, add ``data/hexbrain.json``
to the go:embed directive in knowledge/knowledge.go and ``hexbrain`` to
``sourceFiles``.

Usage:
    python3 scripts/knowledge/hexbrain_convert.py [--db PATH]
Env:
    ARTEX_HEXDB_PATH   default db location (default ~/tmp/hexbrain/data/hexbrain.db)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import urllib.request
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ingest_intel  # noqa: E402  (shared clip/write_json/update_manifest helpers)

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "knowledge" / "data"
STATE = ROOT / "scripts" / "knowledge" / "cache" / "hexbrain" / "state.json"

DEFAULT_DB = Path.home() / "tmp" / "hexbrain" / "data" / "hexbrain.db"

# Bounds. Report entries follow the pack's 400-entry cap; the per-weakness
# cap keeps one dominant class from filling the whole pack.
MAX_REPORT_ENTRIES = 400
MAX_PER_WEAKNESS = 40
MAX_BODY_CHARS = 3000  # spec: the description carries the first 3000 chars of the body
MAX_DESCRIPTION = MAX_BODY_CHARS + 400
MAX_NAME = 140

# CVE map filter (see module docstring): actionable bands only, top by EPSS.
CVE_ACTIONABLE_BANDS = (0, 1)
MAX_CVE_ENTRIES = 250

BAND_LABELS = {0: "exploited", 1: "ready check", 2: "likely", 3: "possible", 4: "unlikely"}

MANIFEST_META = {
    "hexbrain": {
        "title": "HexBrain bug-bounty report precedents (local conversion)",
        "license": "operator-local conversion of a self-host HexBrain db; "
                   "report text © the original reporters and HackerOne",
        "license_url": "https://github.com/hackerspider1/hexbrainai.com",
        "source_url": "https://github.com/hackerspider1/hexbrainai.com",
    },
}


def open_db(path: Path) -> sqlite3.Connection:
    uri = "file:" + urllib.request.pathname2url(str(path)) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.execute("PRAGMA query_only = ON")
    conn.row_factory = sqlite3.Row
    return conn


def table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def weakness_expr_sql(cols: set[str]) -> str:
    if "weakness_guess" in cols:
        return "COALESCE(weakness, NULLIF(weakness_guess, ''), 'Unclassified')"
    return "COALESCE(weakness, 'Unclassified')"


def weakness_expr(cols: set[str]) -> str:
    if "weakness_guess" in cols:
        return "COALESCE(weakness, NULLIF(weakness_guess, ''), 'Unclassified')"
    return "COALESCE(weakness, 'Unclassified')"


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
        file = json.loads(data_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []
    return list(file.get("entries", []))


def is_report_id(entry_id: str) -> bool:
    return entry_id.startswith("HB-") and not entry_id.startswith("HB-CVE-")


def select_report_ids(conn: sqlite3.Connection, after_id: int,
                      weakness_counts: dict[str, int]) -> list[int]:
    """Pick the report ids to convert: id > after_id, most-upvoted first,
    bounded by the global cap and the per-weakness cap (existing entries
    count toward both)."""
    cols = table_columns(conn, "reports")
    we = weakness_expr(cols)
    sql = (f"SELECT id, title, {we} AS weakness_cls FROM reports "
           f"WHERE id > ? ORDER BY votes DESC, id DESC")
    chosen: list[int] = []
    total = sum(weakness_counts.values())
    for row in conn.execute(sql, (after_id,)):
        if total >= MAX_REPORT_ENTRIES:
            break
        cls = row["weakness_cls"] or "Unclassified"
        if weakness_counts.get(cls, 0) >= MAX_PER_WEAKNESS:
            continue
        chosen.append(row["id"])
        weakness_counts[cls] = weakness_counts.get(cls, 0) + 1
        total += 1
    return chosen


def cve_band_map(conn: sqlite3.Connection, cve_ids: list[str]) -> dict[str, int]:
    bands: dict[str, int] = {}
    ids = list(dict.fromkeys(cve_ids))
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        marks = ",".join("?" * len(chunk))
        for row in conn.execute(f"SELECT id, band FROM cve_map WHERE id IN ({marks})", chunk):
            bands[row["id"]] = row["band"]
    return bands


def build_report_entries(conn: sqlite3.Connection, ids: list[int],
                         cols: set[str]) -> list[dict]:
    if not ids:
        return []
    weakness_expr = weakness_expr_sql(cols)
    body_col = "body" if "body" in cols else "NULL"
    summary_col = "summary" if "summary" in cols else "NULL"
    cve_col = "cve_ids" if "cve_ids" in cols else "NULL"
    rows = []
    for i in range(0, len(ids), 100):
        chunk = ids[i:i + 100]
        marks = ",".join("?" * len(chunk))
        rows += conn.execute(
            f"SELECT id, title, program, program_name, severity, {cve_col} AS cve_ids, "
            f"bounty, summary, {body_col} AS body, {weakness_expr} AS weakness_cls "
            f"FROM reports WHERE id IN ({marks})",
            chunk).fetchall()
    by_id = {r["id"]: r for r in rows}
    all_cves: list[str] = []
    for r in rows:
        if r["cve_ids"]:
            try:
                parsed = json.loads(r["cve_ids"])
                if isinstance(parsed, list):
                    all_cves += [c for c in parsed if isinstance(c, str)]
            except json.JSONDecodeError:
                pass
    bands = cve_band_map(conn, all_cves)

    entries: list[dict] = []
    for rid in sorted(ids):
        r = by_id.get(rid)
        if r is None:
            continue
        program = (r["program_name"] or r["program"] or "").strip() or "unknown program"
        weakness = r["weakness_cls"] if "weakness_cls" in r.keys() else "Unclassified"
        severity = (r["severity"] or "unrated").strip().lower() or "unrated"
        try:
            bounty = float(r["bounty"] or 0)
        except (TypeError, ValueError):
            bounty = 0.0
        bounty_part = f", bounty ${bounty:,.0f}" if bounty > 0 else ""
        head = (f"Disclosed HackerOne report on the {program} program (weakness: "
                f"{weakness}, severity: {severity}{bounty_part}).")
        parts = [head]
        if (r["summary"] or "").strip():
            parts.append(r["summary"].strip())
        if (r["body"] or "").strip():
            parts.append(r["body"].strip()[:MAX_BODY_CHARS])
        description, truncated = ingest_intel.clip(" ".join(parts), MAX_DESCRIPTION)
        name, name_trunc = ingest_intel.clip(r["title"] or f"HB-{rid}", MAX_NAME)
        category = [weakness, program, severity]
        for band in sorted({bands[c] for c in _report_cves(r) if c in bands}):
            label = BAND_LABELS.get(band)
            if label:
                category.append(label)
        entries.append({
            "id": f"HB-{rid}",
            "name": name,
            "category": category,
            "description": description,
            "truncated": truncated or name_trunc,
            "url": f"https://hackerone.com/reports/{rid}",
        })
    return entries


def _report_cves(row: sqlite3.Row) -> list[str]:
    try:
        parsed = json.loads(row["cve_ids"]) if row["cve_ids"] else []
    except json.JSONDecodeError:
        return []
    return [c for c in parsed if isinstance(c, str)] if isinstance(parsed, list) else []


def build_cve_entries(conn: sqlite3.Connection) -> list[dict]:
    tables = {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'")}
    name_expr = "m.id"
    product_expr = "''"
    if "cves" in tables:
        name_expr = "COALESCE(c.name, " + ("ci.title, " if "cve_info" in tables else "") + "m.id)"
        product_expr = "COALESCE(c.product, " + ("ci.product, " if "cve_info" in tables else "") + "'')"
    elif "cve_info" in tables:
        name_expr = "COALESCE(ci.title, m.id)"
        product_expr = "COALESCE(ci.product, '')"
    sql = (f"SELECT m.id, m.band, m.epss, m.year, m.month, {name_expr} AS name, "
           f"{product_expr} AS product FROM cve_map m "
           + ("LEFT JOIN cves c ON c.id = m.id " if "cves" in tables else "")
           + ("LEFT JOIN cve_info ci ON ci.id = m.id " if "cve_info" in tables else "")
           + f"WHERE m.band IN ({','.join(str(b) for b in CVE_ACTIONABLE_BANDS)}) "
           "ORDER BY m.epss DESC, m.id LIMIT ?")
    entries: list[dict] = []
    for row in conn.execute(sql, (MAX_CVE_ENTRIES,)):
        band = BAND_LABELS.get(row["band"], "unknown")
        product = (row["product"] or "").strip()
        cve = row["id"]
        try:
            epss = float(row["epss"] or 0)
        except (TypeError, ValueError):
            epss = 0.0
        month = row["month"] if row["month"] else "unknown"
        kind = ("exploited in the wild" if band == "exploited"
                else "a ready-to-run check exists")
        description, truncated = ingest_intel.clip(
            f"{row['name'] or cve} — {band} exploitation band in HexBrain's CVE map "
            f"({kind}; published {row['year']}, month {month}; EPSS {epss:.3f}).",
            300)
        category = [t for t in (product, band, f"epss {epss:.2f}") if t]
        # cve_map ids are CVE ids, so HB-CVE-<name> collapses to HB-<CVE id>
        entry_id = f"HB-{cve}" if cve.startswith("CVE-") else f"HB-CVE-{cve}"
        entries.append({
            "id": entry_id,
            "name": (row["name"] or cve).strip(),
            "category": category,
            "description": description,
            "truncated": truncated,
            "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
        })
    return entries


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--db", default=None, help="path to the HexBrain SQLite db")
    ap.add_argument("--data-dir", default=None,
                    help="output dir (default knowledge/data; for tests)")
    ap.add_argument("--refresh", action="store_true",
                    help="ignore the state file and rebuild the report set from scratch")
    args = ap.parse_args()

    db_path = (Path(args.db).expanduser() if args.db
               else Path(os.environ.get("ARTEX_HEXDB_PATH") or DEFAULT_DB).expanduser())
    data_dir = Path(args.data_dir) if args.data_dir else DATA
    data_path = data_dir / "hexbrain.json"

    if not db_path.is_file() or db_path.stat().st_size == 0:
        print(f"hexbrain: db not found or empty at {db_path}; skipping")
        return 0

    conn = open_db(db_path)
    try:
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
        if "reports" not in tables:
            print(f"hexbrain: {db_path} has no reports table; skipping")
            return 0
        n_reports = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        if not n_reports:
            print(f"hexbrain: {db_path} has no reports; skipping")
            return 0
        data_at = ""
        if "meta" in tables:
            row = conn.execute("SELECT v FROM meta WHERE k = 'data_at'").fetchone()
            data_at = row[0] if row else ""

        state = {} if args.refresh else load_state()
        existing = load_existing(data_path)
        existing_reports = [e for e in existing if is_report_id(e["id"])]
        existing_cves = [e for e in existing if e["id"].startswith("HB-CVE-")]
        seen_ids = {e["id"] for e in existing}

        weakness_counts: dict[str, int] = {}
        for e in existing_reports:
            cls = e["category"][0] if e.get("category") else "Unclassified"
            weakness_counts[cls] = weakness_counts.get(cls, 0) + 1

        after_id = int(state.get("max_report_id") or 0)
        ids = select_report_ids(conn, after_id, weakness_counts)
        cols = table_columns(conn, "reports")
        new_entries = build_report_entries(conn, ids, cols)
        new_entries = [e for e in new_entries if e["id"] not in seen_ids]

        cve_entries = build_cve_entries(conn)
        cve_entries = [e for e in cve_entries if e["id"] not in seen_ids]

        entries = existing_reports + new_entries + existing_cves + cve_entries
        n_new = len(new_entries) + len(cve_entries)
        if n_new == 0 and existing:
            print(f"hexbrain: no rows newer than report id {after_id} "
                  f"(data_at {data_at or 'n/a'}); {len(entries)} entries unchanged")
            return 0
        if not entries:
            print("hexbrain: conversion produced no entries; skipping")
            return 0

        ids_only = [e["id"] for e in entries]
        if len(ids_only) != len(set(ids_only)):
            raise SystemExit("hexbrain: duplicate entry ids")

        raw = json.dumps(entries, ensure_ascii=False, sort_keys=True).encode("utf-8")
        sha = hashlib.sha256(raw).hexdigest()
        meta = MANIFEST_META["hexbrain"]
        data_dir.mkdir(parents=True, exist_ok=True)
        (data_dir / "hexbrain.json").write_text(
            json.dumps({
                "source": "hexbrain",
                "title": meta["title"],
                "license": meta["license"],
                "license_url": meta["license_url"],
                "source_url": meta["source_url"],
                "retrieved_at": date.today().isoformat(),
                "sha256": sha,
                "entries": entries,
            }, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8", newline="\n")
        ingest_intel.MANIFEST_META["hexbrain"] = meta
        ingest_intel.update_manifest("hexbrain", sha, len(entries))

        max_id = conn.execute("SELECT COALESCE(MAX(id), 0) FROM reports").fetchone()[0]
        STATE.parent.mkdir(parents=True, exist_ok=True)
        STATE.write_text(json.dumps({
            "max_report_id": max_id,
            "data_at": data_at,
            "entries": len(entries),
            "generated_at": date.today().isoformat(),
        }, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"hexbrain: {len(entries)} entries ({len(existing_reports) + len(new_entries)} "
              f"reports, {len(existing_cves) + len(cve_entries)} cve_map; "
              f"{n_new} new), watermark report id {max_id}, data_at {data_at or 'n/a'}")
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
