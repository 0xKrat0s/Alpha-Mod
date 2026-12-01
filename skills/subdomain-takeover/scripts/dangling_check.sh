#!/usr/bin/env bash
# subdomain-takeover — dangling_check.sh: read-only CNAME/A resolution to find
# dangling DNS records (victim record pointing at a decommitted third-party host).
#
# SCOPE / AUTHORIZATION: run *** only against subdomains of apex domains you are
# explicitly authorized to test. Every input subdomain is verified against
# SCOPE_DOMAINS (comma-separated apexes, e.g. SCOPE_DOMAINS="example.com") before
# any DNS query is sent. Out-of-scope entries abort with exit 3; a missing
# SCOPE_DOMAINS aborts with exit 4.
#
# Read-only by design: dig CNAME/A/AAAA queries only, paced (DQUERY_SLEEP, default
# 0.2s). No zone transfers, no record writes, no brute forcing.
#
# Exit codes: 0 ok · 1 usage/runtime failure · 2 missing tool · 3 out of scope ·
#             4 SCOPE_DOMAINS not set
set -euo pipefail

need() { command -v "$1" >/dev/null 2>&1 || { echo "MISSING TOOL: $1 (install or use a fallback)" >&2; exit 2; }; }
die() { local rc="$1"; shift; echo "FATAL: $*" >&2; exit "$rc"; }

usage() {
  cat <<EOF
usage: dangling_check.sh SUBS_FILE [-o OUTDIR]

Environment:
  SCOPE_DOMAINS  required, comma-separated apex domains the engagement is scoped
                 to. Example: SCOPE_DOMAINS="example.com,example.org"
  OUTDIR         output directory (default: recon_takeover; -o overrides)
  DQUERY_SLEEP   seconds between dig queries (default: 0.2)

Input:
  SUBS_FILE      one subdomain per line (e.g. subfinder -passive output, or the
                 subdomain list produced by the bbot-recon skill)

Outputs (in OUTDIR):
  cnames.tsv     sub <TAB> target <TAB> status   (status: RESOLVES | NO_ADDR)
  dangling.txt   subs whose CNAME target has no address record (Phase 2 input)
  nodata.txt     subs with neither a CNAME nor an address record (not takeover
                 surface; kept for the report only)
EOF
}

echo "== dangling_check.sh — read-only dangling-record detection =="

subs_file=""
outdir="recon_takeover"
while [ $# -gt 0 ]; do
  case "$1" in
    -o) outdir="${2:?-- -o needs a value}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    -*) die 1 "unknown flag: $1" ;;
    *) [ -z "$subs_file" ] || die 1 "only one SUBS_FILE argument"; subs_file="$1"; shift ;;
  esac
done
[ -n "$subs_file" ] || { usage; die 1 "SUBS_FILE is required"; }
[ -f "$subs_file" ] || die 1 "input file not found: $subs_file"
[ -n "${SCOPE_DOMAINS:-}" ] || die 4 "SCOPE_DOMAINS is not set — refusing to send queries (exit 4)"
need dig

# --- scope gate: every subdomain must sit under a SCOPE_DOMAINS apex ----------
# exit 3 listing any out-of-scope entries.
mapfile -t subs < <(grep -vE '^\s*(#|$)' "$subs_file" | sort -u)
[ ${#subs[@]} -gt 0 ] || die 1 "no subdomains in $subs_file"
bad=0
for s in "${subs[@]}"; do
  ok=0
  # lowercase, strip a trailing dot so "sub.EXAMPLE.com." normalizes
  low="${s%.}"; low="${low,,}"
  IFS=',' read -r -a apexes <<< "$SCOPE_DOMAINS"
  for a in "${apexes[@]}"; do
    a="${a#.}"; a="${a,,}"; a="${a## }"; a="${a%% }"
    [ -n "$a" ] || continue
    case "$low" in
      "$a"|*."$a") ok=1; break ;;
    esac
  done
  if [ "$ok" -eq 0 ]; then
    echo "OUT-OF-SCOPE: $s" >&2
    bad=$((bad + 1))
  fi
done
if [ "$bad" -gt 0 ]; then
  die 3 "$bad out-of-scope entr${bad:+y/ies} — aborting (exit 3). Fix the input list or widen SCOPE_DOMAINS."
fi

mkdir -p "$outdir"
tsv="$outdir/cnames.tsv"
: > "$tsv"
: > "$outdir/dangling.txt"
: > "$outdir/nodata.txt"

# resolve_target TARGET -> prints RESOLVES if the target has an A/AAAA record,
# NO_ADDR otherwise. dig +short A already follows CNAME chains at the target.
resolve_target() {
  local t="$1" addr=""
  addr="$(dig +short A "$t" 2>/dev/null || true)"
  [ -n "$addr" ] || addr="$(dig +short AAAA "$t" 2>/dev/null || true)"
  [ -n "$addr" ] && echo RESOLVES || echo NO_ADDR
}

n=0
dangling=0
nodata=0
for s in "${subs[@]}"; do
  n=$((n + 1))
  cname="$(dig +short CNAME "$s" 2>/dev/null | head -1 || true)"
  sleep "${DQUERY_SLEEP:-0.2}"
  if [ -n "$cname" ]; then
    status="$(resolve_target "$cname")"
    sleep "${DQUERY_SLEEP:-0.2}"
    printf '%s\t%s\t%s\n' "$s" "$cname" "$status" >> "$tsv"
    if [ "$status" = "NO_ADDR" ]; then
      echo "$s" >> "$outdir/dangling.txt"
      dangling=$((dangling + 1))
    fi
  else
    addr="$(dig +short A "$s" 2>/dev/null | head -1 || true)"
    sleep "${DQUERY_SLEEP:-0.2}"
    if [ -z "$addr" ]; then
      echo "$s" >> "$outdir/nodata.txt"
      nodata=$((nodata + 1))
      printf '%s\t-\tNO_ADDR\n' "$s" >> "$tsv"
    else
      printf '%s\tA:%s\tRESOLVES\n' "$s" "$addr" >> "$tsv"
    fi
  fi
done

echo "DONE: $n subs checked -> $dangling dangling, $nodata no-data; output in $outdir/"
echo "next: fingerprint_takeover.py $outdir/dangling.txt $outdir"
