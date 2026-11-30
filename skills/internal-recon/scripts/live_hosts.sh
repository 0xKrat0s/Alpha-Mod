#!/usr/bin/env bash
# internal-recon — live_hosts.sh: fast read-only host discovery on the local subnet.
#
# SCOPE / AUTHORIZATION: run only against networks you are explicitly authorized
# to test. Every target is verified against SCOPE_CIDRS (comma-separated CIDRs,
# e.g. SCOPE_CIDRS="10.10.10.0/24") before any packet is sent. Out-of-scope
# targets abort with exit 3. A missing SCOPE_CIDRS aborts with exit 4.
#
# Read-only by design: ICMP/ARP/ping probes and an ARP-cache read only. No port
# scans, no exploitation, no writes. Sweeping beyond one /24, or any scan of
# production subnets, is an operator-approval step (see SKILL.md).
#
# Exit codes: 0 ok · 1 usage/runtime failure · 2 missing tool · 3 out of scope ·
#             4 SCOPE_CIDRS not set
set -euo pipefail

need() { command -v "$1" >/dev/null 2>&1 || { echo "MISSING TOOL: $1 (install or use a fallback)" >&2; exit 2; }; }
die() { local rc="$1"; shift; echo "FATAL: $*" >&2; exit "$rc"; }

usage() {
  cat <<EOF
usage: live_hosts.sh [--auto | CIDR ...] [-o OUTDIR]

Environment:
  SCOPE_CIDRS   required, comma-separated CIDR list the engagement is scoped to.
                Example: SCOPE_CIDRS="10.10.10.0/24,10.10.11.0/24"

Targets:
  --auto        derive the locally attached subnet(s) from 'ip -4 route', then
                intersect with SCOPE_CIDRS; anything outside scope is dropped.
  CIDR ...      explicit CIDRs (each must fall inside SCOPE_CIDRS)
  -o OUTDIR     output directory (default: recon_live)
EOF
}

echo "== live_hosts.sh — read-only local subnet discovery =="

# --- scope gate: every CIDR we will probe must sit inside SCOPE_CIDRS --------
scope_check() { # exits 3 listing any out-of-scope CIDRs
  [ -n "${SCOPE_CIDRS:-}" ] || die 4 "SCOPE_CIDRS is not set — refusing to send probes (exit 4)"
  python3 - "$@" <<'PY'
import os, sys, ipaddress
scope = [ipaddress.ip_network(c.strip()) for c in os.environ["SCOPE_CIDRS"].split(",") if c.strip()]
bad = []
for t in sys.argv[1:]:
    try:
        net = ipaddress.ip_network(t, strict=False)
    except ValueError:
        print(f"OUT-OF-SCOPE (unparseable): {t}", file=sys.stderr); bad.append(t); continue
    if not any(net.subnet_of(s) for s in scope):
        print(f"OUT-OF-SCOPE: {t}", file=sys.stderr); bad.append(t)
sys.exit(3 if bad else 0)
PY
}

mode=""; outdir="recon_live"; cidrs=()
while [ $# -gt 0 ]; do
  case "$1" in
    --auto) mode=auto ;;
    -o) outdir="${2:?-o needs a value}"; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) die "unknown option: $1" ;;
    *) cidrs+=("$1") ;;
  esac
  shift
done

if [ "$mode" = "auto" ]; then
  need ip
  # Primary: the interface's own address/prefix (that IS the attached subnet).
  mapfile -t cidrs < <(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | grep -E '^[0-9].*/' | sort -u)
  if [ ${#cidrs[@]} -eq 0 ]; then
    # Fallback: link-scoped routes with a sane prefix (>= /16; skips /1-style route aggregation)
    mapfile -t cidrs < <(ip -4 -o route show scope link 2>/dev/null | awk '{print $1}' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/(1[6-9]|2[0-9]|3[0-2])$' | sort -u)
  fi
  [ ${#cidrs[@]} -gt 0 ] ||  die 1 "could not derive a local subnet — pass explicit CIDRs"
  echo "auto-derived subnet candidate(s): ${cidrs[*]}"
fi
[ ${#cidrs[@]} -gt 0 ] || { usage >&2; exit 1; }
[ -n "${SCOPE_CIDRS:-}" ] || die 4 "SCOPE_CIDRS is not set — refusing to send probes (exit 4)"

# Drop anything outside scope BEFORE probing
keep=()
for c in "${cidrs[@]}"; do
  if scope_check "$c" 2>/dev/null; then keep+=("$c"); else echo "dropping out-of-scope target: $c" >&2; fi
done
[ ${#keep[@]} -gt 0 ] || { echo "OUT-OF-SCOPE: no target falls inside SCOPE_CIDRS" >&2; exit 3; }
cidrs=("${keep[@]}")
echo "in-scope probe list: ${cidrs[*]}"

mkdir -p "$outdir"

# --- probe -------------------------------------------------------------------
# Preferred: fping (fast, no root). Fallback: nmap -sn. ARP enrichment is a
# read-only cache dump; arp-scan only when root. Every step optional.
alive="$outdir/hosts_alive.txt"
: > "$alive"
if command -v fping >/dev/null 2>&1; then
  # -r 1 -t 200: one retry, 200 ms timeout — quick and low-noise
  fping -aq -r 1 -t 200 "${cidrs[@]}" >> "$alive" || true
elif command -v nmap >/dev/null 2>&1; then
  nmap -sn -T3 --max-retries 1 -oG - "${cidrs[@]}" 2>/dev/null | awk '/Up$/{print $2}' >> "$alive" || true
else
  die 2 "neither fping nor nmap available"
fi
n_alive=$(wc -l < "$alive")

need ip
ip neigh show > "$outdir/arp_table.txt" 2>/dev/null || : > "$outdir/arp_table.txt"
if command -v arp-scan >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
  arp-scan --localnet --quiet >> "$outdir/arp_scan.txt" 2>/dev/null || true
  echo "arp-scan ran (root); results in $outdir/arp_scan.txt"
else
  echo "arp-scan skipped ($([ "$(id -u)" -eq 0 ] && echo 'tool absent' || echo 'needs root')); ARP cache in $outdir/arp_table.txt"
fi

# live.csv: <ip>,<mac>,<state> joined from the ARP cache; plain list as fallback
if [ -s "$outdir/arp_table.txt" ]; then
  python3 - "$outdir" <<'PY'
import csv, sys
outdir = sys.argv[1]
mac = {}
for line in open(f"{outdir}/arp_table.txt"):
    p = line.strip().split()
    # `ip neigh` format: <ip> dev <if> lladdr <mac> <STATE>
    if len(p) >= 6 and p[3] == "lladdr":
        mac[p[0]] = (p[4].lower(), p[5])
    elif len(p) >= 4:
        mac.setdefault(p[0], ("-", p[-1]))
with open(f"{outdir}/live.csv", "w", newline="") as f:
    w = csv.writer(f, lineterminator="\n")
    for ip in open(f"{outdir}/hosts_alive.txt"):
        ip = ip.strip().rstrip("\r")
        if ip:
            m, s = mac.get(ip, ("-", "-"))
            w.writerow([ip, m, s])
PY
else
  cp "$alive" "$outdir/live.csv"
fi

echo "DONE: $n_alive live host(s); output in $outdir/ (hosts_alive.txt, live.csv, arp_table.txt)"
