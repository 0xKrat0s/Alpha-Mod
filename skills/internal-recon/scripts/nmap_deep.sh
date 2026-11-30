#!/usr/bin/env bash
# internal-recon — nmap_deep.sh: staged, paced TCP service/version sweeps.
#
# SCOPE / AUTHORIZATION: run only against networks you are explicitly authorized
# to test. Every target CIDR/host is verified against SCOPE_CIDRS before any
# packet is sent. Out-of-scope targets abort with exit 3; missing SCOPE_CIDRS
# aborts with exit 4.
#
# Read-only by design: SYN/-sT connects, version probes and (opt-in) safe-category
# NSE only. No vulnerability scripts, no brute force, no exploitation. Full-port
# scans (-p-), UDP sweeps and everything outside this script are operator-approval
# steps (see SKILL.md).
#
# Stages (each writes its own file, so a killed run keeps prior progress):
#   1. discovery   nmap -sn on in-scope CIDRs            -> stage1_discovery.gnmap
#   2. ports       top-250 TCP per live host, paced      -> stage2_ports
#   3. versions    --version-light on open ports only    -> stage3_versions
#
# Exit codes: 0 ok · 1 usage/runtime failure · 2 missing tool · 3 out of scope ·
#             4 SCOPE_CIDRS not set
set -euo pipefail

need() { command -v "$1" >/dev/null 2>&1 || { echo "MISSING TOOL: $1" >&2; exit 2; }; }
die() { local rc="$1"; shift; echo "FATAL: $*" >&2; exit "$rc"; }

usage() {
  cat <<EOF
usage: nmap_deep.sh CIDR_or_host [...][-o OUTDIR] [--udp]

Environment:
  SCOPE_CIDRS   required, comma-separated CIDR list the engagement is scoped to.
  MAX_RATE      packets/second pacing cap (default 300). Lower it for production
                networks; never raise it without operator approval.
  UDP_SCAN=1    add a paced top-100 UDP sweep (slow; minutes per host)

Options:
  -o OUTDIR     output directory (default: recon_nmap)
  --udp         same as UDP_SCAN=1
EOF
}

echo "== nmap_deep.sh — staged service/version enumeration =="

scope_check() {
  [ -n "${SCOPE_CIDRS:-}" ] || die 4 "SCOPE_CIDRS is not set — refusing to scan (exit 4)"
  python3 - "$@" <<'PY'
import os, sys, ipaddress
scope = [ipaddress.ip_network(c.strip()) for c in os.environ["SCOPE_CIDRS"].split(",") if c.strip()]
bad = []
for t in sys.argv[1:]:
    try:
        net = ipaddress.ip_network(t if "/" in t else f"{t}/32", strict=False)
    except ValueError:
        print(f"OUT-OF-SCOPE (unparseable): {t}", file=sys.stderr); bad.append(t); continue
    if not any(net.subnet_of(s) for s in scope):
        print(f"OUT-OF-SCOPE: {t}", file=sys.stderr); bad.append(t)
sys.exit(3 if bad else 0)
PY
}

outdir="recon_nmap"; udp=0; targets=()
while [ $# -gt 0 ]; do
  case "$1" in
    -o) outdir="${2:?-o needs a value}"; shift ;;
    --udp) udp=1 ;;
    -h|--help) usage; exit 0 ;;
    -*) die 1 "unknown option: $1" ;;
    *) targets+=("$1") ;;
  esac
  shift
done
[ ${#targets[@]} -gt 0 ] || { usage >&2; exit 1; }

# Scope gate: refuse out-of-scope targets (drop is NOT ok here — a typo must stop the run)
for t in "${targets[@]}"; do scope_check "$t"; done
echo "all targets in scope: ${targets[*]}"

MAX_RATE="${MAX_RATE:-300}"
case "$MAX_RATE" in *[!0-9]*|"") die 1 "MAX_RATE must be an integer" ;; esac

need nmap
[ "$(id -u)" -eq 0 ] && SYN="-sS" || SYN="-sT"   # unprivileged fallback: connect scan
echo "scan type: ${SYN} (root=$([ "$(id -u)" -eq 0 ] && echo yes || echo no)); MAX_RATE=${MAX_RATE}/s"
mkdir -p "$outdir"

# --- stage 1: discovery -------------------------------------------------------
if [ ! -s "$outdir/stage1_discovery.gnmap" ]; then
  echo "-- stage 1: discovery (-sn)"
  nmap -sn -T3 --max-retries 1 "${targets[@]}" -oG "$outdir/stage1_discovery.gnmap" || true
fi
mapfile -t live < <(awk '/Status: Up/{print $2}' "$outdir/stage1_discovery.gnmap" 2>/dev/null | sort -u)
[ ${#live[@]} -gt 0 ] || { echo "no live hosts found — nothing to scan"; exit 0; }
echo "live hosts: ${#live[@]}"

# --- stage 2: paced port sweep -------------------------------------------------
# Top 250 TCP covers the common internal surface (RPC, SMB, LDAP, Kerberos,
# WinRM, DBs, RDP, NFS) without a full 65535 sweep. --max-rate + --max-retries 1
# keeps the packet budget low; -Pn because stage 1 already confirmed liveness.
if [ ! -s "$outdir/stage2_ports.gnmap" ]; then
  echo "-- stage 2: top-250 TCP (${SYN}, paced)"
  nmap "$SYN" -Pn --top-ports 250 -T3 --max-rate "$MAX_RATE" --max-retries 1 \
    --open -oA "$outdir/stage2_ports" "${live[@]}" || true
fi
mapfile -t open_hosts < <(awk -F'\t' '/Ports/ && /open\//{split($1,a," "); print a[2]}' "$outdir/stage2_ports.gnmap" 2>/dev/null | sort -u)

if [ "$udp" = "1" ]; then
  echo "-- stage 2b: top-100 UDP (slow, paced)"
  nmap -sU -Pn --top-ports 100 -T2 --max-rate "$MAX_RATE" --max-retries 1 \
    --open -oA "$outdir/stage2_ports_udp" "${live[@]}" || true
fi

# --- stage 3: version fingerprints on confirmed-open ports --------------------
if [ ${#open_hosts[@]} -gt 0 ]; then
  echo "-- stage 3: service/version on ${#open_hosts} host(s) with open ports"
  nmap "$SYN" -Pn -sV --version-light --version-intensity 2 -T3 \
    --max-rate "$MAX_RATE" --max-retries 1 \
    -oA "$outdir/stage3_versions" "${open_hosts[@]}" || true
else
  echo "no open TCP ports found in stage 2"
fi

# --- stage 4: opt-in safe NSE --------------------------------------------------
# Disabled by default: even 'safe' scripts touch services. Operator may run:
#   nmap -sV --script=safe -oA OUTDIR/stage5_nse_safe -iL OUTDIR/hosts_open.txt

awk -F'\t' '/Ports/ && /open\//{split($1,a," "); print a[2]}' "$outdir/stage2_ports.gnmap" > "$outdir/hosts_open.txt" 2>/dev/null || : > "$outdir/hosts_open.txt"
echo "DONE: staged output in $outdir/ (stage1_discovery, stage2_ports, stage3_versions*.nmap/.gnmap, hosts_open.txt)"
echo "NEXT: feed hosts_open.txt to smb_enum.sh; review stage3_versions for AD roles (Kerberos 88, LDAP 389/636, GC 3268, WinRM 5985/5986)"
