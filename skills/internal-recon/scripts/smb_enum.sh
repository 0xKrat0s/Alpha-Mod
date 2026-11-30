#!/usr/bin/env bash
# internal-recon — smb_enum.sh: SMB share + user enumeration via enum4linux-ng
# or, when that is absent, impacket (the runtime image ships python3-impacket
# but NOT enum4linux-ng / smbclient / rpcclient — see reference.md).
#
# SCOPE / AUTHORIZATION: run only against systems you are explicitly authorized
# to test. Every target is verified against SCOPE_CIDRS before any connection.
# Out-of-scope targets abort with exit 3; missing SCOPE_CIDRS aborts with exit 4.
#
# Read-only by design: share/user/RPC enumeration only. No file writes to
# shares, no password guessing, no pass-the-hash execution, no secretsdump
# (that is an operator-approval step — see SKILL.md).
#
# Credentials (optional, never required): SMB_USER / SMB_PASS / SMB_DOMAIN env
# vars — use env vars, not argv, so passwords stay out of `ps` output.
# SMB_HASH accepts an NT hash (LM:NT or just NT) for pass-the-hash *listing*.
#
# Exit codes: 0 ok · 1 usage/runtime failure · 2 missing tool · 3 out of scope ·
#             4 SCOPE_CIDRS not set
set -euo pipefail

need() { command -v "$1" >/dev/null 2>&1 || { echo "MISSING TOOL: $1" >&2; exit 2; }; }
die() { local rc="$1"; shift; echo "FATAL: $*" >&2; exit "$rc"; }

usage() {
  cat <<EOF
usage: smb_enum.sh TARGET ... [-o OUTDIR]

Environment:
  SCOPE_CIDRS   required, comma-separated CIDR list the engagement is scoped to.
  SMB_USER/SMB_PASS/SMB_DOMAIN  optional authenticated enumeration (env, not argv)
  SMB_HASH      optional NT hash ('LM:NT' or 'NT') for pass-the-hash listing
  SMB_PORT      SMB port if non-standard (default 445)

Targets are hosts (IPs/hostnames) with SMB, e.g. from nmap_deep.sh hosts_open.txt.
EOF
}

echo "== smb_enum.sh — read-only SMB share/user enumeration =="

scope_check() {
  [ -n "${SCOPE_CIDRS:-}" ] || die 4 "SCOPE_CIDRS is not set — refusing to connect (exit 4)"
  python3 - "$@" <<'PY'
import os, sys, ipaddress, socket
scope = [ipaddress.ip_network(c.strip()) for c in os.environ["SCOPE_CIDRS"].split(",") if c.strip()]
bad = []
for t in sys.argv[1:]:
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(t))
    except (ValueError, socket.gaierror):
        print(f"OUT-OF-SCOPE (unresolvable): {t}", file=sys.stderr); bad.append(t); continue
    if not any(ip in s for s in scope):
        print(f"OUT-OF-SCOPE: {t} -> {ip}", file=sys.stderr); bad.append(t)
sys.exit(3 if bad else 0)
PY
}

outdir="recon_smb"; targets=()
while [ $# -gt 0 ]; do
  case "$1" in
    -o) outdir="${2:?-o needs a value}"; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) die 1 "unknown option: $1" ;;
    *) targets+=("$1") ;;
  esac
  shift
done
[ ${#targets[@]} -gt 0 ] || { usage >&2; exit 1; }

for t in "${targets[@]}"; do scope_check "$t"; done
echo "all targets in scope: ${targets[*]}"

mkdir -p "$outdir"
SUMMARY="$outdir/summary.md"
printf '# SMB enumeration (%s)\n\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$SUMMARY"

AUTH=() # credential env vars are inherited by child processes; never echoed
if [ -n "${SMB_USER:-}" ]; then
  AUTH=(--user "${SMB_DOMAIN:+${SMB_DOMAIN}\\}${SMB_USER}")
  echo "authenticated enumeration as ${SMB_DOMAIN:+$SMB_DOMAIN\\}${SMB_USER} (password/hash from env)"
else
  echo "no credentials: null-session / guest enumeration only (expected on hardened hosts)"
fi

# --- path A: enum4linux-ng (preferred; NOT in the runtime image by default) ----
E4L=""
for c in enum4linux-ng enum4linux-ng.py; do
  command -v "$c" >/dev/null 2>&1 && { E4L="$c"; break; }
done

if [ -n "$E4L" ]; then
  echo "-- path A: $E4L"
  for t in "${targets[@]}"; do
    echo "   scanning $t"
    # -A: all common checks, no aggressive options; read-only enumeration
    "$E4L" -A "${AUTH[@]:-}" -oJ "$outdir/${t//[:\/]/_}.json" "$t" \
      > "$outdir/${t//[:\/]/_}.log" 2>&1 || echo "   (partial/failed for $t — see log)"
  done
  echo "enum4linux-ng results written to $outdir/<host>.json"
  for j in "$outdir"/*.json; do
    [ -e "$j" ] || continue
    printf -- '- %s\n' "$(basename "$j")" >> "$SUMMARY"
  done

# --- path B: impacket fallback (python3-impacket, always in the image) --------
else
  echo "-- path B: impacket fallback (enum4linux-ng absent; installing it is an operator choice)"
  python3 -c 'import impacket' 2>/dev/null || die 2 "python3-impacket not importable"

  for t in "${targets[@]}"; do
    echo "   scanning $t"
    SMB_HOST="$t" SMB_PORT="${SMB_PORT:-445}" OUTDIR="$outdir" \
    python3 - "$t" <<'PY' >> "$outdir/impacket_enum.log" 2>&1 || echo "   (partial/failed for $t — see impacket_enum.log)"
import os, sys
from impacket import smbconnection

host = os.environ["SMB_HOST"]
port = int(os.environ.get("SMB_PORT", "445"))
user, pwd, dom = os.environ.get("SMB_USER", ""), os.environ.get("SMB_PASS", ""), os.environ.get("SMB_DOMAIN", "")
nt = os.environ.get("SMB_HASH", "").split(":")[-1]

def connect():
    s = smbconnection.SMBConnection(host, host, sess_port=port, preferredDialect=None)
    if nt:  # pass-the-hash listing
        from impacket.ntlm import compute_lmhash
        lm = compute_lmhash(pwd) if pwd else b"\x00" * 16
        s.login(user, pwd, dom, lmhash=lm, nthash=nt)
    else:
        s.login(user, pwd, dom)
    return s

def _s(b):  # impacket RPC string fields arrive as bytes on 0.10
    return b.decode("utf-8", "replace") if isinstance(b, (bytes, bytearray)) else str(b)

s = connect()
print(f"[{host}] connected: signing_required={s.isSigningRequired}")
try:
    print(f"[{host}] server os: {_s(s.getServerOS())} domain: {_s(s.getServerDomain())} name: {_s(s.getServerName())}")
except Exception:
    pass

print(f"--- shares on {host} (list only; no file reads, no writes) ---")
for sh in s.listShares():
    name = _s(bytes(sh["shi1_netname"]).rstrip(b"\x00"))
    remark = _s(bytes(sh["shi1_remark"]).rstrip(b"\x00"))
    kind = {0: "disk", 1: "print", 2: "dev", 3: "ipc", 2147483648: "temp"}.get(sh["shi1_type"], f"type{sh['shi1_type']}")
    if name == "IPC$":
        kind = "ipc"
    print(f"[{host}] share: {name!r:24} {kind:6} {remark}")
    if name == "SYSVOL":
        print(f"[{host}] SIGNAL: SYSVOL readable — check GPP cpassword / login scripts (see reference.md C)")

# SAMR user enumeration (null-session safe; read-only)
try:
    from impacket.dcerpc.v5 import samr, transport
    rpc = transport.SMBTransport(s.getRemoteHost(), filename=r"\samr", smb_connection=s).get_dce_rpc()
    rpc.connect()
    rpc.bind(samr.MSRPC_UUID_SAMR)
    handle = samr.hSamrConnect(rpc)["ServerHandle"]
    doms = samr.hSamrEnumerateDomainsInSamServer(rpc, handle)["Buffer"]["Buffer"]
    for d in doms:
        dname = _s(d["Name"])
        dhandle = samr.hSamrOpenDomain(rpc, handle, domainId=d["RelativeId"])["DomainHandle"]
        print(f"--- users in domain {dname!r} on {host} ---")
        resp = samr.hSamrEnumerateUsersInDomain(rpc, dhandle)
        for u in resp["Buffer"]["Buffer"]:
            rid, name, uac = u["RelativeId"], _s(u["Name"]), u["UserAccountControl"]
            flags = []
            if uac & 0x00200000: flags.append("dontreqpreauth(AS-REP?)")
            if uac & 0x0020: flags.append("pwdnotreq")
            if uac & 0x40000000 and uac & 0x10: flags.append("workstation-trust-acct")
            print(f"[{host}] user: {name!r:24} rid={rid:5} uac=0x{uac:08x} {' '.join(flags)}")
except Exception as e:
    print(f"[{host}] SAMR user enum unavailable: {e}")

s.logoff()
PY
  done
  grep -E '^\[' "$outdir/impacket_enum.log" > "$outdir/impacket_enum_findings.txt" 2>/dev/null || true
  echo "impacket findings in $outdir/impacket_enum_findings.txt"
  printf -- '- impacket_enum_findings.txt\n' >> "$SUMMARY"
fi

# --- optional: rpcdump for service surface (impacket wrapper, image-provided) --
if command -v impacket-rpcdump >/dev/null 2>&1; then
  for t in "${targets[@]}"; do
    impacket-rpcdump "$t" > "$outdir/rpcdump_${t//[:\/]/_}.log" 2>&1 || true
  done
  echo "rpcdump service lists written to $outdir/rpcdump_*.log"
fi

echo "DONE: output in $outdir/; review share remarks + user UAC flags against reference.md C (escalation signals)"
echo "NOTE: share *contents* (SYSVOL scripts, GPP files) are next-phase reads — list here, fetch deliberately, never recurse blindly"
