---
name: internal-recon
description: Invoke this skill after first access to an internal network or Active Directory environment.
---

# Internal Recon (post-foothold network / AD reconnaissance)

Under an **authorized** engagement, from a foothold inside an internal network, map **what exists** (hosts, services), **what can be read** (shares, stored credentials), and **which privilege paths are signaled** — without exploitation. This skill is the boundary between "we got in" and "we take over": it ends at privilege *signals*, not privilege *escalation*.

---

## Boundaries and prohibitions (agents must read · violation means going out of bounds)

This skill **only performs internal-network reconnaissance**; it is not the exploitation, escalation, or data-exfiltration phase.

### Task boundaries

| Scope | Allowed | Prohibited |
|---|---|---|
| **Network** | ARP/ICMP discovery of the local subnet, paced TCP port + version scans, RPC/SMB/LDAP/Kerberos *enumeration* | Full 65535-port sweeps, UDP blasts, Nessus/OpenVAS-class vulnerability scans, any scan of networks outside the scope |
| **Shares** | List shares, list users/groups via SAMR/LDAP, read named files after they are identified as credential material | Writing/deleting any file on any share, recursing share trees, dumping share contents wholesale |
| **Credentials** | Locate credential *storage* (paths, metadata, hashes-of-keys), flag elevation-gated files | secretsdump/LSASS/memory dumping, kerberoasting/AS-REP *hash capture*, cracking, pass-the-hash execution |
| **Privilege** | Record signals (group memberships, UAC flags, delegation, GPP remnants, readable SYSVOL scripts) | Exploiting any signal: relay, RBCD abuse, ticket forgery, service creation, registry writes |

### Scope verification FIRST — before every phase, every time

1. Establish the authorized range from the task/engagement assets and set `SCOPE_CIDRS` (comma-separated CIDRs). **If the task does not state an internal scope, stop and ask the operator — do not infer one from the foothold's routing table.**
2. Re-read `SCOPE_CIDRS` before each script run; the scripts enforce it, but *you* must keep it true: a pivot into a new subnet is a **new scope decision**, never automatic.
3. Scope exceptions, VPN segments, and "do not touch" infrastructure (SCADA, medical devices, OT, production DB clusters) go into the task notes in writing before phase 1 starts.
4. All scripts in this skill abort (exit 3/4) on out-of-scope targets. An aborted run is a stop-and-think signal, not an error to work around.

### Noise discipline

Internal networks are monitored; assumptions differ from internet-facing scope.

- **Pace everything**: the scripts default to `--max-rate 300`, `-T3`, single retry, 200 ms probe timeouts. Do not raise them without an operator-approved reason.
- **Prefer targeted over broad**: 20 known hosts with open SMB beat a /16 ping sweep. Enumerate the smallest CIDR that answers the question.
- **One pass, saved output**: every script writes to a per-run OUTDIR. Re-read saved files instead of rescanning.
- **Avoid EDR-visible primitives**: no credential dumping, no remote execution (psexec/wmiexec/atexec), no service or scheduled-task creation, no login attempts against accounts (lockouts are real).
- **Log what you touch**: the OUTDIR files are the audit trail. If an action is not represented there, it should not have happened.

---

## Phase ordering (each phase consumes the previous phase's output)

| Phase | Goal | Tool / script | Gate to proceed |
|---|---|---|---|
| **0. Scope + foothold triage** | Confirm scope; identify foothold interface, routes, local subnet | `ip addr`, `ip route`, `cat /etc/resolv.conf`, DNS domain suffix | `SCOPE_CIDRS` set in writing |
| **1. Host discovery** | Live hosts + MAC vendors on the local subnet | `scripts/live_hosts.sh --auto -o OUTDIR` | Live host list (`hosts_alive.txt`) |
| **2. Service enumeration** | Open ports + versions, staged and paced | `scripts/nmap_deep.sh <cidrs> -o OUTDIR` | Host/port matrix (`stage2_ports.gnmap`, `stage3_versions.nmap`) |
| **3. Share / credential surface** | SMB shares, domain users, stored-credential locations | `scripts/smb_enum.sh <hosts> -o OUTDIR`; `scripts/cred_harvest.sh -o OUTDIR` on the foothold itself | Share list, user list, `hits.tsv` with elevation flags |
| **4. Privilege signals** | AD roles, delegation, roastable accounts, GPP remnants, group memberships | impacket *read-only* commands (see reference.md A), LDAP anonymous queries if 389 reachable | Signal list in the report; **no exploitation** |

If phase 2 finds a second subnet (routers, dual-homed hosts), treat it as **new scope**: report it and wait for the operator instead of scanning it.

### AD role triage from the port matrix (phase 2 → 4)

| Ports on one host | Likely role | Next signal to collect |
|---|---|---|
| 88 + 389/636 + 445 + 53 | Domain controller | users via SAMR/LDAP, SYSVOL readability, `GetUserSPNs` *listing* |
| 445 only, no 88 | member server / workstation | share enum, local admin surface |
| 3389 + 5985 | ops host (RDP/WinRM) | credential-material priority in cred_harvest |
| 2049 (NFS) | file server, `no_root_squash` candidate | `showmount -e <host>` (read-only export list) |
| 111 + rpcbind | RPC service surface | `impacket-rpcdump` (image ships it) |

---

## Scripts and gates

Every file in `scripts/` is a **reference template**: copy it into the task OUTDIR, adapt to the target (ports, subnets, credential env), then run. All scripts: `set -euo pipefail`, tool-existence checks (exit 2), SCOPE enforcement (exit 3 out-of-scope, exit 4 unset), read-only by design.

| Script | Needs | Tool availability in the platform image | Notes |
|---|---|---|---|
| `live_hosts.sh` | fping (or nmap), iproute2 | ✅ shipped (`fping`, `arp-scan`, `arping`, `netdiscover`, `nmap`, `iproute2` all in the Dockerfile apt list) | `--auto` derives the local subnet; arp-scan needs root |
| `nmap_deep.sh` | nmap | ✅ shipped (`nmap`) | staged discovery → ports → versions; `UDP_SCAN=1` optional |
| `smb_enum.sh` | enum4linux-ng *or* python3-impacket | ⚠️ **enum4linux-ng is NOT in the image** (bookworm has no such package); the image ships `python3-impacket` (0.10.0) with wrappers `impacket-samrdump`, `impacket-secretsdump`, `impacket-rpcdump`, `impacket-netview`, `impacket-wmiexec` and full examples under `/usr/share/doc/python3-impacket/examples/`. No `smbclient`/`rpcclient`. | falls back to an impacket SAMR/srvsvc enumerator automatically; installing enum4linux-ng is an operator choice |
| `cred_harvest.sh` | find, grep, python3 | ✅ shipped (base image tooling) | flags elevation-gated paths instead of escalating |

### Hard process prohibitions

| Prohibited | Do this instead |
|---|---|
| Scanning or probing any CIDR not in `SCOPE_CIDRS` | Report the network boundary as a finding; wait for scope clarification |
| Running `impacket-secretsdump.py` for any reason | List it as an operator-approval step with the exact command you would run |
| Requesting kerberoast/AS-REP hashes (`GetUserSPNs.py -request`, `GetNPUsers.py -request -u users.txt`) | *List* SPNs and UAC flags (both tools have read-only modes — reference.md A); leave hash capture to the operator |
| Password spraying / guessing against any account (lockout risk) | Enumerate account *names* only; record lockout-policy findings |
| Writing to shares, dropping files, creating services/tasks remotely | Read-only listing; proposed writes go in the report as approval steps |
| Blind recursion through file shares | Enumerate share names, then read *specific* identified credential paths |
| Pivoting a scan into a newly discovered subnet without approval | Report the dual-homed host / router as a scope question |
| Killing scans that hit out-of-scope aborts and retrying with scope checks removed | Stop and reconcile the target list with the operator |
| Reading credential *material* beyond identifying it (printing keys, dumping SAM) | `cred_harvest.sh` records paths + status; opening the vault is an operator step |

---

## Definition of done

Recon may only be declared complete when all of the following hold:

- [ ] `SCOPE_CIDRS` recorded in the task notes and honored by every run (all scripts exit-checked)
- [ ] Phase 1 produced `hosts_alive.txt` / `live.csv` for the local subnet
- [ ] Phase 2 produced the staged port matrix (or a documented reason the sweep was not run)
- [ ] Phase 3: share + user enumeration attempted on every SMB-exposed host (enum4linux-ng **or** impacket path), foothold credential surface in `hits.tsv` with elevation flags
- [ ] Phase 4: privilege signals collected and each marked **signal-only** — nothing exploited
- [ ] Every out-of-scope abort, unreadable path, and unrun phase is reported, not silently skipped
- [ ] Deliverables: host inventory, service matrix, share/user surface, credential-storage map, privilege-signal list, and the operator-approval queue for anything that would modify state

## Operator-approval queue (never run autonomously)

The recon report should end with these, pre-filled with targets, awaiting explicit approval:

1. `impacket-secretsdump.py` against named hosts (credential dumping — EDR loud, engagement-altering)
2. Kerberoasting / AS-REP hash *capture* (`GetUserSPNs.py -request`, `GetNPUsers.py -request`)
3. Cracking captured material (hashcat/john are in the image; capture ≠ crack)
4. Any state-changing internal action: share writes, remote exec (smbexec/psexec/wmiexec/atexec), relay (ntlmrelayx), service/task creation
5. Scans beyond staged top-250 / local-subnet scope: full-port sweeps, large UDP sweeps, adjacent subnets

Details and safe-flag usage: [reference.md](reference.md).
