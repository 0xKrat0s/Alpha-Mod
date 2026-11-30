# internal-recon — reference manual

Impacket cheat-sheet (safe flags), common internal/AD ports, and the privilege-signal list. Everything here assumes the platform runtime image: Debian bookworm with `python3-impacket` **0.10.0**, `nmap`, `fping`/`arp-scan`/`arping`/`netdiscover`, `iproute2`, `nfs-common` (`showmount`), `hashcat`/`hydra`/`john`. **Not in the image**: `enum4linux-ng` (Kali-only package), `smbclient`, `rpcclient`, `crackmapexec` — install manually if the operator wants them, otherwise use the impacket paths below.

## A. Impacket cheat-sheet

### Where the tools live in the image

| Form | Paths | Tools |
|---|---|---|
| `/usr/bin` wrappers | direct call | `impacket-samrdump`, `impacket-secretsdump`, `impacket-rpcdump`, `impacket-netview`, `impacket-wmiexec` |
| example scripts | `python3 /usr/share/doc/python3-impacket/examples/<name>.py` | `lookupsid.py`, `GetNPUsers.py`, `GetUserSPNs.py`, `GetADUsers.py`, `findDelegation.py`, `machine_role.py`, `getArch.py`, `smbclient.py`, `reg.py`, `ntfs-read.py`, … |
| Python API | `from impacket import smbconnection` / `impacket.dcerpc.v5.samr` | used by `scripts/smb_enum.sh` (shares via srvsvc, users via SAMR) |

Read-only convention: `[domain/]user:password@host` targets, `-dc-ip <ip>` for Kerberos-heavy tools, and prefer env vars over argv for credentials (they leak into `ps`).

### Enumeration (recon phase — run freely within scope)

| Command | What it gets | Notes |
|---|---|---|
| `python3 /usr/share/doc/python3-impacket/examples/lookupsid.py -no-pass 'domain/user@dc-ip' -dc-ip dc-ip` | SID/username resolution (RID cycling) | RID iteration is chatty; keep the range small (default covers a few hundred RIDs). Safe flags: `-no-pass` with a ccache, or explicit creds; never pair with `-u userfile` mass runs without approval. |
| `impacket-samrdump 'domain/user:pass@dc-ip'` | Full SAMR user dump (names, RIDs, UAC flags) | Read-only. Null-session works only against misconfigured/legacy hosts. |
| `python3 /usr/share/doc/python3-impacket/examples/GetUserSPNs.py domain/user:pass -dc-ip DC` | SPN **listing** (service accounts) | Listing = recon. **`-request` is NOT recon** (captures crackable TGSes — operator approval). Same for `-request-user`. |
| `python3 /usr/share/doc/python3-impacket/examples/GetNPUsers.py domain/ -usersfile users.txt -dc-ip DC` | AS-REP-roastable account **check** (dontreqpreauth) | Without `-request` it needs no password material. **`-request` captures hashes — operator approval.** |
| `python3 /usr/share/doc/python3-impacket/examples/GetADUsers.py domain/user:pass -all -dc-ip DC` | All domain users via LDAP/Kerberos | Read-only listing. |
| `python3 /usr/share/doc/python3-impacket/examples/findDelegation.py domain/user:pass -dc-ip DC` | Delegation relationships (unconstrained/constrained/RBCD) | Pure LDAP read; the #1 privilege-path signal. |
| `python3 /usr/share/doc/python3-impacket/examples/machine_role.py domain/user:pass@host` | Host role (workstation/server/DC) via RPC | Read-only. |
| `impacket-rpcdump host` | RPC endpoint map (endpoint mapper dump) | Installed in the image. Read-only; useful on 135/593. |
| `impacket-netview domain/user:pass -dc-ip DC` | Session/share/netlogon view of hosts | Read-only by default; skip `-d` (delete)/exec flags. |
| `python3 /usr/share/doc/python3-impacket/examples/getArch.py host` | 32/64-bit architecture via RPC | Read-only; handy before choosing tooling (recon-report note). |
| `python3 /usr/share/doc/python3-impacket/examples/smbclient.py domain/user:pass@host` | Interactive SMB | Use `shares`, `ls` sparingly on named paths; `get` only identified credential files. |
| `showmount -e host` | NFS export list | nfs-common is in the image; exports + `no_root_squash` are a finding, not an exploit. |
| `python3 /usr/share/doc/python3-impacket/examples/ntfs-read.py //host/C$` | Read NTFS volume via admin share | Only with approved credentials and explicit operator sign-off — this reads *everything*. |

### Credential dumping — operator-approval queue, never autonomous

| Command | Risk | If approved, safer variants |
|---|---|---|
| `impacket-secretsdump.py domain/user:pass@dc-ip` | DCSync: dumps all NTLM hashes — EDR-alerting, engagement-altering | `-just-dc-ntlm` (skips Kerberos keys/LSAES); avoid `-use-vss` (creates shadow copies = state change); `-just-dc-user <user>` for single targets |
| `impacket-secretsdump.py -sam -security SYSTEM@host` | Local SAM via admin share | `-sam` remote-SAM read is quieter than registry-hive dumping; still approval-gated |
| `impacket-wmiexec` / `psexec.py` / `atexec.py` / `smbexec.py` | Remote execution — never recon | List in the approval queue with the exact command |
| `mimikatz.py`, `ntlmrelayx.py`, `ticketer.py`, `goldenPac.py`, `raiseChild.py` | Exploitation/relay/forgery | Out of scope for this skill entirely |

`Get-GPPPassword.py` (SYSVOL Group Policy Preferences) is a **read** of public share content and a classic recon-phase find; the script decrypts the cpassword AES key locally (key is public/MS-published). Running it is acceptable recon on an in-scope DC; treat recovered passwords as findings, not leverage.

## B. Common ports table (internal / AD)

| Port | Service | Enum tool / signal |
|---|---|---|
| 53 TCP/UDP | DNS | `dnsutils` zone attempts (AXFR = finding); DC DNS often leaks subdomains |
| 88 TCP | Kerberos | Host is a DC or domain member; enables SPN tools (GetUserSPNs listing) |
| 111 TCP/UDP | rpcbind | `rpcinfo -p host`; NFS/RPC surface |
| 135 TCP | RPC endpoint mapper | `impacket-rpcdump host` |
| 139 TCP | NetBIOS Session | legacy SMB1 hosts, old estate signal |
| 389 / 636 TCP | LDAP / LDAPS | anonymous bind attempts (read-only), `GetADUsers -all` |
| 445 TCP | SMB | `scripts/smb_enum.sh`; share + SAMR user enum |
| 464 TCP/UDP | Kerberos password change | rarely recon-relevant; note only |
| 445 + 88 on same host | Domain controller | SYSVOL/NETLOGON readability check, GPP sweep |
| 2049 TCP | NFS | `showmount -e`; `no_root_squash` = high-value finding |
| 3268 / 3269 TCP | Global Catalog | forest-wide LDAP queries (read-only) |
| 1433 / 3306 / 5432 | MSSQL / MySQL / Postgres | version banner only; no default-credential guessing without approval |
| 3389 TCP | RDP | `rdp_check.py` (auth check, no login) — image: examples dir |
| 5985 / 5986 TCP | WinRM | signal only: remote-management surface, do not exec |
| 9389 TCP | AD Web Services | ADWS-capable DC (PowerShell AD module could query — approval) |
| 47001 TCP | WinRM 2.0 listener | same signal as 5985 |
| 49664–49697, 49152–65535 | Dynamic RPC | `impacket-rpcdump` on individual ports if needed |

LDAP anonymous reads (`ldapsearch -x -H ldap://dc -b ''`) succeed on many default configs and are read-only — worth one attempt per DC.

## C. Escalation signal list (collect, never exploit)

Record each of these as a **signal** with evidence (command + output path). Exploitation is always an operator-approval step.

| Signal | Where you see it | Why it matters |
|---|---|---|
| **GPP cpassword** in SYSVOL XML | `\\dc\SYSVOL\<domain>\Policies\*\Machine/Preferences/` | Group Policy Preferences ship an AES key baked into MS documentation → plaintext passwords (see `Get-GPPPassword.py`) |
| **AS-REP roastable** accounts | SAMR/LDAP UAC flag `DONT_REQ_PREAUTH` (0x400000) | `GetNPUsers` captures crackable AS-REPs — approval step |
| **Kerberoastable** service accounts | SPN list where account is privileged (admins, svc-* naming) | `GetUserSPNs -request` = approval step |
| **Unconstrained delegation** | `findDelegation.py` / LDAP `userAccountControl` 0x80000 (TRUSTED_FOR_DELEGATION) | DC-adjacent compromise paths |
| **Resource-based constrained delegation** (RBCD) | `findDelegation.py`, `msDS-AllowedToActOnBehalfOfOtherIdentity` | write-what-where if you control a listed principal |
| **LAPS-readable** | LDAP `ms-Mcs-AdmPwd` on computer objects | readable local-admin passwords if your user has the ACL |
| **gMSA password readable** | `msDS-GroupMSAMemberships` includes your principal | structured read of service-account secrets — approval |
| **Account operators / backup / server operators / DnsAdmins** membership | `net rpc group` equivalent via SAMR/LDAP group reads | classic path-to-DA groups; membership listing is recon |
| **Password-not-required / never-expires** UAC flags | SAMR dump flags (`PASSWD_NOTREQD` 0x20) | weak-account surface for (approval-gated) later phases |
| **Pre-Windows-2000 Compatible Access** includes Authenticated Users | default-access misconfig | read-only everyone-readable user attributes |
| **SYSVOL scripts / scheduled-task XML readable** | NETLOGON & SYSVOL share listing | scripts often embed service credentials |
| **NFS `no_root_squash` / world-exported** | `showmount -e` | root-equivalent file access vectors |
| **AutoLogon / unattend.xml credentials** | `cred_harvest.sh` hits on foothold; admin-share Unattend paths | plaintext local/domain credentials stored in config |
| **Cached service credentials in configs** (web.config, .env, docker-compose) | `cred_harvest.sh` pass 2 | lateral-movement material; verify before reporting |
| **Signed SMB/LDAP optional** (signing not required) | smb_enum.sh signing flag output | relay-ability signal — *reporting* only; relaying is approval-gated |
| **Dual-homed hosts / unexpected routes** | `ip route`, nmap stage 2 | new subnets = scope questions, not scan targets |

Report format for signals: one line each — `SIGNAL: <type> on <host/principal> — evidence: <outfile> — next step (approval): <exact command>`.
