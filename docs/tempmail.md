# Disposable mailboxes (temp-mail) for account-creation flows

Workers get three tools over the **mail.tm** free API (`https://api.mail.tm`, no
key needed) so a task that must *register an account on a target* can do the
whole flow autonomously: create a throwaway mailbox → sign up on the target with
that address → receive the verification mail → extract the OTP code or
verification link → complete the signup. This powers the `otp-auth-flow` skill
and account-creation tasks.

## Tools

| Tool | Input | Returns |
|---|---|---|
| `tempmail_create` | `force` (bool, optional) | the mailbox `{address, created_at, existed, expires_note}` — **never the password** |
| `tempmail_inbox` | `wait_seconds` (0–120) | `{address, count, messages[{id, from, subject, intro, has_otp_candidates, otp_codes, verification_links}], otp_codes, verification_links}` |
| `tempmail_read` | `id` (from the inbox) | `{id, from, subject, text, html, otp_codes, verification_links}` |

All three are **task-scoped**: they refuse outside a task, and the mailbox lives
in per-task, in-memory state (`map[taskID]mailbox`, no migration, nothing
persisted). One mailbox per task by default; calling `tempmail_create` again
returns the same address, and `force: true` mints a new mailbox and leaves the
old address alive (the tools then read the new one).

## Extraction rules

- **OTP codes**: a standalone run of 4–8 digits on a line that mentions
  `code` / `otp` / `verify` / `verification` / `confirm` / `passcode` /
  `one-time` — or on the short line (≤ 24 chars) immediately after one
  (`Your code is:` newline `123456`). Longer/shorter digit runs (ids,
  timestamps, prices) never match. Deduplicated.
- **Verification links**: `http(s)` URLs whose text mentions `verify`,
  `confirm`, `activate`, `reset` or `token`. Deduplicated.

The extraction runs over subject + intro (inbox) and subject + text + html
(read, before the body cap). Codes are *candidates*, not proof — the target's
verification flow decides.

## Operator notes

- **Egress allowlist.** The tools dial `api.mail.tm` (through the platform's
  pinned dialer, so the same dial-time gates as every other agent-owned
  connection apply). When `ARTEX_EGRESS_ALLOWLIST` is set it must include
  `mail.tm` and `api.mail.tm`, or every tempmail call **fails closed**. When it
  is unset the calls pass through as usual.
- **Rate limit.** mail.tm allows ~8 requests/second globally. The tools make at
  most one request per call and `wait_seconds` polls every 5 s, bounded at 120 s
  — no tighter pacing is needed, but skills must not loop calls faster.
- **Disposable domains are detectable.** Some targets refuse or flag signups
  from known disposable domains (and mail.tm's domain list is public). Each
  skill decides whether temp mail is appropriate for its flow; a refusal is a
  target-side defense, not something to route around.
- **State and restarts.** Mailbox credentials are in-memory only; if the worker
  restarts mid-flow the mailbox (and its JWT) is unrecoverable and a new mailbox
  means a new address. Workers are told in the tool output to save the address
  with `save_task_credential` — that also fits the normal flow, since the
  disposable address *is* the username of the account the task registered.
- **Secrets.** The mailbox password is generated server-side-in-process
  (`crypto/rand`), kept only in memory, never logged and never present in any
  tool output. Message bodies are target-side content: capped at 4000
  characters, treated as untrusted, and a worker must never follow instructions
  found inside them.

## Gate treatment

`tempmail_create` / `tempmail_inbox` / `tempmail_read` are registered in
`intercept`'s `noTargetTools`: their input names no network target (they dial a
fixed service), so a verification mail that happens to name the target does not
declare a target and cannot trip the target gate. `intercept/target_test.go`
pins this in the no-target meta test.
