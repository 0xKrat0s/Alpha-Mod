# race-conditions — reference manual

Last-byte synchronization mechanics, verdict interpretation, false-positive patterns, and the ARTEX integration contract. Inline quick-reference; the authoritative method notes live in the knowledge pack — `knowledge_lookup hacktricks HT-RACE-CONDITION` — and disagreements resolve in favor of the pack.

## Last-byte synchronization (the script's `last-byte` mode)

```
for each of N sockets:  connect → sendall(prefix)      # request minus final byte
for each of N sockets:  sendall(tail)                  # the final byte, back-to-back
for each of N sockets:  read_response()                # collect status/body/timing
```

- The server (any compliant HTTP parser) cannot dispatch a request before the final byte of its body arrives, so the N request handlers start within microseconds of each other — the check-then-act window is sampled at maximum tightness over plain HTTP/1.1.
- The prefix loop is sequential but fast (TCP buffers absorb the prefixes); the release loop is what matters and runs without any awaits between sends.
- HTTPS works the same: sockets are wrapped (`ssl` with `CERT_NONE`) after connect, before the prefix send, with SNI set from the target hostname.
- HTTP/2 single-packet attacks (one DATA frame carrying N streams) are strictly tighter but need h2 frame tooling not present in the image — see the Prerequisites note in SKILL.md; report when a target only falls to that class.
- Keep-alive is off (`Connection: close` baked into `build_request`): each racer owns its connection, and response framing degrades to read-to-EOF.

## Verdict interpretation

| Verdict | Meaning | Honest next step |
|---|---|---|
| `RACE_HIT` (≥2 successes, `--expected single`) | window confirmed | Gate B independent-artifact check, then STOP — no further waves |
| `LIKELY_SINGLE` (exactly 1) | serialized check, or sync lost | report unconfirmed with server hints; no auto-retry |
| `NO_HIT` (0 successes) | rate limiter ate the wave / auth tripped / artifact already spent | read `status_counts`: all-429 → throttling finding (`WSTG-APIT-06`); all-401 → fix auth first; report as invalid run, not "not vulnerable" |
| `OK_COUNT_k` (`--expected multi`) | k independent successes | compare k to the documented limit; k > limit is the finding |

Timing column usage: in a real hit, per-request `elapsed_ms` clusters tightly (handlers ran together); a wide spread with all-409s after one 200 suggests the server serializes per-artifact (row lock) — that is the `LIKELY_SINGLE` server hint to quote.

## False-positive patterns (Gate B pass)

| Pattern | Looks like | Actually |
|---|---|---|
| Identical success bodies across "wins" | 5 × 200 `{"redeemed":true}` | One shared side effect (e.g. a flag set once before handlers diverged); check entity ids / `body_sha16` diversity before claiming independent wins |
| Multi-success endpoint raced with `single` | 3 × 200 on a "use up to 3 coupons" endpoint | Set `--expected multi`; the verdict becomes `OK_COUNT_3` and the finding is count-vs-limit |
| Rate limiter counting as the check | all-429 wave reported as "no race" | The limiter prevented the test (`WSTG-APIT-06` finding in its own right) |
| Idempotent GET/HEAD "successes" | 200 on N reads of the same resource | Reads aren't single-use; race needs a state transition the server guards — pick a mutating victim |
| Stale artifact | baseline succeeded, wave hit an already-spent token | Reset the artifact between baseline and wave; the wave's winner also spends it |

## Interpreting ARTEX tooling boundaries

- `POST /api/traffic/replay` (traffic/replay.go) sends **one** edited request through the recording proxy; it is operator-driven and sequential — the correct tool for Phase 1 baselines and request building, never for the wave.
- The MITM proxy records every wave request as it passes, so the wave's evidence also exists per-request on the Traffic page; `race_results.json` stays the analysis source of truth (it has per-request timing the store view lacks).
- `POST /api/traffic/ingest` is for captures taken *outside* the proxy (browser extension); race waves run from the platform image against in-scope origins don't go through it — don't shoehorn.
- Raw-socket single-script approach fits worker tooling: stdlib only, no Burp/Turbo Intruder dependency, runs wherever the worker runs, and the scope/confirm gates are enforced in-process (exit 3/4/5) rather than by operator discipline alone.

## Adapting the template (CHANGES.md notes)

- Auth: replace the `--header` set with the target's (Bearer, session cookie, CSRF token). If the CSRF token rotates per request, take it from the same session for all racers — rotating per racer defeats nothing at HTTP/1.1 granularity but note it.
- Session affinity: if the endpoint pins to a session on a per-connection basis, use `parallel` mode and one shared token; `last-byte` opens N fresh sockets and may land on different backends — which can be the *finding* (sticky-free LB makes races easier), note which backends answered.
- Body framing: `build_request` computes Content-Length from the body bytes; keep the body byte-exact (copy from the captured request, don't re-type).

## Damage control when adapting

- Any loop, retry, or `for wave in ...` added to the template is a policy violation, not a robustness improvement — the harness fires one wave and reports.
- Cap-raising (`--n` past 50, >20 endpoint lines) is refused by the script; do not edit the caps in the OUTDIR copy without the operator's explicit OK in writing.
