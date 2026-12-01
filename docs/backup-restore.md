# Backup and restore (operator runbook)

`artex backup` writes the whole platform state into **one file**: a
zstd-compressed tar (`file.tar.zst`) holding

- the PostgreSQL database, dumped with `pg_dump --format=custom`,
- the runtime **data directory** (traffic index, task workspaces, transcripts),
- the **keys directory** (`secret.key`, `jwt.key`).

`secret.key` is not optional: every secret at rest (LLM API keys, task
credentials, evidence head blocks, notification channel configs, ...) is
AES-256-GCM sealed under it. A backup without the key would restore a
database nobody can ever read again, so `artex restore` **refuses** an
archive that does not carry `secret.key`, and refuses to silently replace a
*different* existing key.

Inside the archive:

```
backup/meta.json    format version, created_at, database name, key files
pg/database.dump    pg_dump custom-format stream
keys/...            the keys directory (modes preserved)
data/...            the data directory (modes preserved)
```

Tar headers carry each entry's permission bits and numeric uid/gid, so the
restore recreates `0600` key files and `0700` key directories and — when the
restore runs as root — re-applies the archived ownership (the container
image drops privileges to uid 10001; a restore run as root in that container
keeps the files owned by 10001).

## Requirements

- The PostgreSQL **client tools** (`pg_dump`, `pg_restore`) must be in
  `PATH`. Their major version must be **>= the server's** (pg_dump refuses
  older-version clients); with the shipped `postgres:16` image, use v16
  clients. On Debian/Ubuntu: `apt install postgresql-client`.
- Enough free disk next to `--out` for the archive (roughly the compressed
  size of the database plus the data directory).
- **Stop the ARTEX server first** (see below). pg_dump alone is
  transactionally consistent, but the data directory is copied file by file:
  backing up a *running* server produces an archive whose database snapshot
  and workspace files disagree.

## Backup

```bash
# 1. Stop the server (also stops the recording proxy and all tasks)
docker compose stop backend        # container install
# or: kill the artex process / systemd stop artex

# 2. Back up (same DSN/data/key resolution as the server:
#    ARTEX_PG_DSN / ARTEX_PG_HOST... / config.json, ARTEX_JWT_KEY_DIR)
artex backup --out /var/backups/artex-$(date +%F).tar.zst

# 3. Restart
docker compose start backend
```

Useful flags:

| flag | meaning |
|---|---|
| `--out FILE.tar.zst` | output archive (required); staged next to the target and renamed into place only when complete |
| `--data DIR` | data directory if it is not the server's default (`data/` next to the binary) |

The command logs the database config source (so you can tell *which*
database it dumped), the pg_dump size and the entry count. Exit code 0 means
the archive is complete at `--out`.

**How long it takes**: bounded by the database size (pg_dump) plus the data
directory size (file copy), then zstd compression. Typical installs are in
the seconds-to-minutes range; budget by `du -sh <data dir>` plus the
database size on disk. Keep the server stopped for the whole duration.

Copy the finished archive off the machine (`rsync`, `scp`, object storage) —
a backup on the same disk as the server is not a backup.

## Restore

```bash
# 1. Stop the server
docker compose stop backend

# 2. Point the tooling at the target database (the same env/config the
#    server would use), then restore
export ARTEX_PG_DSN='postgres://artex:...@db-host:5432/artex?sslmode=disable'
artex restore --from /var/backups/artex-2026-01-02.tar.zst

# 3. Restart
docker compose start backend
```

Useful flags:

| flag | meaning |
|---|---|
| `--from FILE.tar.zst` | archive to restore (required) |
| `--data DIR` | data directory to restore into (default: the server's data dir) |
| `--force` | overwrite: drop a non-empty target database and replace an existing secret.key |

What restore does, in order:

1. **Filesystem first**: keys into `ARTEX_JWT_KEY_DIR` (default next to the
   binary), data into `--data`, with archived permission bits and ownership.
   Keys land before the database is touched, so a refused restore leaves the
   database untouched.
2. **Database preflight**: the target database must be **empty**. A
   non-empty database (any base table) is refused unless `--force` — with
   `--force` the database is dropped (`DROP DATABASE ... WITH (FORCE)`,
   terminating other sessions — make sure the server really is stopped) and
   recreated.
3. **pg_restore** streams `pg/database.dump` into the fresh database.
4. **Verification** — restore only reports success after all of these pass:
   - the restored secret key **decrypts** the database's sealed values
     (one AES-256-GCM check per secret column);
   - `schema_migrations` is at the newest migration **this binary** ships
     (a dump from a newer build is refused by the migration checksum guard —
     restore with the same or newer artex version);
   - a smoke query (`SELECT count(*)`) answers for every core table
     (`tasks`, `findings`, `assets`, `settings`, `companies`, `tools`,
     `llm_profiles`).

The log prints the per-table row counts and the final line
`[restore] verified: database "..." at migration NNNN (name), secrets
decrypt, M files restored`.

### Restoring into a fresh container

The archive maps 1:1 onto the container's volumes:

```bash
docker compose stop backend
# keys -> the keys volume, data -> the data volume (pathnames from docker-compose.yml)
artex restore --from artex.tar.zst --data /var/lib/docker/volumes/artex_data/_data
# run as root so the archived ownership (uid 10001) is re-applied
docker compose start backend
```

## Safety notes

- `--force` on restore overwrites **everything**: the database is dropped and
  the data/keys directories are overwritten. There is no undo beyond the
  archive you are restoring.
- A different existing `secret.key` is only replaced with `--force`; without
  it the restore refuses, because the current database's sealed values would
  become unreadable.
- Treat the archive as secret material: it contains the secret key (and
  credential/LLM-key ciphertexts). The file is written `0600`; store and
  transport it accordingly.
- The backup does **not** include: `config.json` itself (re-create or keep it
  in configuration management), the skills directory (static, ships with the
  deployment), and any non-regular files (sockets/FIFOs are skipped, like
  the task-archive packer).
