// Restore brings a backup archive (see the package comment) back onto this
// machine: keys and data files with their archived permission bits (and
// ownership, when run as root), the database dropped and recreated from the
// pg_dump stream, and a verification pass that fails loudly instead of
// reporting success on a half-restored system:
//
//  1. the restored secret.key decrypts the database's AES-256-GCM sealed
//     values (db.InitSecrets decrypt-checks one value per secret column);
//  2. schema_migrations is at the newest migration this binary ships;
//  3. every core table answers a smoke query (SELECT count(*)).
//
// The target database is refused while it already holds tables, unless
// Force is set: restore overwrites whatever is there.
package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib" // pgx database/sql driver ("pgx")
	"github.com/klauspost/compress/zstd"
)

// smokeTables are the core tables a restore verifies with a count(*) query.
// They exist in every migrated schema (schema.sql), so a missing one means
// the pg_restore did not complete.
var smokeTables = []string{"tasks", "findings", "assets", "settings", "companies", "tools", "llm_profiles"}

// RestoreOptions describes one restore run.
type RestoreOptions struct {
	From         string // archive path (a backup.Options Out file)
	DataDir      string // data directory to restore into (created if missing)
	KeyDir       string // keys directory to restore into
	DSN          string // connection string of the database to rebuild
	PgRestoreBin string // pg_restore binary; empty means "pg_restore" from PATH
	Force        bool   // drop and restore even when the target database is non-empty, and replace an existing secret.key
}

// RestoreResult reports the verification outcome of one restore run.
type RestoreResult struct {
	Database         string
	MigrationVersion int
	MigrationName    string
	Tables           map[string]int64 // smoke query count per core table
	Entries          int
	Force            bool
}

// Restore restores and verifies one backup archive. See the package and
// RestoreOptions comments for the ordering guarantees: the filesystem side
// (keys first) is restored before any database is touched, so a refused
// restore leaves the database untouched.
func Restore(ctx context.Context, opts RestoreOptions) (*RestoreResult, error) {
	if strings.TrimSpace(opts.From) == "" {
		return nil, errors.New("restore: archive path is required")
	}
	if strings.TrimSpace(opts.DSN) == "" {
		return nil, errors.New("restore: no database DSN configured")
	}
	if strings.TrimSpace(opts.KeyDir) == "" || strings.TrimSpace(opts.DataDir) == "" {
		return nil, errors.New("restore: key and data directories are required")
	}
	if opts.PgRestoreBin == "" {
		opts.PgRestoreBin = "pg_restore"
	}

	// Pass 1: read the manifest and the key manifest, and capture the
	// archived secret key for the overwrite guard below.
	meta, secretKey, entries, err := scanArchive(opts.From)
	if err != nil {
		return nil, err
	}
	if meta.Format > archiveFormat {
		return nil, fmt.Errorf("restore: archive format %d is newer than this binary supports (%d)", meta.Format, archiveFormat)
	}
	if len(secretKey) == 0 {
		return nil, fmt.Errorf("restore: archive carries no %skeys/secret.key: the restored database's secrets could never be decrypted, refusing", keysPrefix)
	}
	// Never silently replace an existing, different secret key: every value
	// the current database sealed under the old key would become unreadable.
	if existing, err := os.ReadFile(filepath.Join(opts.KeyDir, "secret.key")); err == nil {
		if !bytes.Equal(bytes.TrimSpace(existing), bytes.TrimSpace(secretKey)) && !opts.Force {
			return nil, fmt.Errorf("restore: %s already holds a different secret.key; replacing it would orphan every value sealed under the current key. Pass --force to replace it", opts.KeyDir)
		}
	}

	// Only now that the archive is known good: the restore tool itself.
	if _, err := exec.LookPath(opts.PgRestoreBin); err != nil {
		return nil, fmt.Errorf("restore: find %s: %w (install the PostgreSQL client tools, e.g. postgresql-client)", opts.PgRestoreBin, err)
	}

	// Pass 2: keys and data files, with archived permission bits (and
	// ownership when root). Keys go first: the verification below needs them.
	n, err := extractFilesystem(opts.From, opts.KeyDir, opts.DataDir)
	if err != nil {
		return nil, err
	}

	// Database preflight: refuse a non-empty target unless forced.
	dbName := dbnameFromDSN(opts.DSN)
	if dbName == "" {
		return nil, errors.New("restore: DSN carries no database name")
	}
	tables, err := databaseUserTables(opts.DSN)
	if err != nil {
		return nil, fmt.Errorf("restore: inspect target database %q: %w", dbName, err)
	}
	if tables > 0 && !opts.Force {
		return nil, fmt.Errorf("restore: database %q already holds %d table(s); restoring would overwrite them. Stop the server and pass --force to drop and restore", dbName, tables)
	}
	if err := recreateDatabase(ctx, opts.DSN, opts.Force); err != nil {
		return nil, err
	}

	// Pass 3: stream the pg_dump entry into pg_restore on the fresh database.
	if err := restoreDatabase(ctx, opts, opts.DSN); err != nil {
		return nil, err
	}

	// Verification. Open applies the embedded migrations on top (a no-op for
	// an up-to-date dump, and the checksum guard refuses a dump from a newer
	// binary), then the restored secrets, migration watermark and core
	// tables are checked before success is reported.
	pg, err := db.Open(opts.DSN)
	if err != nil {
		return nil, fmt.Errorf("restore: open restored database: %w", err)
	}
	defer pg.Close()

	wantV, wantName, err := db.LatestEmbeddedMigration()
	if err != nil {
		return nil, fmt.Errorf("restore: read embedded migrations: %w", err)
	}
	haveV, haveName, err := latestAppliedMigration(pg)
	if err != nil {
		return nil, fmt.Errorf("restore: read schema_migrations: %w", err)
	}
	if haveV != wantV {
		return nil, fmt.Errorf("restore: database is at migration %04d (%s), this binary ships %04d (%s)", haveV, haveName, wantV, wantName)
	}
	if err := pg.InitSecrets(opts.KeyDir); err != nil {
		return nil, fmt.Errorf("restore: verify secrets decrypt (key %s): %w", opts.KeyDir, err)
	}
	counts := make(map[string]int64, len(smokeTables))
	for _, table := range smokeTables {
		var n int64
		if err := pg.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
			return nil, fmt.Errorf("restore: smoke query on %s: %w", table, err)
		}
		counts[table] = n
	}
	return &RestoreResult{
		Database:         dbName,
		MigrationVersion: wantV,
		MigrationName:    wantName,
		Tables:           counts,
		Entries:          entries + n,
		Force:            opts.Force,
	}, nil
}

// scanArchive reads the archive once for the manifest and the archived
// secret key.
func scanArchive(path string) (Meta, []byte, int, error) {
	var meta Meta
	var secretKey []byte
	entries := 0
	_, tr, close, err := openArchive(path)
	if err != nil {
		return meta, nil, 0, err
	}
	defer close()
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return meta, nil, 0, fmt.Errorf("restore: read archive %s: %w", path, err)
		}
		entries++
		if hdr.Name == metaEntry {
			b, err := io.ReadAll(tr)
			if err != nil {
				return meta, nil, 0, fmt.Errorf("restore: read manifest: %w", err)
			}
			if err := json.Unmarshal(b, &meta); err != nil {
				return meta, nil, 0, fmt.Errorf("restore: parse manifest: %w", err)
			}
			continue
		}
		if hdr.Name == keysPrefix+"secret.key" {
			b, err := io.ReadAll(tr)
			if err != nil {
				return meta, nil, 0, fmt.Errorf("restore: read archived secret key: %w", err)
			}
			secretKey = b
			continue
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return meta, nil, 0, fmt.Errorf("restore: scan %s: %w", hdr.Name, err)
		}
	}
	if meta.Format == 0 {
		return meta, secretKey, 0, fmt.Errorf("restore: archive %s carries no manifest: not an artex backup", path)
	}
	return meta, secretKey, entries, nil
}

// extractFilesystem makes the second pass over the archive: every keys/ and
// data/ entry is written under keyDir/dataDir with its archived mode, and —
// when running as root — its archived numeric uid/gid. Directories get their
// final (possibly restrictive) permission bits only after their children are
// in place. Entries outside the two prefixes (manifest, database dump) are
// skipped here.
func extractFilesystem(path, keyDir, dataDir string) (int, error) {
	_, tr, close, err := openArchive(path)
	if err != nil {
		return 0, err
	}
	defer close()

	var dirModes []struct {
		path string
		mode os.FileMode
		uid  int
		gid  int
	}
	restored := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("restore: read archive %s: %w", path, err)
		}
		var root string
		switch {
		case hdr.Name == keysPrefix || strings.HasPrefix(hdr.Name, keysPrefix):
			root = keyDir
		case hdr.Name == dataPrefix || strings.HasPrefix(hdr.Name, dataPrefix):
			root = dataDir
		default:
			continue // manifest and database dump are handled elsewhere
		}
		rel := strings.TrimPrefix(hdr.Name, keysPrefix)
		if root == dataDir {
			rel = strings.TrimPrefix(hdr.Name, dataPrefix)
		}
		dest, err := safeJoin(root, rel)
		if err != nil {
			return 0, fmt.Errorf("restore: %w", err)
		}
		mode := os.FileMode(hdr.Mode) & os.ModePerm
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dest, 0o755); err != nil {
				return 0, fmt.Errorf("restore: create directory %s: %w", dest, err)
			}
			dirModes = append(dirModes, struct {
				path string
				mode os.FileMode
				uid  int
				gid  int
			}{dest, mode, hdr.Uid, hdr.Gid})
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return 0, fmt.Errorf("restore: create parent of %s: %w", dest, err)
			}
			if err := writeRestoreFile(dest, tr, mode); err != nil {
				return 0, err
			}
			if amRoot() {
				if err := chownPath(dest, hdr.Uid, hdr.Gid); err != nil {
					return 0, fmt.Errorf("restore: chown %s: %w", dest, err)
				}
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return 0, fmt.Errorf("restore: create parent of %s: %w", dest, err)
			}
			_ = os.Remove(dest)
			if err := os.Symlink(hdr.Linkname, dest); err != nil {
				return 0, fmt.Errorf("restore: link %s -> %s: %w", dest, hdr.Linkname, err)
			}
		default:
			continue // never archived in the first place
		}
		restored++
	}
	// Restrictive directory modes only now that the children exist.
	for _, d := range dirModes {
		if err := os.Chmod(d.path, d.mode); err != nil {
			return 0, fmt.Errorf("restore: chmod %s: %w", d.path, err)
		}
		if amRoot() {
			if err := chownPath(d.path, d.uid, d.gid); err != nil {
				return 0, fmt.Errorf("restore: chown %s: %w", d.path, err)
			}
		}
	}
	return restored, nil
}

// writeRestoreFile extracts one regular file, never world-readable: the keys
// archive carries secret material.
func writeRestoreFile(dest string, r io.Reader, mode os.FileMode) error {
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("restore: write %s: %w", dest, err)
	}
	if _, err = io.Copy(f, r); err == nil {
		err = f.Close()
	} else {
		f.Close()
	}
	if err != nil {
		return fmt.Errorf("restore: write %s: %w", dest, err)
	}
	if err := os.Chmod(dest, mode); err != nil {
		return fmt.Errorf("restore: chmod %s: %w", dest, err)
	}
	return nil
}

// safeJoin joins a cleaned archive-relative path onto root and refuses
// anything that escapes it ("../" traversal, absolute names).
func safeJoin(root, rel string) (string, error) {
	if rel == "" {
		return root, nil
	}
	dest := filepath.Clean(filepath.Join(root, rel))
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", root, err)
	}
	destAbs, err := filepath.Abs(dest)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", dest, err)
	}
	if destAbs != rootAbs && !strings.HasPrefix(destAbs, rootAbs+string(filepath.Separator)) {
		return "", fmt.Errorf("archive entry %q escapes %s, refusing", rel, root)
	}
	return dest, nil
}

// adminDSN rewrites a DSN to the postgres maintenance database.
func adminDSN(dsn string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return "", fmt.Errorf("parse DSN: %w", err)
	}
	u.Path = "/postgres"
	return u.String(), nil
}

// databaseUserTables counts the base tables in the target database. 0 covers
// "does not exist" as well: an absent database is empty by definition.
func databaseUserTables(dsn string) (int, error) {
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		return 0, err
	}
	defer admin.Close()
	if err := admin.Ping(); err != nil {
		// A missing database pings as "does not exist": that is an empty
		// target, not an error.
		if strings.Contains(err.Error(), "does not exist") {
			return 0, nil
		}
		return 0, err
	}
	var n int
	err = admin.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog', 'information_schema') AND table_type = 'BASE TABLE'`).Scan(&n)
	return n, err
}

// recreateDatabase drops (terminating other sessions, hence WITH (FORCE),
// PostgreSQL 13+) and recreates the target database when it exists and force
// is set, and creates it when it does not. An existing empty database is
// reused as-is.
func recreateDatabase(ctx context.Context, dsn string, force bool) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return fmt.Errorf("restore: parse DSN: %w", err)
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	adminDSNStr, err := adminDSN(dsn)
	if err != nil {
		return err
	}
	admin, err := sql.Open("pgx", adminDSNStr)
	if err != nil {
		return fmt.Errorf("restore: connect maintenance database: %w", err)
	}
	defer admin.Close()
	if err := admin.PingContext(ctx); err != nil {
		return fmt.Errorf("restore: connect maintenance database: %w", err)
	}
	var exists bool
	if err := admin.QueryRowContext(ctx, `SELECT true FROM pg_database WHERE datname = $1`, dbName).Scan(&exists); err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("restore: list databases: %w", err)
	}
	name, err := quotedIdent(dbName)
	if err != nil {
		return err
	}
	if exists && force {
		if _, err := admin.ExecContext(ctx, `DROP DATABASE `+name+` WITH (FORCE)`); err != nil {
			return fmt.Errorf("restore: drop database %q (is the server still running?): %w", dbName, err)
		}
		exists = false
	}
	if !exists {
		if _, err := admin.ExecContext(ctx, `CREATE DATABASE `+name); err != nil {
			return fmt.Errorf("restore: create database %q: %w", dbName, err)
		}
	}
	return nil
}

// quotedIdent quotes a database name for DDL (pgx.Identifier doubles any
// embedded quote, so the name cannot close the identifier).
func quotedIdent(name string) (string, error) {
	return pgx.Identifier{name}.Sanitize(), nil
}

// restoreDatabase streams the archive's pg/database.dump entry into
// pg_restore on the target DSN. pg_restore reads the custom-format dump from
// stdin, so the dump never needs disk space outside the archive.
func restoreDatabase(ctx context.Context, opts RestoreOptions, dsn string) error {
	f, err := os.Open(opts.From)
	if err != nil {
		return fmt.Errorf("restore: open archive %s: %w", opts.From, err)
	}
	defer f.Close()
	zr, err := zstd.NewReader(f)
	if err != nil {
		return fmt.Errorf("restore: decompress %s: %w", opts.From, err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr.IOReadCloser())
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("restore: archive %s carries no %s", opts.From, pgDumpEntry)
		}
		if err != nil {
			return fmt.Errorf("restore: read archive %s: %w", opts.From, err)
		}
		if hdr.Name != pgDumpEntry {
			continue
		}
		break
	}
	cmd := exec.CommandContext(ctx, opts.PgRestoreBin, "--exit-on-error", "--dbname="+dsn)
	cmd.Stdin = tr
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("restore: pg_restore: %s", msg)
	}
	return nil
}

// latestAppliedMigration reads the schema_migrations high watermark.
func latestAppliedMigration(pg *db.DB) (int, string, error) {
	var version int
	var name string
	err := pg.QueryRow(`SELECT version, COALESCE(name, '') FROM schema_migrations ORDER BY version DESC LIMIT 1`).Scan(&version, &name)
	if err == sql.ErrNoRows {
		return 0, "", errors.New("no migrations recorded")
	}
	if err != nil {
		return 0, "", err
	}
	return version, name, nil
}
