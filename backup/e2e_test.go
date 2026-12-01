package backup

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// e2eFixtures resolves the environment a real end-to-end run needs: a
// PostgreSQL DSN and pg_dump/pg_restore binaries. Without either the test
// skips — CI and developer machines without a live database stay green.
func e2eFixtures(t *testing.T) (dsn, dumpBin, restoreBin string) {
	t.Helper()
	base := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if base == "" {
		t.Skip("ARTEX_PG_DSN not set — skipping backup/restore e2e")
	}
	dumpBin = e2eBin(t, "ARTEX_TEST_PG_DUMP", "pg_dump")
	restoreBin = e2eBin(t, "ARTEX_TEST_PG_RESTORE", "pg_restore")
	u, err := url.Parse(base)
	if err != nil || strings.Trim(u.Path, "/") == "" {
		t.Skipf("ARTEX_PG_DSN has no database name: %v", err)
	}
	name := strings.Trim(u.Path, "/") + "_backup_e2e"
	u.Path = "/" + name
	return u.String(), dumpBin, restoreBin
}

func e2eBin(t *testing.T, envVar, def string) string {
	t.Helper()
	if v := strings.TrimSpace(os.Getenv(envVar)); v != "" {
		return v
	}
	if _, err := exec.LookPath(def); err != nil {
		t.Skipf("no %s and %s not set — skipping backup/restore e2e", def, envVar)
	}
	return def
}

// adminOpen opens the postgres maintenance database of the target DSN.
func adminOpen(t *testing.T, dsn string) *db.DB {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/postgres"
	conn, err := sqlOpenForTest(u.String())
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func dropTestDatabase(t *testing.T, dsn, name string) {
	t.Helper()
	admin := adminOpen(t, dsn)
	defer admin.Close()
	if _, err := admin.Exec(`DROP DATABASE IF EXISTS ` + pgQuoteIdent(name) + ` WITH (FORCE)`); err != nil {
		t.Fatalf("drop %s: %v", name, err)
	}
}

// The full operator flow: create data, back up, wipe the database, restore,
// and assert the round trip — the secret decrypts, the row is back, the
// migration watermark is current and every core table answers a smoke query.
func TestBackupRestoreRoundTripE2E(t *testing.T) {
	dsn, dumpBin, restoreBin := e2eFixtures(t)
	u, _ := url.Parse(dsn)
	dbName := strings.TrimPrefix(u.Path, "/")
	dropTestDatabase(t, dsn, dbName)
	t.Cleanup(func() { dropTestDatabase(t, dsn, dbName) })
	admin := adminOpen(t, dsn)
	if _, err := admin.Exec(`CREATE DATABASE ` + pgQuoteIdent(dbName)); err != nil {
		admin.Close()
		t.Fatalf("create %s: %v", dbName, err)
	}
	admin.Close()

	// Server-shaped runtime directories: keys with a real 32-byte secret key,
	// a task workspace tree and a symlink, all with restrictive modes.
	work := t.TempDir()
	keyDir := filepath.Join(work, "keys")
	dataDir := filepath.Join(work, "data")
	for _, d := range []string{keyDir, filepath.Join(dataDir, "task-42", "workspace")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secretB64 := base64.StdEncoding.EncodeToString(raw) + "\n"
	if err := os.WriteFile(filepath.Join(keyDir, "secret.key"), []byte(secretB64), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "jwt.key"), []byte("test-jwt-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "task-42", "workspace", "notes.md"), []byte("workspace evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("task-42", filepath.Join(dataDir, "latest")); err != nil {
		t.Fatal(err)
	}

	// Create database state: a sealed secret and a task row.
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := pg.InitSecrets(keyDir); err != nil {
		t.Fatalf("init secrets: %v", err)
	}
	if err := pg.SetSetting("brave_search_api_key", "round-trip-secret-42"); err != nil {
		t.Fatalf("set secret setting: %v", err)
	}
	task, err := pg.CreateTask("backup e2e", "prove the round trip", nil, 3600, 300)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	pg.Close()

	// Back up.
	archive := filepath.Join(work, "artex-backup.tar.zst")
	res, err := Run(context.Background(), Options{
		Out: archive, DataDir: dataDir, KeyDir: keyDir, DSN: dsn, PgDumpBin: dumpBin, Version: "test",
	})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if res.Size <= 0 || res.Database != dbName {
		t.Fatalf("backup result: size=%d database=%q", res.Size, res.Database)
	}

	// Wipe: drop the database entirely (the operator's "worst case").
	dropTestDatabase(t, dsn, dbName)

	// Restore into fresh directories, the way a new container mounts empty
	// volumes.
	restoredKeys := filepath.Join(work, "keys-restored")
	restoredData := filepath.Join(work, "data-restored")
	got, err := Restore(context.Background(), RestoreOptions{
		From: archive, DataDir: restoredData, KeyDir: restoredKeys, DSN: dsn,
		PgRestoreBin: restoreBin,
	})
	if err != nil {
		t.Fatalf("restore: %v", err)
	}

	// Verification results: current migration watermark, smoke table counts.
	wantV, wantName, err := db.LatestEmbeddedMigration()
	if err != nil {
		t.Fatal(err)
	}
	if got.MigrationVersion != wantV || got.MigrationName != wantName {
		t.Fatalf("migration %04d (%s), want %04d (%s)", got.MigrationVersion, got.MigrationName, wantV, wantName)
	}
	if len(got.Tables) != len(smokeTables) {
		t.Fatalf("smoke tables %v", got.Tables)
	}

	// The restored secret key decrypts the restored database's sealed value.
	pg2, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer pg2.Close()
	if err := pg2.InitSecrets(restoredKeys); err != nil {
		t.Fatalf("secrets decrypt after restore: %v", err)
	}
	value, ok, err := pg2.GetSetting("brave_search_api_key")
	if err != nil || !ok || value != "round-trip-secret-42" {
		t.Fatalf("secret round trip: value=%q ok=%v err=%v", value, ok, err)
	}
	var desc string
	if err := pg2.QueryRow(`SELECT description FROM tasks WHERE id = $1`, task.ID).Scan(&desc); err != nil {
		t.Fatalf("task row missing after restore: %v", err)
	}
	if desc != "backup e2e" {
		t.Fatalf("task description changed: %q", desc)
	}

	// Filesystem round trip: permissions and bytes.
	if fi, err := os.Stat(filepath.Join(restoredKeys, "secret.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("restored secret.key mode: %v %v", fi, err)
	}
	if b, err := os.ReadFile(filepath.Join(restoredKeys, "secret.key")); err != nil || string(b) != secretB64 {
		t.Fatalf("restored secret.key bytes: %q %v", b, err)
	}
	if fi, err := os.Stat(filepath.Join(restoredData, "task-42", "workspace", "notes.md")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("restored workspace file mode: %v %v", fi, err)
	}
	if b, err := os.ReadFile(filepath.Join(restoredData, "task-42", "workspace", "notes.md")); err != nil || string(b) != "workspace evidence" {
		t.Fatalf("restored workspace bytes: %q %v", b, err)
	}

	// A second restore now faces a non-empty database: refused without
	// --force, even before pg_restore runs.
	_, err = Restore(context.Background(), RestoreOptions{
		From: archive, DataDir: restoredData, KeyDir: restoredKeys, DSN: dsn, PgRestoreBin: restoreBin,
	})
	if err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("restore without --force on non-empty database: want refusal, got %v", err)
	}
}
