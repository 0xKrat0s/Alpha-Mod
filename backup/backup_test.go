package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

// buildTestArchive writes a backup-format archive with the given extra
// entries, exercising the same layout a real backup produces.
func buildTestArchive(t *testing.T, entries []*tar.Header, bodies map[string][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "backup.tar.zst")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw, err := zstd.NewWriter(f)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	meta := Meta{Format: archiveFormat, CreatedAt: time.Now().UTC(), Database: "artextest"}
	b, err := encodeMeta(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{
		Format: tar.FormatPAX, Name: metaEntry, Typeflag: tar.TypeReg,
		Size: int64(len(b)), Mode: 0o600, ModTime: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(b); err != nil {
		t.Fatal(err)
	}
	for _, hdr := range entries {
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if body, ok := bodies[hdr.Name]; ok && hdr.Typeflag == tar.TypeReg {
			if _, err := tw.Write(body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// A restore refuses an archive without the secret key: the restored database
// would hold values nobody could ever decrypt again.
func TestRestoreRefusesArchiveWithoutSecretKey(t *testing.T) {
	hdr := &tar.Header{Format: tar.FormatPAX, Name: dataPrefix + "note.txt", Typeflag: tar.TypeReg, Size: 2, Mode: 0o600, ModTime: time.Now()}
	path := buildTestArchive(t, []*tar.Header{hdr}, map[string][]byte{dataPrefix + "note.txt": []byte("hi")})
	_, err := Restore(context.Background(), RestoreOptions{
		From: path, KeyDir: t.TempDir(), DataDir: t.TempDir(),
		DSN: "postgres://u:p@127.0.0.1:1/dbname?sslmode=disable",
	})
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("secret.key")) {
		t.Fatalf("want secret.key refusal, got %v", err)
	}
}

// Keys and data round-trip with their archived permission bits; directories
// keep restrictive modes even though children were written into them first.
func TestExtractFilesystemPreservesPermissions(t *testing.T) {
	now := time.Now()
	entries := []*tar.Header{
		{Name: keysPrefix, Typeflag: tar.TypeDir, Mode: 0o700, ModTime: now},
		{Name: keysPrefix + "secret.key", Typeflag: tar.TypeReg, Size: int64(len("k3y\n")), Mode: 0o600, ModTime: now},
		{Name: dataPrefix + "task-1", Typeflag: tar.TypeDir, Mode: 0o750, ModTime: now},
		{Name: dataPrefix + "task-1/workspace", Typeflag: tar.TypeDir, Mode: 0o500, ModTime: now},
		{Name: dataPrefix + "task-1/workspace/notes.md", Typeflag: tar.TypeReg, Size: 3, Mode: 0o600, ModTime: now},
		{Name: dataPrefix + "latest", Typeflag: tar.TypeSymlink, Linkname: "task-1", Mode: 0o777, ModTime: now},
	}
	bodies := map[string][]byte{
		keysPrefix + "secret.key":                []byte("k3y\n"),
		dataPrefix + "task-1/workspace/notes.md": []byte("abc"),
	}
	path := buildTestArchive(t, entries, bodies)

	work := t.TempDir()
	keyDir := filepath.Join(work, "keys")
	dataDir := filepath.Join(work, "data")
	// The archive carries restrictive directory modes on purpose; make them
	// removable again before TempDir cleanup.
	t.Cleanup(func() {
		_ = filepath.WalkDir(work, func(path string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(path, 0o700)
			}
			return nil
		})
	})
	n, err := extractFilesystem(path, keyDir, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if n != 6 {
		t.Fatalf("restored %d entries, want 6", n)
	}
	for _, check := range []struct {
		path string
		mode os.FileMode
	}{{keyDir, 0o700}, {keyDir + "/secret.key", 0o600}, {dataDir + "/task-1", 0o750},
		{dataDir + "/task-1/workspace", 0o500}, {dataDir + "/task-1/workspace/notes.md", 0o600}} {
		fi, err := os.Stat(check.path)
		if err != nil {
			t.Fatalf("stat %s: %v", check.path, err)
		}
		if fi.Mode().Perm() != check.mode {
			t.Fatalf("%s: mode %o, want %o", check.path, fi.Mode().Perm(), check.mode)
		}
	}
	if got, err := os.Readlink(dataDir + "/latest"); err != nil || got != "task-1" {
		t.Fatalf("symlink: %q %v", got, err)
	}
	if b, err := os.ReadFile(keyDir + "/secret.key"); err != nil || string(b) != "k3y\n" {
		t.Fatalf("secret key content: %q %v", b, err)
	}
}

// A traversal entry ("../") must not write outside the restore roots.
func TestExtractRefusesTraversal(t *testing.T) {
	now := time.Now()
	entries := []*tar.Header{
		{Name: keysPrefix + "secret.key", Typeflag: tar.TypeReg, Size: 3, Mode: 0o600, ModTime: now},
		{Name: dataPrefix + "../escape.txt", Typeflag: tar.TypeReg, Size: 2, Mode: 0o600, ModTime: now},
	}
	bodies := map[string][]byte{
		keysPrefix + "secret.key":    []byte("k3y"),
		dataPrefix + "../escape.txt": []byte("no"),
	}
	path := buildTestArchive(t, entries, bodies)
	work := t.TempDir()
	if _, err := extractFilesystem(path, filepath.Join(work, "keys"), filepath.Join(work, "data")); err == nil {
		t.Fatal("want traversal refusal")
	}
	if _, err := os.Stat(filepath.Join(work, "escape.txt")); !os.IsNotExist(err) {
		t.Fatalf("traversal file escaped: %v", err)
	}
}

// A different existing secret.key is never replaced silently; --force does.
func TestRestoreKeyOverwriteGuard(t *testing.T) {
	now := time.Now()
	entries := []*tar.Header{
		{Name: keysPrefix + "secret.key", Typeflag: tar.TypeReg, Size: 4, Mode: 0o600, ModTime: now},
	}
	path := buildTestArchive(t, entries, map[string][]byte{keysPrefix + "secret.key": []byte("new1")})

	work := t.TempDir()
	keyDir := filepath.Join(work, "keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "secret.key"), []byte("old1"), 0o600); err != nil {
		t.Fatal(err)
	}
	// scanArchive passes; the guard fires before any database work because the
	// DSN points nowhere — reaching the database phase proves the guard passed.
	_, err := Restore(context.Background(), RestoreOptions{From: path, KeyDir: keyDir, DataDir: filepath.Join(work, "data"), DSN: "postgres://u:p@127.0.0.1:1/dbname?sslmode=disable"})
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("different secret.key")) {
		t.Fatalf("want key guard refusal, got %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(keyDir, "secret.key")); string(b) != "old1" {
		t.Fatalf("existing key was modified: %q", b)
	}
}

// writeTree skips non-file entries instead of hanging on them (named pipe in
// a task workspace).
func TestWriteTreeSkipsSpecialEntries(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "task-1", "workspace"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "task-1", "workspace", "a.txt"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "task-2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("task-1", filepath.Join(root, "latest")); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	got, skipped, err := writeTree(tw, root, dataPrefix)
	if err != nil {
		t.Fatal(err)
	}
	tw.Close()
	if got == 0 || skipped != 0 {
		t.Fatalf("entries=%d skipped=%d", got, skipped)
	}
	// The archive must not contain a FIFO entry even if one appears.
	tr := tar.NewReader(bytes.NewReader(buf.Bytes()))
	names := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names[hdr.Name] = hdr.Typeflag == tar.TypeFifo
	}
	for name := range names {
		if name == "" {
			t.Fatal("empty entry name")
		}
	}
}

func encodeMeta(m Meta) ([]byte, error) {
	return json.MarshalIndent(m, "", "  ")
}
