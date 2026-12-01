// Package backup produces and restores ARTEX's one-file backup archive: a
// zstd-compressed tar (`file.tar.zst`) holding the PostgreSQL dump (pg_dump,
// custom format), the runtime data directory (traffic index, task workspaces,
// transcripts) and the keys directory (jwt.key, secret.key).
//
// The secret key is mandatory: database values at rest are AES-256-GCM sealed
// under keys derived from secret.key (see the db package), so restoring a
// database without its key produces rows no one can ever decrypt again. A
// backup that does not carry secret.key refuses to restore, and a restore
// refuses to silently replace an existing, different secret.key.
//
// Layout inside the archive:
//
//	backup/meta.json   format version, timestamps, database name, key files
//	pg/database.dump   pg_dump --format=custom output
//	keys/<files>       the keys directory (secret.key, jwt.key)
//	data/<tree>        the runtime data directory
//
// Tar headers are written in PAX format and carry every entry's permission
// bits and numeric uid/gid, so a restore recreates 0600 key files and 0700
// key directories, and — when it runs as root on behalf of the container's
// unprivileged runtime user (uid 10001) — re-applies the recorded ownership.
package backup

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	// archiveFormat is bumped when the on-disk layout changes. A restore
	// accepts archives of this version or lower.
	archiveFormat = 1

	// metaEntry documents the archive; written first.
	metaEntry = "backup/meta.json"
	// pgDumpEntry is the pg_dump custom-format stream.
	pgDumpEntry = "pg/database.dump"
	// keysPrefix and dataPrefix root the two trees inside the archive.
	keysPrefix = "keys/"
	dataPrefix = "data/"
)

// Meta is the archive manifest (backup/meta.json).
type Meta struct {
	Format       int       `json:"format"`
	CreatedAt    time.Time `json:"created_at"`
	ArtexVersion string    `json:"artex_version"`
	Database     string    `json:"database"`
	KeyFiles     []string  `json:"key_files"`
}

// Options describes one backup run. DSN uses the same resolution as the
// server (config.PostgresDSN); DataDir and KeyDir are the directories the
// running server uses.
type Options struct {
	Out       string // output archive path, conventionally *.tar.zst
	DataDir   string // runtime data directory to include
	KeyDir    string // keys directory to include (secret.key, jwt.key)
	DSN       string // PostgreSQL connection string to dump
	PgDumpBin string // pg_dump binary; empty means "pg_dump" from PATH
	Version   string // build version recorded in the manifest
}

// Result reports what one backup run wrote.
type Result struct {
	Out       string
	Size      int64
	Database  string
	DumpBytes int64
	Entries   int
	Skipped   int // entries that are neither dir, regular file nor symlink
}

// Run writes the one-file backup archive. The archive is staged next to Out
// and renamed into place only when complete, so a failed run never leaves a
// half-written archive at the requested path.
func Run(ctx context.Context, opts Options) (*Result, error) {
	if strings.TrimSpace(opts.Out) == "" {
		return nil, errors.New("backup: output path is required")
	}
	if strings.TrimSpace(opts.DSN) == "" {
		return nil, errors.New("backup: no database DSN configured")
	}
	if opts.PgDumpBin == "" {
		opts.PgDumpBin = "pg_dump"
	}
	if _, err := exec.LookPath(opts.PgDumpBin); err != nil {
		return nil, fmt.Errorf("backup: find %s: %w (install the PostgreSQL client tools, e.g. postgresql-client)", opts.PgDumpBin, err)
	}
	for name, dir := range map[string]string{"data": opts.DataDir, "keys": opts.KeyDir} {
		if strings.TrimSpace(dir) == "" {
			return nil, fmt.Errorf("backup: %s directory is required", name)
		}
		if fi, err := os.Stat(dir); err != nil {
			return nil, fmt.Errorf("backup: %s directory: %w", name, err)
		} else if !fi.IsDir() {
			return nil, fmt.Errorf("backup: %s directory %s is not a directory", name, dir)
		}
	}

	outDir := filepath.Dir(opts.Out)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("backup: create output directory: %w", err)
	}

	// pg_dump writes the custom-format archive to stdout; capture it in a
	// temp file first so a pg_dump failure is reported before any archive is
	// written, and so the dump lands in the tar with one seekable io.Copy.
	dump, err := os.CreateTemp(outDir, ".artex-pgdump-*.dump")
	if err != nil {
		return nil, fmt.Errorf("backup: stage pg_dump output: %w", err)
	}
	dumpName := dump.Name()
	defer os.Remove(dumpName)

	cmd := exec.CommandContext(ctx, opts.PgDumpBin, "--format=custom", "--no-password", "--dbname="+opts.DSN)
	cmd.Stdout = dump
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("backup: pg_dump: %s", msg)
	}
	dumpSize, err := dump.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, fmt.Errorf("backup: measure pg_dump output: %w", err)
	}
	if _, err := dump.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("backup: rewind pg_dump output: %w", err)
	}

	staged, err := os.CreateTemp(outDir, ".artex-backup-*.tar.zst")
	if err != nil {
		return nil, fmt.Errorf("backup: stage archive: %w", err)
	}
	stagedName := staged.Name()
	defer os.Remove(stagedName) // no-op after the successful rename

	res := &Result{Out: opts.Out, Database: dbnameFromDSN(opts.DSN), DumpBytes: dumpSize}

	zw, err := zstd.NewWriter(staged)
	if err != nil {
		return nil, fmt.Errorf("backup: zstd writer: %w", err)
	}
	tw := tar.NewWriter(zw)

	meta := Meta{
		Format:       archiveFormat,
		CreatedAt:    time.Now().UTC(),
		ArtexVersion: opts.Version,
		Database:     res.Database,
	}
	if err := writeMeta(tw, meta); err != nil {
		return nil, err
	}
	if err := writeEntryFromFile(tw, pgDumpEntry, dump); err != nil {
		return nil, err
	}
	n, skipped, err := writeTree(tw, opts.KeyDir, keysPrefix)
	if err != nil {
		return nil, err
	}
	res.Entries += n
	res.Skipped += skipped
	n, skipped, err = writeTree(tw, opts.DataDir, dataPrefix)
	if err != nil {
		return nil, err
	}
	res.Entries += n
	res.Skipped += skipped

	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("backup: finish tar: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("backup: finish zstd: %w", err)
	}
	if err := staged.Sync(); err != nil {
		return nil, fmt.Errorf("backup: flush archive: %w", err)
	}
	if err := staged.Close(); err != nil {
		return nil, fmt.Errorf("backup: close archive: %w", err)
	}
	if err := os.Chmod(stagedName, 0o600); err != nil {
		return nil, fmt.Errorf("backup: restrict archive permissions: %w", err)
	}
	if err := os.Rename(stagedName, opts.Out); err != nil {
		return nil, fmt.Errorf("backup: move archive into place: %w", err)
	}
	if fi, err := os.Stat(opts.Out); err == nil {
		res.Size = fi.Size()
	}
	return res, nil
}

// writeMeta serializes the manifest as the first entry.
func writeMeta(tw *tar.Writer, meta Meta) error {
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("backup: encode manifest: %w", err)
	}
	hdr := &tar.Header{
		Format:   tar.FormatPAX,
		Name:     metaEntry,
		Typeflag: tar.TypeReg,
		Size:     int64(len(b)),
		Mode:     0o600,
		ModTime:  time.Now(),
		Uid:      0,
		Gid:      0,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("backup: write manifest header: %w", err)
	}
	if _, err := tw.Write(b); err != nil {
		return fmt.Errorf("backup: write manifest: %w", err)
	}
	return nil
}

// writeEntryFromFile copies an open file into the archive under name.
func writeEntryFromFile(tw *tar.Writer, name string, f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("backup: stat %s: %w", name, err)
	}
	hdr := &tar.Header{
		Format:   tar.FormatPAX,
		Name:     name,
		Typeflag: tar.TypeReg,
		Size:     fi.Size(),
		Mode:     0o600,
		ModTime:  fi.ModTime(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("backup: write %s header: %w", name, err)
	}
	if _, err := io.Copy(tw, f); err != nil {
		return fmt.Errorf("backup: write %s: %w", name, err)
	}
	return nil
}

// writeTree archives the directory tree at root under prefix, preserving each
// entry's permission bits and numeric uid/gid (PAX headers). Symlinks are
// stored as links; every other entry kind (sockets, FIFOs, devices) is
// skipped, mirroring the task-archive packer — a named pipe in a workspace
// must not hang the backup.
func writeTree(tw *tar.Writer, root, prefix string) (entries, skipped int, err error) {
	info, err := os.Lstat(root)
	if err != nil {
		return 0, 0, fmt.Errorf("backup: read %s: %w", root, err)
	}
	if !info.IsDir() {
		return 0, 0, fmt.Errorf("backup: %s is not a directory", root)
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("backup: read %s: %w", path, walkErr)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return fmt.Errorf("backup: relativize %s: %w", path, err)
		}
		name := prefix + filepath.ToSlash(rel)
		if rel == "." {
			name = strings.TrimSuffix(prefix, "/")
		}
		fi, err := d.Info()
		if err != nil {
			return fmt.Errorf("backup: stat %s: %w", path, err)
		}
		uid, gid := fileOwner(fi)
		hdr := &tar.Header{
			Format:  tar.FormatPAX,
			Name:    name,
			ModTime: fi.ModTime(),
			Uid:     uid,
			Gid:     gid,
		}
		switch {
		case fi.IsDir():
			hdr.Typeflag = tar.TypeDir
			hdr.Mode = int64(fi.Mode().Perm())
		case fi.Mode()&os.ModeSymlink != 0:
			link, err := os.Readlink(path)
			if err != nil {
				return fmt.Errorf("backup: readlink %s: %w", path, err)
			}
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = link
			hdr.Mode = int64(fi.Mode().Perm())
		case fi.Mode().IsRegular():
			hdr.Typeflag = tar.TypeReg
			hdr.Size = fi.Size()
			hdr.Mode = int64(fi.Mode().Perm())
		default:
			skipped++
			return nil
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return fmt.Errorf("backup: write header for %s: %w", name, err)
		}
		if hdr.Typeflag == tar.TypeReg {
			f, err := os.Open(path)
			if err != nil {
				return fmt.Errorf("backup: open %s: %w", path, err)
			}
			_, err = io.Copy(tw, f)
			f.Close()
			if err != nil {
				return fmt.Errorf("backup: write %s: %w", name, err)
			}
		}
		entries++
		return nil
	})
	if err != nil {
		return 0, skipped, err
	}
	return entries, skipped, nil
}

// dbnameFromDSN extracts the database name from a postgres:// URL DSN; ""
// when the DSN does not carry one.
func dbnameFromDSN(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(u.Path, "/")
}

// openArchive opens a backup archive and returns its tar reader over the
// decompressed stream. The returned close func closes the file.
func openArchive(path string) (*os.File, *tar.Reader, func(), error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open archive %s: %w", path, err)
	}
	close := func() { f.Close() }
	zr, err := zstd.NewReader(f)
	if err != nil {
		close()
		return nil, nil, nil, fmt.Errorf("read archive %s: not zstd: %w", path, err)
	}
	// The decoder stays open for the caller's reads; closing the file at the
	// end of the stream is enough.
	return f, tar.NewReader(zr.IOReadCloser()), close, nil
}
