package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"path/filepath"

	"github.com/Autumn-27/artex/backup"
	"github.com/Autumn-27/artex/config"
)

// runBackup implements `artex backup --out <file.tar.zst>`: one zstd-compressed
// tar with the pg_dump of the configured database (same DSN resolution as the
// server), the runtime data directory and the keys directory — secret.key
// included, without which the restored database could never decrypt again.
//
// The server must be stopped first: pg_dump gives a transactionally consistent
// database snapshot, but the data directory is copied file by file and is only
// consistent while no task is writing.
func runBackup(argv []string) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	out := fs.String("out", "", "output archive path, e.g. /var/backups/artex-2026-01-02.tar.zst (required)")
	dataDir := fs.String("data", filepath.Join(config.BaseDir(), "data"), "runtime data directory to include (default: the server's data dir)")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: artex backup --out <file.tar.zst> [--data DIR]\n\nStop the server first. Writes one zstd-compressed tar holding the pg_dump of the configured database, the data directory and the keys directory (secret.key included: restore requires it).\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		log.Printf("[backup] unexpected argument %q", fs.Arg(0))
		fs.Usage()
		return 2
	}
	if *out == "" {
		log.Println("[backup] --out is required")
		fs.Usage()
		return 2
	}
	dsn, source, err := config.PostgresDSN()
	if err != nil {
		log.Printf("[backup] %v", err)
		return 1
	}
	log.Printf("[backup] database config source: %s", source)
	res, err := backup.Run(context.Background(), backup.Options{
		Out: *out, DataDir: *dataDir, KeyDir: config.KeyDir(), DSN: dsn, Version: version,
	})
	if err != nil {
		log.Printf("[backup] %v", err)
		return 1
	}
	log.Printf("[backup] wrote %s (%d bytes): database %q, pg_dump %d bytes, %d entries (%d non-file entries skipped)",
		res.Out, res.Size, res.Database, res.DumpBytes, res.Entries, res.Skipped)
	return 0
}
