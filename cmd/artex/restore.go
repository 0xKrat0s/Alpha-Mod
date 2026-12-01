package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"path/filepath"
	"sort"

	"github.com/Autumn-27/artex/backup"
	"github.com/Autumn-27/artex/config"
)

// runRestore implements `artex restore --from <file.tar.zst>`: keys and data
// files with their archived permissions, pg_restore into a fresh database,
// then verification (secrets decrypt, migrations at latest, smoke query per
// core table). A non-empty target database is refused without --force.
func runRestore(argv []string) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	from := fs.String("from", "", "backup archive path (required)")
	dataDir := fs.String("data", filepath.Join(config.BaseDir(), "data"), "data directory to restore into")
	force := fs.Bool("force", false, "drop and restore even when the target database is non-empty, and replace an existing secret.key")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: artex restore --from <file.tar.zst> [--data DIR] [--force]\n\nRestores the keys directory, the data directory and the database from a backup archive, then verifies: secrets decrypt, migrations at latest, smoke query per core table. Stop the server first. A non-empty target database is refused without --force.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		log.Printf("[restore] unexpected argument %q", fs.Arg(0))
		fs.Usage()
		return 2
	}
	if *from == "" {
		log.Println("[restore] --from is required")
		fs.Usage()
		return 2
	}
	dsn, source, err := config.PostgresDSN()
	if err != nil {
		log.Printf("[restore] %v", err)
		return 1
	}
	log.Printf("[restore] database config source: %s", source)
	res, err := backup.Restore(context.Background(), backup.RestoreOptions{
		From: *from, DataDir: *dataDir, KeyDir: config.KeyDir(), DSN: dsn, Force: *force,
	})
	if err != nil {
		log.Printf("[restore] %v", err)
		return 1
	}
	tables := make([]string, 0, len(res.Tables))
	for t := range res.Tables {
		tables = append(tables, t)
	}
	sort.Strings(tables)
	for _, t := range tables {
		log.Printf("[restore] smoke: %s: %d row(s)", t, res.Tables[t])
	}
	log.Printf("[restore] verified: database %q at migration %04d (%s), secrets decrypt, %d files restored",
		res.Database, res.MigrationVersion, res.MigrationName, res.Entries)
	return 0
}
