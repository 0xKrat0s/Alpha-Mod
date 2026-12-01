package backup

import (
	"database/sql"

	"github.com/Autumn-27/artex/db"
	"github.com/jackc/pgx/v5"
)

// sqlOpenForTest opens a database/sql handle through the pgx driver, the way
// the production code does.
func sqlOpenForTest(dsn string) (*db.DB, error) {
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	return &db.DB{DB: conn}, nil
}

func pgQuoteIdent(name string) string { return pgx.Identifier{name}.Sanitize() }
