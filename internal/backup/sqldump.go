package backup

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// DumpDatabaseSQL writes a consistent, pure-Go MariaDB logical dump to w.
// It pins one connection with REPEATABLE READ + START TRANSACTION WITH
// CONSISTENT SNAPSHOT so every table reflects the same instant. When
// includeLogs is false, system_logs schema is dumped without rows.
func DumpDatabaseSQL(ctx context.Context, db *sql.DB, dbName string, includeLogs bool, w io.Writer) error {
	if db == nil {
		return errors.New("backup: nil database handle")
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("backup: acquire snapshot conn: %w", err)
	}
	defer closeBodyQuiet(conn)
	return dumpPinnedConn(ctx, conn, dbName, includeLogs, w)
}

func dumpPinnedConn(ctx context.Context, conn *sql.Conn, dbName string, includeLogs bool, w io.Writer) (retErr error) {
	if _, err := conn.ExecContext(ctx, `SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ`); err != nil {
		return fmt.Errorf("backup: set isolation level: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `START TRANSACTION WITH CONSISTENT SNAPSHOT`); err != nil {
		return fmt.Errorf("backup: start consistent snapshot: %w", err)
	}
	defer func() {
		if _, rbErr := conn.ExecContext(context.Background(), `ROLLBACK`); rbErr != nil && retErr == nil {
			retErr = rbErr
		}
	}()

	bw := bufio.NewWriterSize(w, 64*1024)
	if _, err := fmt.Fprintf(bw, "-- hermEX pure-Go MariaDB logical dump (%s) UTC=%s\nSET NAMES utf8mb4;\nSET FOREIGN_KEY_CHECKS=0;\n\n",
		strings.ReplaceAll(dbName, "`", ""), time.Now().UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	if err := dumpAllTables(ctx, conn, bw, includeLogs); err != nil {
		return err
	}
	if _, err := bw.WriteString("SET FOREIGN_KEY_CHECKS=1;\n"); err != nil {
		return err
	}
	return bw.Flush()
}

func dumpAllTables(ctx context.Context, conn *sql.Conn, bw *bufio.Writer, includeLogs bool) error {
	tables, err := listBaseTables(ctx, conn)
	if err != nil {
		return err
	}
	for _, tbl := range tables {
		dumpRows := includeLogs || tbl != "system_logs"
		if err := dumpSingleTable(ctx, conn, bw, tbl, dumpRows); err != nil {
			return err
		}
	}
	return nil
}

func listBaseTables(ctx context.Context, conn *sql.Conn) ([]string, error) {
	rows, err := conn.QueryContext(ctx, `SHOW FULL TABLES WHERE Table_type = 'BASE TABLE'`)
	if err != nil {
		return nil, fmt.Errorf("backup: list tables: %w", err)
	}
	defer closeBodyQuiet(rows)
	var out []string
	for rows.Next() {
		var name, tblType string
		if err := rows.Scan(&name, &tblType); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

func dumpSingleTable(ctx context.Context, conn *sql.Conn, bw *bufio.Writer, tbl string, dumpRows bool) error {
	quoted := quoteIdent(tbl)
	var name, ddl string
	if err := conn.QueryRowContext(ctx, `SHOW CREATE TABLE `+quoted).Scan(&name, &ddl); err != nil {
		return fmt.Errorf("backup: show create table %s: %w", tbl, err)
	}
	if _, err := fmt.Fprintf(bw, "DROP TABLE IF EXISTS %s;\n%s;\n\n", quoted, ddl); err != nil {
		return err
	}
	if !dumpRows {
		return nil
	}
	return dumpTableRows(ctx, conn, bw, tbl, quoted)
}

func dumpTableRows(ctx context.Context, conn *sql.Conn, bw *bufio.Writer, tbl, quoted string) error {
	// #nosec G202 -- quoted is sanitized via quoteIdent from database metadata
	rows, err := conn.QueryContext(ctx, `SELECT * FROM `+quoted)
	if err != nil {
		return fmt.Errorf("backup: select %s: %w", tbl, err)
	}
	defer closeBodyQuiet(rows)
	colTypes, colList, err := readDumpColumns(rows)
	if err != nil {
		return err
	}
	return writeInsertBatches(bw, quoted, colList, colTypes, rows)
}

func readDumpColumns(rows *sql.Rows) ([]*sql.ColumnType, string, error) {
	cols, err := rows.Columns()
	if err != nil {
		return nil, "", err
	}
	colTypes, err := rows.ColumnTypes()
	if err != nil {
		return nil, "", err
	}
	qCols := make([]string, len(cols))
	for i, c := range cols {
		qCols[i] = quoteIdent(c)
	}
	return colTypes, strings.Join(qCols, ", "), nil
}

func writeInsertBatches(bw *bufio.Writer, quotedTbl, colList string, colTypes []*sql.ColumnType, rows *sql.Rows) error {
	rawVals := make([]sql.RawBytes, len(colTypes))
	scanDest := make([]any, len(colTypes))
	for i := range rawVals {
		scanDest[i] = &rawVals[i]
	}
	const batchLimit = 200
	var batch int
	for rows.Next() {
		if err := rows.Scan(scanDest...); err != nil {
			return err
		}
		if err := writeOneTuple(bw, quotedTbl, colList, colTypes, rawVals, &batch, batchLimit); err != nil {
			return err
		}
	}
	if batch > 0 {
		if _, err := bw.WriteString(";\n\n"); err != nil {
			return err
		}
	}
	return rows.Err()
}

func writeOneTuple(bw *bufio.Writer, quotedTbl, colList string, colTypes []*sql.ColumnType, rawVals []sql.RawBytes, batch *int, limit int) error {
	if *batch == 0 {
		if _, err := fmt.Fprintf(bw, "INSERT INTO %s (%s) VALUES\n(", quotedTbl, colList); err != nil {
			return err
		}
	} else if _, err := bw.WriteString(",\n("); err != nil {
		return err
	}
	for i, rv := range rawVals {
		if i > 0 {
			if err := bw.WriteByte(','); err != nil {
				return err
			}
		}
		if err := writeSQLValue(bw, colTypes[i].DatabaseTypeName(), rv); err != nil {
			return err
		}
	}
	if err := bw.WriteByte(')'); err != nil {
		return err
	}
	*batch++
	if *batch >= limit {
		*batch = 0
		_, err := bw.WriteString(";\n")
		return err
	}
	return nil
}

func writeSQLValue(bw *bufio.Writer, dbType string, rv sql.RawBytes) error {
	if rv == nil {
		_, err := bw.WriteString("NULL")
		return err
	}
	upper := strings.ToUpper(dbType)
	if isNumericType(upper) && len(rv) > 0 {
		_, err := bw.Write(rv)
		return err
	}
	if isBinaryType(upper) {
		_, err := fmt.Fprintf(bw, "X'%s'", hex.EncodeToString(rv))
		return err
	}
	return writeEscapedSQLString(bw, rv)
}

func isNumericType(upper string) bool {
	switch upper {
	case "TINYINT", "SMALLINT", "MEDIUMINT", "INT", "INTEGER", "BIGINT",
		"UNSIGNED BIGINT", "UNSIGNED INT", "FLOAT", "DOUBLE", "DECIMAL", "BIT":
		return true
	}
	return false
}

func isBinaryType(upper string) bool {
	return strings.Contains(upper, "BLOB") || strings.Contains(upper, "BINARY")
}

func writeEscapedSQLString(bw *bufio.Writer, b []byte) error {
	if err := bw.WriteByte('\''); err != nil {
		return err
	}
	for _, c := range b {
		var esc string
		switch c {
		case 0:
			esc = `\0`
		case '\n':
			esc = `\n`
		case '\r':
			esc = `\r`
		case '\\':
			esc = `\\`
		case '\'':
			esc = `\'`
		default:
			if err := bw.WriteByte(c); err != nil {
				return err
			}
			continue
		}
		if _, err := bw.WriteString(esc); err != nil {
			return err
		}
	}
	return bw.WriteByte('\'')
}

func quoteIdent(ident string) string {
	return "`" + strings.ReplaceAll(ident, "`", "``") + "`"
}

// RestoreDatabaseSQL replays SQL statements from r onto db inside an explicit
// single connection, supporting quoted strings and comments produced by both
// mariadb-dump and DumpDatabaseSQL.
func RestoreDatabaseSQL(ctx context.Context, db *sql.DB, r io.Reader) error {
	if db == nil {
		return errors.New("backup: nil database handle")
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if cErr := conn.Close(); cErr != nil {
			_ = cErr
		}
	}()
	return execSQLStream(ctx, conn, r)
}

func execSQLStream(ctx context.Context, conn *sql.Conn, r io.Reader) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 64*1024*1024)
	var stmt []byte
	inStr := false
	esc := false
	for sc.Scan() {
		line := sc.Bytes()
		if !inStr && isCommentOrEmpty(line) {
			continue
		}
		consumeSQLLine(line, &stmt, &inStr, &esc)
		if !inStr && endsWithSemicolon(stmt) {
			if err := execPendingStatement(ctx, conn, &stmt); err != nil {
				return err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return execTrailingStatement(ctx, conn, stmt)
}

func execPendingStatement(ctx context.Context, conn *sql.Conn, stmt *[]byte) error {
	q := strings.TrimSuffix(strings.TrimSpace(string(*stmt)), ";")
	*stmt = (*stmt)[:0]
	if q == "" {
		return nil
	}
	if _, err := conn.ExecContext(ctx, q); err != nil {
		return fmt.Errorf("backup: restore sql statement: %w", err)
	}
	return nil
}

func execTrailingStatement(ctx context.Context, conn *sql.Conn, stmt []byte) error {
	left := strings.TrimSpace(string(stmt))
	if left == "" || isCommentOrEmpty([]byte(left)) {
		return nil
	}
	_, err := conn.ExecContext(ctx, strings.TrimSuffix(left, ";"))
	return err
}

func isCommentOrEmpty(line []byte) bool {
	trimmed := bytes.TrimSpace(line)
	return len(trimmed) == 0 || bytes.HasPrefix(trimmed, []byte("--")) || bytes.HasPrefix(trimmed, []byte("#"))
}

func consumeSQLLine(line []byte, stmt *[]byte, inStr, esc *bool) {
	if len(*stmt) > 0 {
		*stmt = append(*stmt, '\n')
	}
	*stmt = append(*stmt, line...)
	for _, b := range line {
		if *esc {
			*esc = false
			continue
		}
		if *inStr && b == '\\' {
			*esc = true
			continue
		}
		if b == '\'' {
			*inStr = !*inStr
		}
	}
}

func endsWithSemicolon(b []byte) bool {
	trimmed := bytes.TrimSpace(b)
	return len(trimmed) > 0 && trimmed[len(trimmed)-1] == ';'
}

// ParseSizeString parses size numbers safely for diagnostics.
func ParseSizeString(s string) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0
	}
	return v
}
