package directory

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"
)

// ACMEValueMeta summarizes a stored acme_storage entry or virtual prefix.
type ACMEValueMeta struct {
	Key        string
	Size       int64
	UpdatedAt  int64
	IsTerminal bool
}

func validateACMEKey(key string) (string, error) {
	clean := strings.Trim(strings.TrimSpace(key), "/")
	if clean == "" || len(clean) > 512 || strings.Contains(clean, "..") {
		return "", fmt.Errorf("directory: invalid acme key %q", key)
	}
	return clean, nil
}

func escapeSQLLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func acmeLockName(name string) string {
	sum := sha256.Sum256([]byte(name))
	return "hermex_acme_" + hex.EncodeToString(sum[:20])
}

// SetACMEValue stores a CertMagic entry in MariaDB, wrapping its bytes when key_secret is set.
func (d *SQLDirectory) SetACMEValue(ctx context.Context, key string, val []byte, updatedAt int64) error {
	clean, err := validateACMEKey(key)
	if err != nil {
		return err
	}
	stored, err := d.wrapKey(wrapACME, string(val))
	if err != nil {
		return err
	}
	res, err := d.db.ExecContext(ctx,
		`INSERT INTO acme_storage (k, v, size_bytes, updated_at)
		 VALUES (?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   v = VALUES(v),
		   size_bytes = VALUES(size_bytes),
		   updated_at = VALUES(updated_at)`,
		clean, []byte(stored), int64(len(val)), updatedAt,
	)
	if err != nil {
		return err
	}
	return checkExecResult(res)
}

// GetACMEValue loads and unwraps a CertMagic value, returning fs.ErrNotExist when absent.
func (d *SQLDirectory) GetACMEValue(ctx context.Context, key string) ([]byte, error) {
	clean, err := validateACMEKey(key)
	if err != nil {
		return nil, fs.ErrNotExist
	}
	var raw []byte
	var sizeBytes int64
	err = d.db.QueryRowContext(ctx, `SELECT v, size_bytes FROM acme_storage WHERE k = ?`, clean).Scan(&raw, &sizeBytes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, err
	}
	unwrapped, err := d.unwrapKey(wrapACME, string(raw))
	if err != nil {
		return nil, err
	}
	out := []byte(unwrapped.plain)
	if d.rewrapNeeded(unwrapped.wrapped) {
		if wErr := d.SetACMEValue(ctx, clean, out, 0); wErr != nil {
			d.warn("directory.acme.rewrap_fail", wErr, nil)
		}
	}
	return out, nil
}

// StatACMEValue returns terminal or virtual-directory metadata for key.
func (d *SQLDirectory) StatACMEValue(ctx context.Context, key string) (ACMEValueMeta, error) {
	clean, err := validateACMEKey(key)
	if err != nil {
		return ACMEValueMeta{}, fs.ErrNotExist
	}
	var sizeBytes, updatedAt int64
	err = d.db.QueryRowContext(ctx, `SELECT size_bytes, updated_at FROM acme_storage WHERE k = ?`, clean).Scan(&sizeBytes, &updatedAt)
	if err == nil {
		return ACMEValueMeta{Key: clean, Size: sizeBytes, UpdatedAt: updatedAt, IsTerminal: true}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ACMEValueMeta{}, err
	}
	return d.statACMEPrefix(ctx, clean)
}

func (d *SQLDirectory) statACMEPrefix(ctx context.Context, clean string) (ACMEValueMeta, error) {
	var maxUpdated sql.NullInt64
	likePat := escapeSQLLike(clean) + "/%"
	err := d.db.QueryRowContext(ctx, `SELECT MAX(updated_at) FROM acme_storage WHERE k LIKE ? ESCAPE '\\'`, likePat).Scan(&maxUpdated)
	if err != nil {
		return ACMEValueMeta{}, err
	}
	if !maxUpdated.Valid {
		return ACMEValueMeta{}, fs.ErrNotExist
	}
	return ACMEValueMeta{Key: clean, UpdatedAt: maxUpdated.Int64, IsTerminal: false}, nil
}

// ExistsACMEKey reports whether key exists as an exact row or directory prefix.
func (d *SQLDirectory) ExistsACMEKey(ctx context.Context, key string) (bool, error) {
	_, err := d.StatACMEValue(ctx, key)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// DeleteACMEPrefix removes an exact key and any nested child keys under key/.
func (d *SQLDirectory) DeleteACMEPrefix(ctx context.Context, key string) error {
	clean, err := validateACMEKey(key)
	if err != nil {
		return nil
	}
	likePat := escapeSQLLike(clean) + "/%"
	_, err = d.db.ExecContext(ctx, `DELETE FROM acme_storage WHERE k = ? OR k LIKE ? ESCAPE '\\'`, clean, likePat)
	return err
}

// ListACMEKeys lists keys matching prefix using CertMagic FileStorage semantics.
func (d *SQLDirectory) ListACMEKeys(ctx context.Context, prefix string, recursive bool) ([]string, error) {
	clean := strings.Trim(strings.TrimSpace(prefix), "/")
	if clean != "" {
		if _, err := validateACMEKey(clean); err != nil {
			return nil, fs.ErrNotExist
		}
	}
	keys, err := d.queryACMEPrefixKeys(ctx, clean)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fs.ErrNotExist
	}
	return buildListedACMEKeys(clean, keys, recursive), nil
}

func (d *SQLDirectory) queryACMEPrefixKeys(ctx context.Context, clean string) (out []string, err error) {
	var rows *sql.Rows
	if clean == "" {
		rows, err = d.db.QueryContext(ctx, `SELECT k FROM acme_storage ORDER BY k`)
	} else {
		likePat := escapeSQLLike(clean) + "/%"
		rows, err = d.db.QueryContext(ctx, `SELECT k FROM acme_storage WHERE k = ? OR k LIKE ? ESCAPE '\\' ORDER BY k`, clean, likePat)
	}
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var k string
		if sErr := rows.Scan(&k); sErr != nil {
			return nil, sErr
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func buildListedACMEKeys(clean string, leafKeys []string, recursive bool) []string {
	set := map[string]bool{}
	for idx := range leafKeys {
		k := leafKeys[idx]
		if k == clean {
			continue
		}
		collectACMERelativePaths(set, clean, k, recursive)
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func collectACMERelativePaths(set map[string]bool, clean, k string, recursive bool) {
	rel := k
	if clean != "" {
		rel = strings.TrimPrefix(k, clean+"/")
	}
	if rel == "" {
		return
	}
	parts := strings.Split(rel, "/")
	if !recursive {
		set[joinACMEKey(clean, parts[0])] = true
		return
	}
	cur := clean
	for idx := range parts {
		cur = joinACMEKey(cur, parts[idx])
		set[cur] = true
	}
}

func joinACMEKey(base, elem string) string {
	if base == "" {
		return elem
	}
	return base + "/" + elem
}

// CountACMEValues returns the total number of stored ACME rows.
func (d *SQLDirectory) CountACMEValues(ctx context.Context) (int64, error) {
	var n int64
	if err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM acme_storage`).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// AcquireACMELock blocks until a connection-pinned MariaDB GET_LOCK succeeds or ctx ends.
func (d *SQLDirectory) AcquireACMELock(ctx context.Context, name string) (func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, err := d.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	lockName := acmeLockName(name)
	for {
		var got sql.NullInt64
		if qErr := c.QueryRowContext(ctx, `SELECT GET_LOCK(?, 0)`, lockName).Scan(&got); qErr != nil {
			return nil, errors.Join(qErr, c.Close())
		}
		if !got.Valid {
			return nil, errors.Join(fmt.Errorf("directory: acme lock %q errored", name), c.Close())
		}
		if got.Int64 == 1 {
			return makeACMELockRelease(c, lockName), nil
		}
		if wErr := waitACMELockRetry(ctx); wErr != nil {
			return nil, errors.Join(wErr, c.Close())
		}
	}
}

func waitACMELockRetry(ctx context.Context) error {
	t := time.NewTimer(50 * time.Millisecond)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func makeACMELockRelease(c *sql.Conn, lockName string) func() error {
	released := false
	return func() error {
		if released {
			return nil
		}
		released = true
		res, relErr := c.ExecContext(context.Background(), `SELECT RELEASE_LOCK(?)`, lockName)
		if relErr == nil && res == nil {
			relErr = errors.New("directory: nil ACME lock release result")
		}
		return errors.Join(relErr, c.Close())
	}
}
