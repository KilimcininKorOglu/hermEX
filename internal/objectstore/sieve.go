package objectstore

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// SieveScript represents one user Sieve script stored in the mailbox object store.
type SieveScript struct {
	ID        int64
	Name      string
	Script    string
	IsActive  bool
	SizeBytes int64
	UpdatedAt int64
	ChangeSeq int64
}

var (
	ErrSieveScriptActive = errors.New("objectstore: cannot delete active sieve script")
	ErrSieveAlreadyExist = errors.New("objectstore: sieve script already exists")
	ErrSieveQuota        = errors.New("objectstore: sieve script quota exceeded")
	ErrInvalidSieveName  = errors.New("objectstore: invalid sieve script name")
)

func validateSieveName(name string) error {
	if name == "" || strings.TrimSpace(name) == "" || len(name) > 128 || !utf8.ValidString(name) {
		return ErrInvalidSieveName
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return ErrInvalidSieveName
		}
	}
	return nil
}

// ListSieveScripts returns every stored Sieve script in deterministic order.
func (s *Store) ListSieveScripts() (out []SieveScript, err error) {
	rows, err := s.objdb.Query(
		`SELECT script_id, name, script, is_active, size_bytes, updated_at, change_seq
		   FROM sieve_scripts ORDER BY is_active DESC, name ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		sc, scanErr := scanSieveRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

func scanSieveRow(s interface {
	Scan(dest ...any) error
}) (SieveScript, error) {
	var sc SieveScript
	var active int
	if err := s.Scan(&sc.ID, &sc.Name, &sc.Script, &active, &sc.SizeBytes, &sc.UpdatedAt, &sc.ChangeSeq); err != nil {
		return SieveScript{}, err
	}
	sc.IsActive = active != 0
	return sc, nil
}

// GetSieveScript fetches one script by case-insensitive name.
func (s *Store) GetSieveScript(name string) (SieveScript, error) {
	row := s.objdb.QueryRow(
		`SELECT script_id, name, script, is_active, size_bytes, updated_at, change_seq
		   FROM sieve_scripts WHERE name = ?`, name,
	)
	sc, err := scanSieveRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SieveScript{}, ErrNotFound
	}
	return sc, err
}

// GetSieveScriptByID fetches one script by numeric id.
func (s *Store) GetSieveScriptByID(id int64) (SieveScript, error) {
	row := s.objdb.QueryRow(
		`SELECT script_id, name, script, is_active, size_bytes, updated_at, change_seq
		   FROM sieve_scripts WHERE script_id = ?`, id,
	)
	sc, err := scanSieveRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SieveScript{}, ErrNotFound
	}
	return sc, err
}

// GetActiveSieveScript returns the mailbox's active Sieve script if one is set.
func (s *Store) GetActiveSieveScript() (SieveScript, bool, error) {
	row := s.objdb.QueryRow(
		`SELECT script_id, name, script, is_active, size_bytes, updated_at, change_seq
		   FROM sieve_scripts WHERE is_active = 1 LIMIT 1`,
	)
	sc, err := scanSieveRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SieveScript{}, false, nil
	}
	if err != nil {
		return SieveScript{}, false, err
	}
	return sc, true, nil
}

// PutSieveScript inserts or replaces a named Sieve script while enforcing quotas.
func (s *Store) PutSieveScript(name, script string, maxScripts int, maxBytes int64) (_ SieveScript, err error) {
	if err := validateSieveName(name); err != nil {
		return SieveScript{}, err
	}
	if !utf8.ValidString(script) {
		return SieveScript{}, fmt.Errorf("%w: invalid UTF-8", ErrInvalidSieveName)
	}
	sizeBytes := int64(len(script))
	if maxBytes > 0 && sizeBytes > maxBytes {
		return SieveScript{}, ErrSieveQuota
	}
	tx, err := s.objdb.Begin()
	if err != nil {
		return SieveScript{}, err
	}
	defer rollbackTx(tx, &err)

	existingID, exists, err := lookupSieveIDTx(tx, name)
	if err != nil {
		return SieveScript{}, err
	}
	if err := checkSieveCountLimitTx(tx, exists, maxScripts); err != nil {
		return SieveScript{}, err
	}
	sc, seq, err := upsertSieveTx(tx, existingID, exists, name, script, sizeBytes, time.Now().Unix())
	if err != nil {
		return SieveScript{}, err
	}
	if err := tx.Commit(); err != nil {
		return SieveScript{}, err
	}
	s.publishChange("sieve", uint64(max(seq, 0)), name)
	return sc, nil
}

func lookupSieveIDTx(tx *sql.Tx, name string) (int64, bool, error) {
	var id int64
	err := tx.QueryRow(`SELECT script_id FROM sieve_scripts WHERE name = ?`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

func checkSieveCountLimitTx(tx *sql.Tx, exists bool, maxScripts int) error {
	if exists || maxScripts <= 0 {
		return nil
	}
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM sieve_scripts`).Scan(&count); err != nil {
		return err
	}
	if count >= maxScripts {
		return ErrSieveQuota
	}
	return nil
}

func upsertSieveTx(tx *sql.Tx, id int64, exists bool, name, script string, sizeBytes, now int64) (SieveScript, int64, error) {
	op := "create"
	if exists {
		op = "update"
	} else {
		res, err := tx.Exec(
			`INSERT INTO sieve_scripts (name, script, is_active, size_bytes, updated_at, change_seq)
			 VALUES (?, ?, 0, ?, ?, 0)`,
			name, script, sizeBytes, now,
		)
		if err != nil {
			return SieveScript{}, 0, err
		}
		id, err = res.LastInsertId()
		if err != nil {
			return SieveScript{}, 0, err
		}
	}
	seq, err := appendSieveChangeTx(tx, id, op, false)
	if err != nil {
		return SieveScript{}, 0, err
	}
	if _, err := tx.Exec(
		`UPDATE sieve_scripts SET name = ?, script = ?, size_bytes = ?, updated_at = ?, change_seq = ? WHERE script_id = ?`,
		name, script, sizeBytes, now, seq, id,
	); err != nil {
		return SieveScript{}, 0, err
	}
	sc, err := scanSieveRow(tx.QueryRow(
		`SELECT script_id, name, script, is_active, size_bytes, updated_at, change_seq FROM sieve_scripts WHERE script_id = ?`, id,
	))
	return sc, seq, err
}

func appendSieveChangeTx(tx *sql.Tx, scriptID int64, op string, deleted bool) (int64, error) {
	del := 0
	if deleted {
		del = 1
	}
	res, err := tx.Exec(`INSERT INTO sieve_changes (script_id, op, deleted) VALUES (?, ?, ?)`, scriptID, op, del)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SetActiveSieveScript activates name (or deactivates all scripts when name is empty).
func (s *Store) SetActiveSieveScript(name string) (err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)

	var targetID int64
	if name != "" {
		id, exists, lerr := lookupSieveIDTx(tx, name)
		if lerr != nil {
			return lerr
		}
		if !exists {
			return ErrNotFound
		}
		targetID = id
	}
	seq, err := applyActiveChangeTx(tx, targetID)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.publishChange("sieve", uint64(max(seq, 0)), name)
	return nil
}

func applyActiveChangeTx(tx *sql.Tx, targetID int64) (int64, error) {
	prevActive, err := activeSieveIDsTx(tx)
	if err != nil {
		return 0, err
	}
	var seq int64
	for _, id := range prevActive {
		if id == targetID {
			continue
		}
		if seq, err = setActiveBitTx(tx, id, 0); err != nil {
			return 0, err
		}
	}
	if targetID != 0 {
		if seq, err = setActiveBitTx(tx, targetID, 1); err != nil {
			return 0, err
		}
	}
	return seq, nil
}

func activeSieveIDsTx(tx *sql.Tx) (ids []int64, err error) {
	rows, err := tx.Query(`SELECT script_id FROM sieve_scripts WHERE is_active = 1`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func setActiveBitTx(tx *sql.Tx, id int64, bit int) (int64, error) {
	seq, err := appendSieveChangeTx(tx, id, "update", false)
	if err != nil {
		return 0, err
	}
	_, err = tx.Exec(`UPDATE sieve_scripts SET is_active = ?, change_seq = ? WHERE script_id = ?`, bit, seq, id)
	return seq, err
}

// RenameSieveScript renames oldName to newName, preserving active state.
func (s *Store) RenameSieveScript(oldName, newName string) (err error) {
	if err := validateSieveName(newName); err != nil {
		return err
	}
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)

	oldID, err := resolveRenamePairTx(tx, oldName, newName)
	if err != nil {
		return err
	}
	seq, err := appendSieveChangeTx(tx, oldID, "update", false)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE sieve_scripts SET name = ?, change_seq = ? WHERE script_id = ?`, newName, seq, oldID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.publishChange("sieve", uint64(max(seq, 0)), newName)
	return nil
}

func resolveRenamePairTx(tx *sql.Tx, oldName, newName string) (int64, error) {
	oldID, ok, err := lookupSieveIDTx(tx, oldName)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, ErrNotFound
	}
	newID, dup, err := lookupSieveIDTx(tx, newName)
	if err != nil {
		return 0, err
	}
	if dup && newID != oldID {
		return 0, ErrSieveAlreadyExist
	}
	return oldID, nil
}

// DeleteSieveScript deletes an inactive Sieve script, refusing an active one.
func (s *Store) DeleteSieveScript(name string) (err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)

	var id int64
	var active int
	err = tx.QueryRow(`SELECT script_id, is_active FROM sieve_scripts WHERE name = ?`, name).Scan(&id, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if active != 0 {
		return ErrSieveScriptActive
	}
	seq, err := appendSieveChangeTx(tx, id, "destroy", true)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM sieve_scripts WHERE script_id = ?`, id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.publishChange("sieve", uint64(max(seq, 0)), name)
	return nil
}

// SieveQuotaUsage returns total stored scripts and total script bytes.
func (s *Store) SieveQuotaUsage() (int, int64, error) {
	var count int
	var totalBytes int64
	err := s.objdb.QueryRow(`SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM sieve_scripts`).Scan(&count, &totalBytes)
	return count, totalBytes, err
}

// SieveState returns the current monotonic change state for SieveScript.
func (s *Store) SieveState() (int64, error) {
	var seq int64
	err := s.objdb.QueryRow(`SELECT COALESCE(MAX(seq), 0) FROM sieve_changes`).Scan(&seq)
	return seq, err
}

// SieveChangesSince implements RFC 8620/9661 SieveScript/changes semantics.
func (s *Store) SieveChangesSince(sinceSeq int64, maxChanges int) (newState int64, created, updated, destroyed []int64, more bool, err error) {
	newState, err = s.SieveState()
	if err != nil || sinceSeq >= newState {
		return newState, nil, nil, nil, false, err
	}
	createdMap, updatedMap, destroyedMap, more, err := s.scanSieveChanges(sinceSeq, maxChanges)
	if err != nil {
		return 0, nil, nil, nil, false, err
	}
	for id := range createdMap {
		if destroyedMap[id] {
			delete(destroyedMap, id)
			continue
		}
		created = append(created, id)
	}
	for id := range updatedMap {
		if !createdMap[id] && !destroyedMap[id] {
			updated = append(updated, id)
		}
	}
	for id := range destroyedMap {
		destroyed = append(destroyed, id)
	}
	return newState, created, updated, destroyed, more, nil
}

func (s *Store) scanSieveChanges(sinceSeq int64, maxChanges int) (created, updated, destroyed map[int64]bool, more bool, err error) {
	created = map[int64]bool{}
	updated = map[int64]bool{}
	destroyed = map[int64]bool{}
	rows, err := s.objdb.Query(`SELECT script_id, op, deleted FROM sieve_changes WHERE seq > ? ORDER BY seq ASC`, sinceSeq)
	if err != nil {
		return nil, nil, nil, false, err
	}
	defer closeRows(rows, &err)
	seen := map[int64]bool{}
	for rows.Next() {
		var id, del int64
		var op string
		if err := rows.Scan(&id, &op, &del); err != nil {
			return nil, nil, nil, false, err
		}
		if maxChanges > 0 && !seen[id] && len(seen) >= maxChanges {
			more = true
			break
		}
		seen[id] = true
		recordChangeOp(id, op, del != 0, created, updated, destroyed)
	}
	return created, updated, destroyed, more, rows.Err()
}

func recordChangeOp[K comparable](id K, op string, deleted bool, created, updated, destroyed map[K]bool) {
	if deleted || op == "destroy" {
		destroyed[id] = true
		return
	}
	if op == "create" {
		created[id] = true
		return
	}
	updated[id] = true
}
