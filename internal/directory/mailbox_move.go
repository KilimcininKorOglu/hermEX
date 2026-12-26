package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/subaddress"
)

// ErrMailboxMoveLocked reports an active unexpired cutover lock held by another job.
var ErrMailboxMoveLocked = errors.New("directory: mailbox move lock is already held")

// ErrMailboxMoveConflict reports a concurrent homeserver change before cutover commit.
var ErrMailboxMoveConflict = errors.New("directory: mailbox homeserver changed during move cutover")

func normMoveEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// AcquireMailboxMoveLock acquires or refreshes the cutover write lock for email.
func (d *SQLDirectory) AcquireMailboxMoveLock(email string, jobID int64, srcNode, dstNode int, ttl time.Duration) (err error) {
	norm := normMoveEmail(email)
	if norm == "" {
		return errors.New("directory: email is required for mailbox move lock")
	}
	now := time.Now().Unix()
	until := time.Now().Add(ttl).Unix()
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)

	var holderID int64
	var holderUntil int64
	err = tx.QueryRow(`SELECT job_id, locked_until FROM mailbox_move_locks WHERE username = ? FOR UPDATE`, norm).Scan(&holderID, &holderUntil)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && holderUntil > now && holderID != jobID {
		return ErrMailboxMoveLocked
	}
	if _, execErr := tx.Exec(
		`INSERT INTO mailbox_move_locks (username, job_id, source_node, target_node, locked_until)
		 VALUES (?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   job_id = VALUES(job_id),
		   source_node = VALUES(source_node),
		   target_node = VALUES(target_node),
		   locked_until = VALUES(locked_until)`,
		norm, jobID, srcNode, dstNode, until,
	); execErr != nil {
		return execErr
	}
	return tx.Commit()
}

// ReleaseMailboxMoveLock removes a cutover lock held by jobID for email.
func (d *SQLDirectory) ReleaseMailboxMoveLock(email string, jobID int64) error {
	norm := normMoveEmail(email)
	if norm == "" {
		return nil
	}
	_, err := d.db.Exec(`DELETE FROM mailbox_move_locks WHERE username = ? AND job_id = ?`, norm, jobID)
	return err
}

// CleanExpiredMailboxMoveLocks deletes stale cutover locks past their expiration timestamp.
func (d *SQLDirectory) CleanExpiredMailboxMoveLocks() (int64, error) {
	res, err := d.db.Exec(`DELETE FROM mailbox_move_locks WHERE locked_until <= ?`, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// IsMailboxLocked reports whether email (or its underlying account via alias, altname,
// or plus-addressing) currently holds an unexpired cutover lock.
func (d *SQLDirectory) IsMailboxLocked(email string) (bool, error) {
	norm := normMoveEmail(email)
	if norm == "" {
		return false, nil
	}
	now := time.Now().Unix()
	locked, err := d.isAddressLockedAt(norm, now)
	if err != nil || locked {
		return locked, err
	}
	sub := subaddress.Parse(norm)
	if sub.OK && d.PlusAddressingEnabled(AddressDomain(norm)) {
		return d.isAddressLockedAt(sub.Base, now)
	}
	return false, nil
}

func (d *SQLDirectory) isAddressLockedAt(addr string, now int64) (bool, error) {
	var hit int
	err := d.db.QueryRow(
		`SELECT 1
		   FROM mailbox_move_locks l
		  WHERE l.locked_until > ?
		    AND (
		      l.username = ?
		      OR EXISTS (SELECT 1 FROM aliases al WHERE LOWER(al.aliasname) = ? AND LOWER(al.mainname) = l.username AND (al.expires_at = 0 OR al.expires_at > ?))
		      OR EXISTS (SELECT 1 FROM altnames an JOIN users u ON u.id = an.user_id WHERE LOWER(an.altname) = ? AND LOWER(u.username) = l.username)
		    )
		  LIMIT 1`,
		now, addr, addr, now, addr,
	).Scan(&hit)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// HasActivePodMove reports whether a pending or running pod_move job exists for email.
func (d *SQLDirectory) HasActivePodMove(email string) (bool, error) {
	norm := normMoveEmail(email)
	if norm == "" {
		return false, nil
	}
	var hit int
	err := d.db.QueryRow(
		`SELECT 1 FROM migration_jobs
		  WHERE kind = ? AND LOWER(target_email) = ? AND status IN (?, ?)
		  LIMIT 1`,
		MigrationKindPodMove, norm, MigrationStatusPending, MigrationStatusRunning,
	).Scan(&hit)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// CompleteMailboxMove atomically flips users.homeserver from srcNode to dstNode
// and clears the cutover lock held by jobID.
func (d *SQLDirectory) CompleteMailboxMove(email string, srcNode, dstNode int, jobID int64) (err error) {
	norm := normMoveEmail(email)
	if norm == "" {
		return errors.New("directory: email is required to complete mailbox move")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)

	res, err := tx.Exec(
		`UPDATE users SET homeserver = ? WHERE LOWER(username) = ? AND homeserver = ?`,
		dstNode, norm, srcNode,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("%w: matched %d user rows for %s on node %d", ErrMailboxMoveConflict, n, norm, srcNode)
	}
	if _, err := tx.Exec(`DELETE FROM mailbox_move_locks WHERE username = ? AND job_id = ?`, norm, jobID); err != nil {
		return err
	}
	return tx.Commit()
}
