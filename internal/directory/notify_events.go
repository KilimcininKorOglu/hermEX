package directory

import "errors"

// NotifyEventRow mirrors one cross-node wake record stored in notify_events.
type NotifyEventRow struct {
	ID        uint64
	Mailbox   string
	Op        string
	CN        uint64
	Mid       string
	Origin    string
	CreatedAt int64
}

// InsertNotifyEvent appends a mailbox change wake event for other notify nodes.
func (d *SQLDirectory) InsertNotifyEvent(ev NotifyEventRow) error {
	if ev.Mailbox == "" || ev.Op == "" {
		return errors.New("directory: notify event requires mailbox and op")
	}
	res, err := d.db.Exec(
		`INSERT INTO notify_events (mailbox, op, cn, mid, origin, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		capString(ev.Mailbox, 512), capString(ev.Op, 32), ev.CN,
		capString(ev.Mid, 255), capString(ev.Origin, 64), ev.CreatedAt,
	)
	if err != nil {
		return err
	}
	return checkExecResult(res)
}

// MaxNotifyEventID returns the highest current id in notify_events (0 if empty).
func (d *SQLDirectory) MaxNotifyEventID() (uint64, error) {
	var maxID uint64
	if err := d.db.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM notify_events`).Scan(&maxID); err != nil {
		return 0, err
	}
	return maxID, nil
}

// ListNotifyEventsAfter returns events with id > afterID ordered by id ASC.
func (d *SQLDirectory) ListNotifyEventsAfter(afterID uint64, limit int) (out []NotifyEventRow, err error) {
	if limit <= 0 {
		limit = 256
	}
	rows, err := d.db.Query(
		`SELECT id, mailbox, op, cn, mid, origin, created_at
		   FROM notify_events
		  WHERE id > ?
		  ORDER BY id ASC
		  LIMIT ?`,
		afterID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var r NotifyEventRow
		if sErr := rows.Scan(&r.ID, &r.Mailbox, &r.Op, &r.CN, &r.Mid, &r.Origin, &r.CreatedAt); sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// PruneNotifyEvents removes wake rows older than beforeCreatedAt.
func (d *SQLDirectory) PruneNotifyEvents(beforeCreatedAt int64) error {
	_, err := d.db.Exec(`DELETE FROM notify_events WHERE created_at < ?`, beforeCreatedAt)
	return err
}
