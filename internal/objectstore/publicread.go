package objectstore

// MarkPublicMessageRead records, in this (the caller's OWN) store, that the user
// has read the public-folder message identified by (owner, messageID).
func (s *Store) MarkPublicMessageRead(owner string, messageID int64) error {
	_, err := s.objdb.Exec(
		`INSERT OR IGNORE INTO public_read_state (owner, message_id) VALUES (?, ?)`,
		owner, messageID)
	return err
}

// UnmarkPublicMessageRead clears a user's per-user read marker for a public-folder
// message in their own private store.
func (s *Store) UnmarkPublicMessageRead(owner string, messageID int64) error {
	res, err := s.objdb.Exec(
		`DELETE FROM public_read_state WHERE owner=? AND message_id=?`,
		owner, messageID)
	if err != nil {
		return err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rows < 0 {
		return nil
	}
	return nil
}

// PublicReadSet returns the set of public message_ids the user has read for the
// given public store owner. Membership means read; absence means unread.
func (s *Store) PublicReadSet(owner string) (map[int64]bool, error) {
	rows, err := s.objdb.Query(
		`SELECT message_id FROM public_read_state WHERE owner=?`, owner)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	set := make(map[int64]bool)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		set[id] = true
	}
	return set, rows.Err()
}
