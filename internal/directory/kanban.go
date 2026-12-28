package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Defaults and validation bounds for the Webmail follow-up Mini Kanban board.
const (
	DefaultKanbanTodoLabel    = "Board: Todo"
	DefaultKanbanWaitingLabel = "Board: Waiting"
	DefaultKanbanDoneLabel    = "Board: Done"
	DefaultKanbanMaxItems     = 200
	MinKanbanMaxItems         = 10
	MaxKanbanMaxItems         = 500
	MaxKanbanLabelLen         = 64
)

// KanbanSettings stores operator policy for the Webmail follow-up board.
type KanbanSettings struct {
	Enabled          bool   `json:"enabled"`
	SyncFollowupFlag bool   `json:"sync_followup_flag"`
	IncludeFlagged   bool   `json:"include_flagged"`
	TodoLabel        string `json:"todo_label"`
	WaitingLabel     string `json:"waiting_label"`
	DoneLabel        string `json:"done_label"`
	MaxItems         int    `json:"max_items"`
	UpdatedAt        int64  `json:"updated_at"`
}

// DefaultKanbanSettings returns safe defaults before any operator override is stored.
func DefaultKanbanSettings() KanbanSettings {
	return KanbanSettings{
		Enabled:          true,
		SyncFollowupFlag: true,
		IncludeFlagged:   true,
		TodoLabel:        DefaultKanbanTodoLabel,
		WaitingLabel:     DefaultKanbanWaitingLabel,
		DoneLabel:        DefaultKanbanDoneLabel,
		MaxItems:         DefaultKanbanMaxItems,
	}
}

// ValidateKanbanSettings trims and validates board labels and item limits.
func ValidateKanbanSettings(s KanbanSettings) error {
	labels := [3]string{
		strings.TrimSpace(s.TodoLabel),
		strings.TrimSpace(s.WaitingLabel),
		strings.TrimSpace(s.DoneLabel),
	}
	if err := validateKanbanLabels(labels); err != nil {
		return err
	}
	if s.MaxItems < MinKanbanMaxItems || s.MaxItems > MaxKanbanMaxItems {
		return fmt.Errorf("directory: max_items must be between %d and %d", MinKanbanMaxItems, MaxKanbanMaxItems)
	}
	return nil
}

func validateKanbanLabels(labels [3]string) error {
	for i := range labels {
		if labels[i] == "" {
			return errors.New("directory: board labels must not be empty")
		}
		if len(labels[i]) > MaxKanbanLabelLen {
			return fmt.Errorf("directory: board labels must be at most %d bytes", MaxKanbanLabelLen)
		}
		for j := i + 1; j < len(labels); j++ {
			if strings.EqualFold(labels[i], labels[j]) {
				return errors.New("directory: board labels must be distinct")
			}
		}
	}
	return nil
}

// GetKanbanSettings reads the global Kanban policy row.
func (d *SQLDirectory) GetKanbanSettings() (KanbanSettings, bool, error) {
	var s KanbanSettings
	err := d.db.QueryRow(
		`SELECT enabled, sync_followup_flag, include_flagged, todo_label, waiting_label,
		        done_label, max_items, updated_at
		   FROM kanban_settings WHERE id = 1`,
	).Scan(
		&s.Enabled, &s.SyncFollowupFlag, &s.IncludeFlagged, &s.TodoLabel,
		&s.WaitingLabel, &s.DoneLabel, &s.MaxItems, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultKanbanSettings(), false, nil
	}
	if err != nil {
		return DefaultKanbanSettings(), false, err
	}
	return s, true, nil
}

// SetKanbanSettings validates and upserts the global Kanban policy row.
func (d *SQLDirectory) SetKanbanSettings(s KanbanSettings) error {
	s.TodoLabel = strings.TrimSpace(s.TodoLabel)
	s.WaitingLabel = strings.TrimSpace(s.WaitingLabel)
	s.DoneLabel = strings.TrimSpace(s.DoneLabel)
	if err := ValidateKanbanSettings(s); err != nil {
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO kanban_settings (
		   id, enabled, sync_followup_flag, include_flagged, todo_label,
		   waiting_label, done_label, max_items, updated_at
		 ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   sync_followup_flag = VALUES(sync_followup_flag),
		   include_flagged = VALUES(include_flagged),
		   todo_label = VALUES(todo_label),
		   waiting_label = VALUES(waiting_label),
		   done_label = VALUES(done_label),
		   max_items = VALUES(max_items),
		   updated_at = VALUES(updated_at)`,
		s.Enabled, s.SyncFollowupFlag, s.IncludeFlagged, s.TodoLabel,
		s.WaitingLabel, s.DoneLabel, s.MaxItems, time.Now().Unix(),
	)
	return err
}
