package directory

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
)

// Poll status and vote constants.
const (
	MeetingPollOpen      = "open"
	MeetingPollFinalized = "finalized"
	MeetingPollCanceled  = "canceled"

	PollVoteYes      = "yes"
	PollVoteIfNeeded = "if_needed"
	PollVoteNo       = "no"
)

// Operator bounds for meeting_poll_settings.
const (
	DefaultPollMaxActive      = 50
	MaxPollActiveCap          = 200
	DefaultPollMaxSlots       = 15
	MinPollMaxSlots           = 2
	MaxPollSlotsCap           = 30
	DefaultPollMaxPart        = 50
	MaxPollPartCap            = 200
	DefaultPollExpiryDays     = 14
	MaxPollExpiryDaysCap      = 90
	DefaultPollDurationMinute = 30
)

// ErrMeetingPollNotFound signals a missing or unauthorized poll record.
var ErrMeetingPollNotFound = errors.New("directory: meeting poll not found")

// MeetingPollSettings stores global operator policy for Meeting Polls.
type MeetingPollSettings struct {
	Enabled                bool  `json:"enabled"`
	AllowExternalVoters    bool  `json:"allow_external_voters"`
	AllowOpenVoting        bool  `json:"allow_open_voting"`
	AllowCalendarHolds     bool  `json:"allow_calendar_holds"`
	AllowAutoSchedule      bool  `json:"allow_auto_schedule"`
	MaxActivePollsPerUser  int   `json:"max_active_polls_per_user"`
	MaxSlotsPerPoll        int   `json:"max_slots_per_poll"`
	MaxParticipantsPerPoll int   `json:"max_participants_per_poll"`
	DefaultExpiryDays      int   `json:"default_expiry_days"`
	UpdatedAt              int64 `json:"updated_at"`
}

// MeetingPoll describes one scheduling poll created by an organizer.
type MeetingPoll struct {
	ID              string                   `json:"id"`
	Token           string                   `json:"token"`
	OrganizerEmail  string                   `json:"organizer_email"`
	Title           string                   `json:"title"`
	Description     string                   `json:"description"`
	Location        string                   `json:"location"`
	DurationMinutes int                      `json:"duration_minutes"`
	Timezone        string                   `json:"timezone"`
	Status          string                   `json:"status"`
	HoldSlots       bool                     `json:"hold_slots"`
	AutoSchedule    bool                     `json:"auto_schedule"`
	AllowOpenVoting bool                     `json:"allow_open_voting"`
	WinningSlotID   int64                    `json:"winning_slot_id"`
	FinalEventID    int64                    `json:"final_event_id"`
	ExpiresAt       int64                    `json:"expires_at"`
	CreatedAt       int64                    `json:"created_at"`
	UpdatedAt       int64                    `json:"updated_at"`
	Slots           []MeetingPollSlot        `json:"slots"`
	Participants    []MeetingPollParticipant `json:"participants"`
	Votes           []MeetingPollVote        `json:"votes"`
}

// MeetingPollSlot is one candidate time range in a poll.
type MeetingPollSlot struct {
	ID          int64  `json:"id"`
	PollID      string `json:"poll_id"`
	StartAt     int64  `json:"start_at"`
	EndAt       int64  `json:"end_at"`
	HoldEventID int64  `json:"hold_event_id"`
}

// MeetingPollParticipant is an invited or open-voting participant.
type MeetingPollParticipant struct {
	ID         int64  `json:"id"`
	PollID     string `json:"poll_id"`
	Email      string `json:"email"`
	Name       string `json:"name"`
	Required   bool   `json:"required"`
	VoterToken string `json:"voter_token,omitempty"`
	InvitedAt  int64  `json:"invited_at"`
}

// MeetingPollVote stores one participant's vote for one candidate slot.
type MeetingPollVote struct {
	ID            int64  `json:"id"`
	PollID        string `json:"poll_id"`
	SlotID        int64  `json:"slot_id"`
	ParticipantID int64  `json:"participant_id"`
	Vote          string `json:"vote"`
	UpdatedAt     int64  `json:"updated_at"`
}

// DefaultMeetingPollSettings returns safe defaults with all features enabled.
func DefaultMeetingPollSettings() MeetingPollSettings {
	return MeetingPollSettings{
		Enabled:                true,
		AllowExternalVoters:    true,
		AllowOpenVoting:        true,
		AllowCalendarHolds:     true,
		AllowAutoSchedule:      true,
		MaxActivePollsPerUser:  DefaultPollMaxActive,
		MaxSlotsPerPoll:        DefaultPollMaxSlots,
		MaxParticipantsPerPoll: DefaultPollMaxPart,
		DefaultExpiryDays:      DefaultPollExpiryDays,
	}
}

// ValidateMeetingPollSettings checks operator policy bounds.
func ValidateMeetingPollSettings(s MeetingPollSettings) error {
	if s.MaxActivePollsPerUser < 1 || s.MaxActivePollsPerUser > MaxPollActiveCap {
		return fmt.Errorf("directory: max_active_polls_per_user must be 1..%d", MaxPollActiveCap)
	}
	if s.MaxSlotsPerPoll < MinPollMaxSlots || s.MaxSlotsPerPoll > MaxPollSlotsCap {
		return fmt.Errorf("directory: max_slots_per_poll must be %d..%d", MinPollMaxSlots, MaxPollSlotsCap)
	}
	if s.MaxParticipantsPerPoll < 1 || s.MaxParticipantsPerPoll > MaxPollPartCap {
		return fmt.Errorf("directory: max_participants_per_poll must be 1..%d", MaxPollPartCap)
	}
	if s.DefaultExpiryDays < 1 || s.DefaultExpiryDays > MaxPollExpiryDaysCap {
		return fmt.Errorf("directory: default_expiry_days must be 1..%d", MaxPollExpiryDaysCap)
	}
	return nil
}

// ValidPollVote reports whether v is an accepted 3-state vote value.
func ValidPollVote(v string) bool {
	return v == PollVoteYes || v == PollVoteIfNeeded || v == PollVoteNo
}

func randomPollHex(prefix string, numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}

// GetMeetingPollSettings reads the singleton meeting poll policy row.
func (d *SQLDirectory) GetMeetingPollSettings() (MeetingPollSettings, bool, error) {
	var s MeetingPollSettings
	err := d.db.QueryRow(
		`SELECT enabled, allow_external_voters, allow_open_voting, allow_calendar_holds,
		        allow_auto_schedule, max_active_polls_per_user, max_slots_per_poll,
		        max_participants_per_poll, default_expiry_days, updated_at
		   FROM meeting_poll_settings WHERE id = 1`,
	).Scan(
		&s.Enabled, &s.AllowExternalVoters, &s.AllowOpenVoting, &s.AllowCalendarHolds,
		&s.AllowAutoSchedule, &s.MaxActivePollsPerUser, &s.MaxSlotsPerPoll,
		&s.MaxParticipantsPerPoll, &s.DefaultExpiryDays, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultMeetingPollSettings(), false, nil
	}
	if err != nil {
		return MeetingPollSettings{}, false, fmt.Errorf("directory: get meeting_poll_settings: %w", err)
	}
	return s, true, nil
}

// SetMeetingPollSettings validates and persists the singleton policy row.
func (d *SQLDirectory) SetMeetingPollSettings(s MeetingPollSettings) error {
	if err := ValidateMeetingPollSettings(s); err != nil {
		return err
	}
	now := time.Now().Unix()
	if _, err := d.db.Exec(
		`INSERT INTO meeting_poll_settings
		    (id, enabled, allow_external_voters, allow_open_voting, allow_calendar_holds,
		     allow_auto_schedule, max_active_polls_per_user, max_slots_per_poll,
		     max_participants_per_poll, default_expiry_days, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		    enabled = VALUES(enabled),
		    allow_external_voters = VALUES(allow_external_voters),
		    allow_open_voting = VALUES(allow_open_voting),
		    allow_calendar_holds = VALUES(allow_calendar_holds),
		    allow_auto_schedule = VALUES(allow_auto_schedule),
		    max_active_polls_per_user = VALUES(max_active_polls_per_user),
		    max_slots_per_poll = VALUES(max_slots_per_poll),
		    max_participants_per_poll = VALUES(max_participants_per_poll),
		    default_expiry_days = VALUES(default_expiry_days),
		    updated_at = VALUES(updated_at)`,
		s.Enabled, s.AllowExternalVoters, s.AllowOpenVoting, s.AllowCalendarHolds,
		s.AllowAutoSchedule, s.MaxActivePollsPerUser, s.MaxSlotsPerPoll,
		s.MaxParticipantsPerPoll, s.DefaultExpiryDays, now,
	); err != nil {
		return fmt.Errorf("directory: set meeting_poll_settings: %w", err)
	}
	return nil
}

// CountOpenMeetingPollsForOrganizer counts active open polls for a user.
func (d *SQLDirectory) CountOpenMeetingPollsForOrganizer(organizer string) (int, error) {
	var cnt int
	if err := d.db.QueryRow(
		`SELECT COUNT(*) FROM meeting_polls WHERE organizer_email = ? AND status = ?`,
		strings.ToLower(strings.TrimSpace(organizer)), MeetingPollOpen,
	).Scan(&cnt); err != nil {
		return 0, fmt.Errorf("directory: count meeting polls: %w", err)
	}
	return cnt, nil
}

// CreateMeetingPoll inserts a new poll along with its candidate slots and invitees.
func (d *SQLDirectory) CreateMeetingPoll(p MeetingPoll) (MeetingPoll, error) {
	id, err := randomPollHex("mp-", 12)
	if err != nil {
		return MeetingPoll{}, err
	}
	tok, err := randomPollHex("", 24)
	if err != nil {
		return MeetingPoll{}, err
	}
	now := time.Now().Unix()
	p.ID = id
	p.Token = tok
	p.OrganizerEmail = strings.ToLower(strings.TrimSpace(p.OrganizerEmail))
	p.Status = MeetingPollOpen
	p.CreatedAt = now
	p.UpdatedAt = now
	if p.DurationMinutes <= 0 {
		p.DurationMinutes = DefaultPollDurationMinute
	}
	if p.Timezone == "" {
		p.Timezone = "UTC"
	}
	tx, err := d.db.Begin()
	if err != nil {
		return MeetingPoll{}, err
	}
	if err := insertPollTx(tx, &p, now); err != nil {
		if rErr := tx.Rollback(); rErr != nil {
			return MeetingPoll{}, fmt.Errorf("%w (rollback: %v)", err, rErr)
		}
		return MeetingPoll{}, err
	}
	if err := tx.Commit(); err != nil {
		return MeetingPoll{}, err
	}
	return p, nil
}

func insertPollTx(tx *sql.Tx, p *MeetingPoll, now int64) error {
	if _, err := tx.Exec(
		`INSERT INTO meeting_polls
		    (id, token, organizer_email, title, description, location, duration_minutes,
		     timezone, status, hold_slots, auto_schedule, allow_open_voting,
		     winning_slot_id, final_event_id, expires_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)`,
		p.ID, p.Token, p.OrganizerEmail, p.Title, p.Description, p.Location,
		p.DurationMinutes, p.Timezone, p.Status, p.HoldSlots, p.AutoSchedule,
		p.AllowOpenVoting, p.ExpiresAt, p.CreatedAt, p.UpdatedAt,
	); err != nil {
		return fmt.Errorf("directory: insert meeting_poll: %w", err)
	}
	if err := insertPollSlotsTx(tx, p); err != nil {
		return err
	}
	return insertPollParticipantsTx(tx, p, now)
}

func insertPollSlotsTx(tx *sql.Tx, p *MeetingPoll) error {
	out := make([]MeetingPollSlot, 0, len(p.Slots))
	for i := range p.Slots {
		s := p.Slots[i]
		s.PollID = p.ID
		res, err := tx.Exec(
			`INSERT INTO meeting_poll_slots (poll_id, start_at, end_at, hold_event_id) VALUES (?, ?, ?, ?)`,
			p.ID, s.StartAt, s.EndAt, s.HoldEventID,
		)
		if err != nil {
			return fmt.Errorf("directory: insert meeting_poll_slot: %w", err)
		}
		sid, err := res.LastInsertId()
		if err != nil {
			return err
		}
		s.ID = sid
		out = append(out, s)
	}
	p.Slots = out
	return nil
}

func insertPollParticipantsTx(tx *sql.Tx, p *MeetingPoll, now int64) error {
	out := make([]MeetingPollParticipant, 0, len(p.Participants))
	for i := range p.Participants {
		part := p.Participants[i]
		vtok, err := randomPollHex("", 20)
		if err != nil {
			return err
		}
		part.PollID = p.ID
		part.Email = strings.ToLower(strings.TrimSpace(part.Email))
		part.VoterToken = vtok
		part.InvitedAt = now
		res, err := tx.Exec(
			`INSERT INTO meeting_poll_participants (poll_id, email, name, required, voter_token, invited_at)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			p.ID, part.Email, part.Name, part.Required, part.VoterToken, part.InvitedAt,
		)
		if err != nil {
			return fmt.Errorf("directory: insert meeting_poll_participant: %w", err)
		}
		pid, err := res.LastInsertId()
		if err != nil {
			return err
		}
		part.ID = pid
		out = append(out, part)
	}
	p.Participants = out
	return nil
}

// SetMeetingPollSlotHoldID records the organizer calendar event ID holding a slot.
func (d *SQLDirectory) SetMeetingPollSlotHoldID(slotID, holdEventID int64) error {
	if _, err := d.db.Exec(
		`UPDATE meeting_poll_slots SET hold_event_id = ? WHERE id = ?`,
		holdEventID, slotID,
	); err != nil {
		return fmt.Errorf("directory: set hold_event_id: %w", err)
	}
	return nil
}

// AddMeetingPollSlot appends one candidate time slot to an open poll owned by organizer.
func (d *SQLDirectory) AddMeetingPollSlot(pollID, organizer string, startAt, endAt int64) (MeetingPollSlot, error) {
	poll, found, err := d.GetMeetingPollForOrganizer(pollID, organizer)
	if err != nil {
		return MeetingPollSlot{}, err
	}
	if !found {
		return MeetingPollSlot{}, ErrMeetingPollNotFound
	}
	if poll.Status != MeetingPollOpen {
		return MeetingPollSlot{}, errors.New("directory: poll is not open")
	}
	res, err := d.db.Exec(
		`INSERT INTO meeting_poll_slots (poll_id, start_at, end_at, hold_event_id) VALUES (?, ?, ?, 0)`,
		pollID, startAt, endAt,
	)
	if err != nil {
		return MeetingPollSlot{}, fmt.Errorf("directory: add meeting_poll_slot: %w", err)
	}
	sid, err := res.LastInsertId()
	if err != nil {
		return MeetingPollSlot{}, err
	}
	return MeetingPollSlot{ID: sid, PollID: pollID, StartAt: startAt, EndAt: endAt}, nil
}

// GetMeetingPollForOrganizer fetches a poll and its nested records if owned by organizer.
func (d *SQLDirectory) GetMeetingPollForOrganizer(id, organizer string) (MeetingPoll, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, token, organizer_email, title, description, location, duration_minutes,
		        timezone, status, hold_slots, auto_schedule, allow_open_voting,
		        winning_slot_id, final_event_id, expires_at, created_at, updated_at
		   FROM meeting_polls WHERE id = ? AND organizer_email = ?`,
		id, strings.ToLower(strings.TrimSpace(organizer)),
	)
	return d.scanAndLoadPoll(row)
}

// GetMeetingPollByToken fetches a poll and its nested records by public share token.
func (d *SQLDirectory) GetMeetingPollByToken(token string) (MeetingPoll, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, token, organizer_email, title, description, location, duration_minutes,
		        timezone, status, hold_slots, auto_schedule, allow_open_voting,
		        winning_slot_id, final_event_id, expires_at, created_at, updated_at
		   FROM meeting_polls WHERE token = ?`,
		strings.TrimSpace(token),
	)
	return d.scanAndLoadPoll(row)
}

func (d *SQLDirectory) scanAndLoadPoll(row *sql.Row) (MeetingPoll, bool, error) {
	p, ok, err := scanMeetingPollRow(row)
	if err != nil || !ok {
		return MeetingPoll{}, ok, err
	}
	if err := d.loadPollDetails(&p); err != nil {
		return MeetingPoll{}, false, err
	}
	return p, true, nil
}

func scanMeetingPollRow(s rowScanner) (MeetingPoll, bool, error) {
	var p MeetingPoll
	err := s.Scan(
		&p.ID, &p.Token, &p.OrganizerEmail, &p.Title, &p.Description, &p.Location,
		&p.DurationMinutes, &p.Timezone, &p.Status, &p.HoldSlots, &p.AutoSchedule,
		&p.AllowOpenVoting, &p.WinningSlotID, &p.FinalEventID, &p.ExpiresAt,
		&p.CreatedAt, &p.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return MeetingPoll{}, false, nil
	}
	if err != nil {
		return MeetingPoll{}, false, fmt.Errorf("directory: scan meeting_poll: %w", err)
	}
	return p, true, nil
}

func (d *SQLDirectory) loadPollDetails(p *MeetingPoll) error {
	slots, err := d.loadPollSlots(p.ID)
	if err != nil {
		return err
	}
	parts, err := d.loadPollParticipants(p.ID)
	if err != nil {
		return err
	}
	votes, err := d.loadPollVotes(p.ID)
	if err != nil {
		return err
	}
	p.Slots, p.Participants, p.Votes = slots, parts, votes
	return nil
}

func (d *SQLDirectory) loadPollSlots(pollID string) ([]MeetingPollSlot, error) {
	rows, err := d.db.Query(
		`SELECT id, poll_id, start_at, end_at, hold_event_id FROM meeting_poll_slots WHERE poll_id = ? ORDER BY start_at ASC, id ASC`,
		pollID,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cErr := rows.Close(); cErr != nil {
			d.logCloseError("meeting_poll_slots", cErr)
		}
	}()
	out := make([]MeetingPollSlot, 0)
	for rows.Next() {
		var s MeetingPollSlot
		if err := rows.Scan(&s.ID, &s.PollID, &s.StartAt, &s.EndAt, &s.HoldEventID); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) loadPollParticipants(pollID string) ([]MeetingPollParticipant, error) {
	rows, err := d.db.Query(
		`SELECT id, poll_id, email, name, required, voter_token, invited_at FROM meeting_poll_participants WHERE poll_id = ? ORDER BY id ASC`,
		pollID,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cErr := rows.Close(); cErr != nil {
			d.logCloseError("meeting_poll_participants", cErr)
		}
	}()
	out := make([]MeetingPollParticipant, 0)
	for rows.Next() {
		var pt MeetingPollParticipant
		if err := rows.Scan(&pt.ID, &pt.PollID, &pt.Email, &pt.Name, &pt.Required, &pt.VoterToken, &pt.InvitedAt); err != nil {
			return nil, err
		}
		out = append(out, pt)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) loadPollVotes(pollID string) ([]MeetingPollVote, error) {
	rows, err := d.db.Query(
		`SELECT id, poll_id, slot_id, participant_id, vote, updated_at FROM meeting_poll_votes WHERE poll_id = ? ORDER BY id ASC`,
		pollID,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cErr := rows.Close(); cErr != nil {
			d.logCloseError("meeting_poll_votes", cErr)
		}
	}()
	out := make([]MeetingPollVote, 0)
	for rows.Next() {
		var v MeetingPollVote
		if err := rows.Scan(&v.ID, &v.PollID, &v.SlotID, &v.ParticipantID, &v.Vote, &v.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ListMeetingPollsForOrganizer lists polls created by organizer with full details.
func (d *SQLDirectory) ListMeetingPollsForOrganizer(organizer string, limit int) ([]MeetingPoll, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := d.db.Query(
		`SELECT id, token, organizer_email, title, description, location, duration_minutes,
		        timezone, status, hold_slots, auto_schedule, allow_open_voting,
		        winning_slot_id, final_event_id, expires_at, created_at, updated_at
		   FROM meeting_polls WHERE organizer_email = ? ORDER BY created_at DESC LIMIT ?`,
		strings.ToLower(strings.TrimSpace(organizer)), limit,
	)
	if err != nil {
		return nil, err
	}
	return d.collectPollRows(rows)
}

// AdminListMeetingPolls lists polls across organizers for admin inspection.
func (d *SQLDirectory) AdminListMeetingPolls(organizer, status string, limit int) ([]MeetingPoll, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query, args := buildAdminPollQuery(organizer, status, limit)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	return d.collectPollRows(rows)
}

func buildAdminPollQuery(organizer, status string, limit int) (string, []any) {
	q := `SELECT id, token, organizer_email, title, description, location, duration_minutes,
	             timezone, status, hold_slots, auto_schedule, allow_open_voting,
	             winning_slot_id, final_event_id, expires_at, created_at, updated_at
	        FROM meeting_polls WHERE 1=1`
	var args []any
	if org := strings.ToLower(strings.TrimSpace(organizer)); org != "" {
		q += " AND organizer_email = ?"
		args = append(args, org)
	}
	if st := strings.ToLower(strings.TrimSpace(status)); st != "" {
		q += " AND status = ?"
		args = append(args, st)
	}
	q += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)
	return q, args
}

func (d *SQLDirectory) collectPollRows(rows *sql.Rows) ([]MeetingPoll, error) {
	defer func() {
		if cErr := rows.Close(); cErr != nil {
			d.logCloseError("meeting_polls", cErr)
		}
	}()
	out := make([]MeetingPoll, 0)
	for rows.Next() {
		p, ok, err := scanMeetingPollRow(rows)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, p)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if err := d.loadPollDetails(&out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// UpsertOpenPollParticipant finds or creates a participant row for open voting.
func (d *SQLDirectory) UpsertOpenPollParticipant(pollID, email, name string) (MeetingPollParticipant, error) {
	norm := strings.ToLower(strings.TrimSpace(email))
	cleanName := strings.TrimSpace(name)
	existing, found, err := d.findPollParticipant(pollID, norm)
	if err != nil || found {
		return existing, err
	}
	vtok, err := randomPollHex("", 20)
	if err != nil {
		return MeetingPollParticipant{}, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO meeting_poll_participants (poll_id, email, name, required, voter_token, invited_at)
		 VALUES (?, ?, ?, 0, ?, ?)`,
		pollID, norm, cleanName, vtok, now,
	)
	if err != nil {
		return d.lookupExistingAfterRace(pollID, norm, err)
	}
	pid, err := res.LastInsertId()
	if err != nil {
		return MeetingPollParticipant{}, err
	}
	return MeetingPollParticipant{ID: pid, PollID: pollID, Email: norm, Name: cleanName, VoterToken: vtok, InvitedAt: now}, nil
}

func (d *SQLDirectory) lookupExistingAfterRace(pollID, email string, origErr error) (MeetingPollParticipant, error) {
	existing, found, err := d.findPollParticipant(pollID, email)
	if err == nil && found {
		return existing, nil
	}
	return MeetingPollParticipant{}, origErr
}

func (d *SQLDirectory) findPollParticipant(pollID, email string) (MeetingPollParticipant, bool, error) {
	var pt MeetingPollParticipant
	err := d.db.QueryRow(
		`SELECT id, poll_id, email, name, required, voter_token, invited_at
		   FROM meeting_poll_participants WHERE poll_id = ? AND email = ?`,
		pollID, email,
	).Scan(&pt.ID, &pt.PollID, &pt.Email, &pt.Name, &pt.Required, &pt.VoterToken, &pt.InvitedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return MeetingPollParticipant{}, false, nil
	}
	if err != nil {
		return MeetingPollParticipant{}, false, err
	}
	return pt, true, nil
}

// SaveMeetingPollVotes upserts one participant's slot votes inside a transaction.
func (d *SQLDirectory) SaveMeetingPollVotes(pollID string, participantID int64, votes map[int64]string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	for slotID, vote := range votes {
		if !ValidPollVote(vote) {
			if rErr := tx.Rollback(); rErr != nil {
				return fmt.Errorf("invalid vote %q (rollback: %v)", vote, rErr)
			}
			return fmt.Errorf("directory: invalid vote %q", vote)
		}
		if _, err := tx.Exec(
			`INSERT INTO meeting_poll_votes (poll_id, slot_id, participant_id, vote, updated_at)
			 VALUES (?, ?, ?, ?, ?)
			 ON DUPLICATE KEY UPDATE vote = VALUES(vote), updated_at = VALUES(updated_at)`,
			pollID, slotID, participantID, vote, now,
		); err != nil {
			if rErr := tx.Rollback(); rErr != nil {
				return fmt.Errorf("save vote: %w (rollback: %v)", err, rErr)
			}
			return err
		}
	}
	return tx.Commit()
}

// FinalizeMeetingPoll atomically marks an open poll finalized with winning slot.
func (d *SQLDirectory) FinalizeMeetingPoll(pollID, organizer string, slotID, finalEventID int64) (bool, error) {
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`UPDATE meeting_polls SET status = ?, winning_slot_id = ?, final_event_id = ?, updated_at = ?
		  WHERE id = ? AND organizer_email = ? AND status = ?`,
		MeetingPollFinalized, slotID, finalEventID, now,
		pollID, strings.ToLower(strings.TrimSpace(organizer)), MeetingPollOpen,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// SetMeetingPollFinalEventID stores the created calendar event ID after finalization.
func (d *SQLDirectory) SetMeetingPollFinalEventID(pollID string, finalEventID int64) error {
	_, err := d.db.Exec(
		`UPDATE meeting_polls SET final_event_id = ?, updated_at = ? WHERE id = ?`,
		finalEventID, time.Now().Unix(), pollID,
	)
	return err
}

// CancelMeetingPoll transitions an open poll owned by organizer to canceled.
func (d *SQLDirectory) CancelMeetingPoll(pollID, organizer string) (bool, error) {
	res, err := d.db.Exec(
		`UPDATE meeting_polls SET status = ?, updated_at = ? WHERE id = ? AND organizer_email = ? AND status = ?`,
		MeetingPollCanceled, time.Now().Unix(), pollID, strings.ToLower(strings.TrimSpace(organizer)), MeetingPollOpen,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// DeleteMeetingPoll deletes a poll owned by organizer.
func (d *SQLDirectory) DeleteMeetingPoll(pollID, organizer string) error {
	res, err := d.db.Exec(
		`DELETE FROM meeting_polls WHERE id = ? AND organizer_email = ?`,
		pollID, strings.ToLower(strings.TrimSpace(organizer)),
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrMeetingPollNotFound
	}
	return nil
}

func (d *SQLDirectory) logCloseError(what string, err error) {
	if err != nil {
		log.Printf("directory: close %s rows: %v", what, err)
	}
}
