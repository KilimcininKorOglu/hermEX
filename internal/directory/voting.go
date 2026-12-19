package directory

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Voting button operator bounds and send-behavior constants ([MS-OXOMSG] 2.2.1.74.1).
const (
	VotingSendAuto   int32 = 1
	VotingSendPrompt int32 = 2

	DefaultVotingMaxOptions    = 10
	MinVotingMaxOptions        = 2
	MaxVotingMaxOptionsCap     = 20
	DefaultVotingMaxOptionLen  = 40
	MinVotingMaxOptionLen      = 5
	MaxVotingMaxOptionLenCap   = 100
	DefaultVotingMaxCommentLen = 500
	MaxVotingMaxCommentLenCap  = 2000
)

// ErrVotingMessageNotFound signals a missing voting message record.
var ErrVotingMessageNotFound = errors.New("directory: voting message not found")

// VotingButtonSettings stores global operator policy for Exchange Voting Buttons.
type VotingButtonSettings struct {
	Enabled              bool  `json:"enabled"`
	AllowCustomOptions   bool  `json:"allow_custom_options"`
	AllowExternalTNEF    bool  `json:"allow_external_tnef"`
	AllowResponseComment bool  `json:"allow_response_comment"`
	MaxOptions           int   `json:"max_options"`
	MaxOptionLength      int   `json:"max_option_length"`
	MaxCommentLength     int   `json:"max_comment_length"`
	UpdatedAt            int64 `json:"updated_at"`
}

// VotingOptionSpec stores one option entry tracked for a sent voting message.
type VotingOptionSpec struct {
	ID           int32  `json:"id"`
	Label        string `json:"label"`
	SendBehavior int32  `json:"send_behavior"`
}

// VotingMessage tracks one sent message carrying PidLidVerbStream voting buttons.
type VotingMessage struct {
	ID                string             `json:"id"`
	InternetMessageID string             `json:"internet_message_id"`
	ConversationID    string             `json:"conversation_id"`
	OrganizerEmail    string             `json:"organizer_email"`
	Subject           string             `json:"subject"`
	Options           []VotingOptionSpec `json:"options"`
	SendBehavior      int32              `json:"send_behavior"`
	SentMessageID     int64              `json:"sent_message_id"`
	Recipients        []string           `json:"recipients"`
	CreatedAt         int64              `json:"created_at"`
	UpdatedAt         int64              `json:"updated_at"`
	ResponseCount     int                `json:"response_count,omitempty"`
}

// VotingResponse records one voter's latest response to a voting message.
type VotingResponse struct {
	ID              int64  `json:"id"`
	VotingMessageID string `json:"voting_message_id"`
	VoterEmail      string `json:"voter_email"`
	OptionID        int32  `json:"option_id"`
	OptionLabel     string `json:"option_label"`
	Comment         string `json:"comment"`
	Source          string `json:"source"`
	RespondedAt     int64  `json:"responded_at"`
	UpdatedAt       int64  `json:"updated_at"`
}

// DefaultVotingButtonSettings returns safe defaults matching Exchange behavior.
func DefaultVotingButtonSettings() VotingButtonSettings {
	return VotingButtonSettings{
		Enabled:              true,
		AllowCustomOptions:   true,
		AllowExternalTNEF:    false,
		AllowResponseComment: true,
		MaxOptions:           DefaultVotingMaxOptions,
		MaxOptionLength:      DefaultVotingMaxOptionLen,
		MaxCommentLength:     DefaultVotingMaxCommentLen,
	}
}

// ValidateVotingButtonSettings checks operator policy bounds.
func ValidateVotingButtonSettings(s VotingButtonSettings) error {
	if s.MaxOptions < MinVotingMaxOptions || s.MaxOptions > MaxVotingMaxOptionsCap {
		return fmt.Errorf("directory: max_options must be %d..%d", MinVotingMaxOptions, MaxVotingMaxOptionsCap)
	}
	if s.MaxOptionLength < MinVotingMaxOptionLen || s.MaxOptionLength > MaxVotingMaxOptionLenCap {
		return fmt.Errorf("directory: max_option_length must be %d..%d", MinVotingMaxOptionLen, MaxVotingMaxOptionLenCap)
	}
	if s.MaxCommentLength < 0 || s.MaxCommentLength > MaxVotingMaxCommentLenCap {
		return fmt.Errorf("directory: max_comment_length must be 0..%d", MaxVotingMaxCommentLenCap)
	}
	return nil
}

// GetVotingButtonSettings reads the singleton voting_button_settings row.
func (d *SQLDirectory) GetVotingButtonSettings() (VotingButtonSettings, bool, error) {
	var s VotingButtonSettings
	err := d.db.QueryRow(`
		SELECT enabled, allow_custom_options, allow_external_tnef, allow_response_comment,
		       max_options, max_option_length, max_comment_length, updated_at
		FROM voting_button_settings WHERE id = 1`,
	).Scan(
		&s.Enabled, &s.AllowCustomOptions, &s.AllowExternalTNEF, &s.AllowResponseComment,
		&s.MaxOptions, &s.MaxOptionLength, &s.MaxCommentLength, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return VotingButtonSettings{}, false, nil
	}
	if err != nil {
		return VotingButtonSettings{}, false, err
	}
	return s, true, nil
}

// SetVotingButtonSettings validates and persists the singleton voting button policy.
func (d *SQLDirectory) SetVotingButtonSettings(s VotingButtonSettings) error {
	if err := ValidateVotingButtonSettings(s); err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	_, err := d.db.Exec(`
		INSERT INTO voting_button_settings (
			id, enabled, allow_custom_options, allow_external_tnef, allow_response_comment,
			max_options, max_option_length, max_comment_length, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			enabled=VALUES(enabled), allow_custom_options=VALUES(allow_custom_options),
			allow_external_tnef=VALUES(allow_external_tnef), allow_response_comment=VALUES(allow_response_comment),
			max_options=VALUES(max_options), max_option_length=VALUES(max_option_length),
			max_comment_length=VALUES(max_comment_length), updated_at=VALUES(updated_at)`,
		s.Enabled, s.AllowCustomOptions, s.AllowExternalTNEF, s.AllowResponseComment,
		s.MaxOptions, s.MaxOptionLength, s.MaxCommentLength, now,
	)
	return err
}

func newVotingID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "vm_" + hex.EncodeToString(b), nil
}

func normalizeVotingEmail(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func normalizeVotingRecipients(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for i := range in {
		addr := normalizeVotingEmail(in[i])
		if addr == "" || seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
	}
	return out
}

func encodeVotingJSON(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// UpsertVotingMessage inserts or updates a tracked voting message keyed by (organizer_email, internet_message_id).
func (d *SQLDirectory) UpsertVotingMessage(m VotingMessage) (VotingMessage, error) {
	m, err := prepareVotingMessage(m)
	if err != nil {
		return VotingMessage{}, err
	}
	optsJSON, err := encodeVotingJSON(m.Options)
	if err != nil {
		return VotingMessage{}, err
	}
	rcptJSON, err := encodeVotingJSON(m.Recipients)
	if err != nil {
		return VotingMessage{}, err
	}
	if err := d.execUpsertVotingMessage(m, optsJSON, rcptJSON); err != nil {
		return VotingMessage{}, err
	}
	saved, found, err := d.GetVotingMessageByInternetID(m.OrganizerEmail, m.InternetMessageID)
	if err != nil || !found {
		return m, err
	}
	return saved, nil
}

func prepareVotingMessage(m VotingMessage) (VotingMessage, error) {
	m.OrganizerEmail = normalizeVotingEmail(m.OrganizerEmail)
	m.InternetMessageID = strings.TrimSpace(m.InternetMessageID)
	m.ConversationID = strings.ToLower(strings.TrimSpace(m.ConversationID))
	m.Recipients = normalizeVotingRecipients(m.Recipients)
	if m.OrganizerEmail == "" || m.InternetMessageID == "" {
		return VotingMessage{}, errors.New("directory: organizer_email and internet_message_id are required")
	}
	if m.SendBehavior != VotingSendAuto {
		m.SendBehavior = VotingSendPrompt
	}
	if m.ID == "" {
		id, err := newVotingID()
		if err != nil {
			return VotingMessage{}, err
		}
		m.ID = id
	}
	now := time.Now().UTC().Unix()
	if m.CreatedAt == 0 {
		m.CreatedAt = now
	}
	m.UpdatedAt = now
	return m, nil
}

func (d *SQLDirectory) execUpsertVotingMessage(m VotingMessage, optsJSON, rcptJSON string) error {
	_, err := d.db.Exec(`
		INSERT INTO voting_messages (
			id, internet_message_id, conversation_id, organizer_email, subject,
			options_json, send_behavior, sent_message_id, recipients_json, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			conversation_id=IF(VALUES(conversation_id)<>'', VALUES(conversation_id), conversation_id),
			subject=IF(VALUES(subject)<>'', VALUES(subject), subject),
			options_json=VALUES(options_json),
			send_behavior=VALUES(send_behavior),
			sent_message_id=IF(VALUES(sent_message_id)>0, VALUES(sent_message_id), sent_message_id),
			recipients_json=VALUES(recipients_json),
			updated_at=VALUES(updated_at)`,
		m.ID, m.InternetMessageID, m.ConversationID, m.OrganizerEmail, m.Subject,
		optsJSON, m.SendBehavior, m.SentMessageID, rcptJSON, m.CreatedAt, m.UpdatedAt,
	)
	return err
}

func scanVotingMessage(row interface{ Scan(dest ...any) error }) (VotingMessage, error) {
	var m VotingMessage
	var optsRaw, rcptRaw string
	err := row.Scan(
		&m.ID, &m.InternetMessageID, &m.ConversationID, &m.OrganizerEmail, &m.Subject,
		&optsRaw, &m.SendBehavior, &m.SentMessageID, &rcptRaw, &m.CreatedAt, &m.UpdatedAt,
	)
	if err != nil {
		return VotingMessage{}, err
	}
	if err := json.Unmarshal([]byte(optsRaw), &m.Options); err != nil {
		return VotingMessage{}, fmt.Errorf("directory: decode voting options: %w", err)
	}
	if err := json.Unmarshal([]byte(rcptRaw), &m.Recipients); err != nil {
		return VotingMessage{}, fmt.Errorf("directory: decode voting recipients: %w", err)
	}
	if m.Options == nil {
		m.Options = []VotingOptionSpec{}
	}
	if m.Recipients == nil {
		m.Recipients = []string{}
	}
	return m, nil
}

// GetVotingMessageByInternetID looks up a tracked voting message by organizer and Internet Message-ID.
func (d *SQLDirectory) GetVotingMessageByInternetID(organizer, internetMsgID string) (VotingMessage, bool, error) {
	row := d.db.QueryRow(`
		SELECT id, internet_message_id, conversation_id, organizer_email, subject,
		       options_json, send_behavior, sent_message_id, recipients_json, created_at, updated_at
		FROM voting_messages WHERE organizer_email = ? AND internet_message_id = ?`,
		normalizeVotingEmail(organizer), strings.TrimSpace(internetMsgID),
	)
	m, err := scanVotingMessage(row)
	if errors.Is(err, sql.ErrNoRows) {
		return VotingMessage{}, false, nil
	}
	if err != nil {
		return VotingMessage{}, false, err
	}
	return m, true, nil
}

// GetVotingMessageByConversation looks up the newest tracked voting message matching organizer and conversation ID.
func (d *SQLDirectory) GetVotingMessageByConversation(organizer, convID string) (VotingMessage, bool, error) {
	row := d.db.QueryRow(`
		SELECT id, internet_message_id, conversation_id, organizer_email, subject,
		       options_json, send_behavior, sent_message_id, recipients_json, created_at, updated_at
		FROM voting_messages WHERE organizer_email = ? AND conversation_id = ?
		ORDER BY created_at DESC LIMIT 1`,
		normalizeVotingEmail(organizer), strings.ToLower(strings.TrimSpace(convID)),
	)
	m, err := scanVotingMessage(row)
	if errors.Is(err, sql.ErrNoRows) {
		return VotingMessage{}, false, nil
	}
	if err != nil {
		return VotingMessage{}, false, err
	}
	return m, true, nil
}

// UpsertVotingResponse records or overwrites a voter's response for a voting message.
func (d *SQLDirectory) UpsertVotingResponse(r VotingResponse) error {
	r.VoterEmail = normalizeVotingEmail(r.VoterEmail)
	r.OptionLabel = strings.TrimSpace(r.OptionLabel)
	r.Source = strings.TrimSpace(r.Source)
	if r.VotingMessageID == "" || r.VoterEmail == "" || r.OptionID <= 0 || r.OptionLabel == "" {
		return errors.New("directory: voting response requires message id, voter, option id, and label")
	}
	if r.Source == "" {
		r.Source = "webmail"
	}
	now := time.Now().UTC().Unix()
	if r.RespondedAt == 0 {
		r.RespondedAt = now
	}
	_, err := d.db.Exec(`
		INSERT INTO voting_responses (
			voting_message_id, voter_email, option_id, option_label, comment, source, responded_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			option_id=VALUES(option_id), option_label=VALUES(option_label),
			comment=VALUES(comment), source=VALUES(source),
			responded_at=VALUES(responded_at), updated_at=VALUES(updated_at)`,
		r.VotingMessageID, r.VoterEmail, r.OptionID, r.OptionLabel, r.Comment, r.Source, r.RespondedAt, now,
	)
	return err
}

// ListVotingResponses returns all recorded voter responses for one voting message.
func (d *SQLDirectory) ListVotingResponses(votingMessageID string) (_ []VotingResponse, err error) {
	rows, err := d.db.Query(`
		SELECT id, voting_message_id, voter_email, option_id, option_label, comment, source, responded_at, updated_at
		FROM voting_responses WHERE voting_message_id = ? ORDER BY responded_at DESC, id DESC`,
		votingMessageID,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out := make([]VotingResponse, 0)
	for rows.Next() {
		var r VotingResponse
		if sErr := rows.Scan(
			&r.ID, &r.VotingMessageID, &r.VoterEmail, &r.OptionID, &r.OptionLabel,
			&r.Comment, &r.Source, &r.RespondedAt, &r.UpdatedAt,
		); sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AdminListVotingMessages returns tracked voting messages with response counts for Admin/CLI/MCP.
func (d *SQLDirectory) AdminListVotingMessages(organizer string, limit int) (_ []VotingMessage, err error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query, args := buildAdminVotingQuery(organizer, limit)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out := make([]VotingMessage, 0)
	for rows.Next() {
		m, sErr := scanVotingMessageWithCount(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func buildAdminVotingQuery(organizer string, limit int) (string, []any) {
	base := `
		SELECT m.id, m.internet_message_id, m.conversation_id, m.organizer_email, m.subject,
		       m.options_json, m.send_behavior, m.sent_message_id, m.recipients_json,
		       m.created_at, m.updated_at, COUNT(r.id)
		FROM voting_messages m
		LEFT JOIN voting_responses r ON r.voting_message_id = m.id`
	org := normalizeVotingEmail(organizer)
	if org != "" {
		return base + ` WHERE m.organizer_email = ? GROUP BY m.id ORDER BY m.created_at DESC LIMIT ?`, []any{org, limit}
	}
	return base + ` GROUP BY m.id ORDER BY m.created_at DESC LIMIT ?`, []any{limit}
}

func scanVotingMessageWithCount(rows interface{ Scan(dest ...any) error }) (VotingMessage, error) {
	var m VotingMessage
	var optsRaw, rcptRaw string
	err := rows.Scan(
		&m.ID, &m.InternetMessageID, &m.ConversationID, &m.OrganizerEmail, &m.Subject,
		&optsRaw, &m.SendBehavior, &m.SentMessageID, &rcptRaw,
		&m.CreatedAt, &m.UpdatedAt, &m.ResponseCount,
	)
	if err != nil {
		return VotingMessage{}, err
	}
	if err := json.Unmarshal([]byte(optsRaw), &m.Options); err != nil {
		return VotingMessage{}, err
	}
	if err := json.Unmarshal([]byte(rcptRaw), &m.Recipients); err != nil {
		return VotingMessage{}, err
	}
	return m, nil
}
