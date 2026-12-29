package directory

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Lifecycle states for disposable masked email aliases (matching JMAP MaskedEmail).
const (
	MaskedEmailStatePending  = "pending"
	MaskedEmailStateEnabled  = "enabled"
	MaskedEmailStateDisabled = "disabled"
	MaskedEmailStateDeleted  = "deleted"
)

// Format modes and policy bounds for masked email generation.
const (
	MaskedEmailFormatWords = "words"
	MaskedEmailFormatAlnum = "alnum"

	DefaultMaskedEmailMaxPerUser = 200
	MinMaskedEmailMaxPerUser     = 1
	MaxMaskedEmailMaxPerUser     = 1000
	maxMaskedEmailAttempts       = 16
	maxMaskedForDomainLen        = 255
	maxMaskedDescriptionLen      = 255
	maxMaskedURLLen              = 512
	maxMaskedCreatedByLen        = 64
	maskedAlnumChars             = "abcdefghijklmnopqrstuvwxyz0123456789"
)

var (
	// ErrMaskedEmailDisabled indicates the operator disabled masked email creation.
	ErrMaskedEmailDisabled = errors.New("directory: masked emails are disabled by policy")
	// ErrMaskedEmailQuotaExceeded indicates the user reached max_per_user active/muted aliases.
	ErrMaskedEmailQuotaExceeded = errors.New("directory: masked email quota exceeded")
	// ErrMaskedEmailNotFound indicates the masked email does not exist or belongs to another user.
	ErrMaskedEmailNotFound = errors.New("directory: masked email not found")
	// ErrMaskedEmailDeleted indicates a deleted tombstone cannot be modified or re-enabled.
	ErrMaskedEmailDeleted = errors.New("directory: deleted masked email cannot be modified")
	// ErrMaskedEmailInvalidState indicates an unsupported lifecycle state transition.
	ErrMaskedEmailInvalidState = errors.New("directory: invalid masked email state")
	// ErrMaskedEmailDomainDenied indicates the requested domain is not allowed for the user.
	ErrMaskedEmailDomainDenied = errors.New("directory: masked email domain is not allowed")
	// ErrMaskedEmailPrefixDenied indicates custom prefixes are disabled or malformed.
	ErrMaskedEmailPrefixDenied = errors.New("directory: masked email prefix is not allowed")
	// ErrMaskedEmailInvalidInput indicates malformed metadata such as URL or description length.
	ErrMaskedEmailInvalidInput = errors.New("directory: invalid masked email input")
)

var maskedPrefixRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._-]{0,22}[a-z0-9])?$`)

var maskedWords = [...]string{
	"amber", "anchor", "apple", "atlas", "badge", "basil", "birch", "bloom",
	"breeze", "bridge", "brook", "cedar", "chalk", "cider", "cloud", "clover",
	"comet", "coral", "crane", "crest", "delta", "drift", "dune", "ember",
	"fable", "fern", "field", "flint", "flora", "forest", "frost", "garden",
	"glade", "grain", "grove", "harbor", "hazel", "heath", "heron", "horizon",
	"island", "ivory", "jasper", "larch", "laurel", "lemon", "linen", "lotus",
	"maple", "meadow", "mint", "moss", "nectar", "oak", "olive", "orbit",
	"otter", "pebble", "pine", "plum", "pond", "quartz", "rain", "reed",
	"ridge", "river", "robin", "sage", "shell", "slate", "snow", "spark",
	"spruce", "stone", "stream", "sun", "swift", "thistle", "tide", "timber",
	"trail", "tulip", "vale", "valley", "violet", "wave", "willow", "wren",
}

// MaskedEmailSettings stores global operator controls for masked email aliases.
type MaskedEmailSettings struct {
	Enabled            bool   `json:"enabled"`
	MaxPerUser         int    `json:"max_per_user"`
	DefaultFormat      string `json:"default_format"`
	AllowCustomPrefix  bool   `json:"allow_custom_prefix"`
	AllowDomainAliases bool   `json:"allow_domain_aliases"`
	UpdatedAt          int64  `json:"updated_at"`
}

// MaskedEmail represents one disposable masked email alias owned by a user.
type MaskedEmail struct {
	ID            string `json:"id"`
	UserID        int64  `json:"user_id"`
	Username      string `json:"username"`
	DomainID      int64  `json:"domain_id"`
	Email         string `json:"email"`
	State         string `json:"state"`
	ForDomain     string `json:"for_domain"`
	Description   string `json:"description"`
	URL           string `json:"url"`
	CreatedBy     string `json:"created_by"`
	MessageCount  int64  `json:"message_count"`
	LastMessageAt int64  `json:"last_message_at"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
	DeletedAt     int64  `json:"deleted_at"`
}

// MaskedEmailCreateRequest specifies optional parameters for generating a masked email.
type MaskedEmailCreateRequest struct {
	Domain      string `json:"domain"`
	Prefix      string `json:"prefix"`
	Format      string `json:"format"`
	State       string `json:"state"`
	ForDomain   string `json:"for_domain"`
	Description string `json:"description"`
	URL         string `json:"url"`
	CreatedBy   string `json:"created_by"`
}

// MaskedEmailPatch specifies optional mutable fields for updating a masked email.
type MaskedEmailPatch struct {
	State       *string `json:"state"`
	ForDomain   *string `json:"for_domain"`
	Description *string `json:"description"`
	URL         *string `json:"url"`
}

// DefaultMaskedEmailSettings returns safe defaults for masked emails.
func DefaultMaskedEmailSettings() MaskedEmailSettings {
	return MaskedEmailSettings{
		Enabled:            true,
		MaxPerUser:         DefaultMaskedEmailMaxPerUser,
		DefaultFormat:      MaskedEmailFormatWords,
		AllowCustomPrefix:  true,
		AllowDomainAliases: true,
	}
}

// ValidateMaskedEmailSettings enforces bounds and supported formats.
func ValidateMaskedEmailSettings(s MaskedEmailSettings) error {
	if s.MaxPerUser < MinMaskedEmailMaxPerUser || s.MaxPerUser > MaxMaskedEmailMaxPerUser {
		return fmt.Errorf("directory: max_per_user must be between %d and %d", MinMaskedEmailMaxPerUser, MaxMaskedEmailMaxPerUser)
	}
	if s.DefaultFormat != MaskedEmailFormatWords && s.DefaultFormat != MaskedEmailFormatAlnum {
		return fmt.Errorf("directory: default_format must be %q or %q", MaskedEmailFormatWords, MaskedEmailFormatAlnum)
	}
	return nil
}

// GetMaskedEmailSettings reads the global masked email policy row.
func (d *SQLDirectory) GetMaskedEmailSettings() (MaskedEmailSettings, bool, error) {
	var s MaskedEmailSettings
	err := d.db.QueryRow(
		`SELECT enabled, max_per_user, default_format, allow_custom_prefix, allow_domain_aliases, updated_at
		   FROM masked_email_settings WHERE id = 1`,
	).Scan(&s.Enabled, &s.MaxPerUser, &s.DefaultFormat, &s.AllowCustomPrefix, &s.AllowDomainAliases, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultMaskedEmailSettings(), false, nil
	}
	if err != nil {
		return DefaultMaskedEmailSettings(), false, err
	}
	return s, true, nil
}

// SetMaskedEmailSettings validates and persists the global masked email policy.
func (d *SQLDirectory) SetMaskedEmailSettings(s MaskedEmailSettings) error {
	s.DefaultFormat = strings.ToLower(strings.TrimSpace(s.DefaultFormat))
	if err := ValidateMaskedEmailSettings(s); err != nil {
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO masked_email_settings (
		   id, enabled, max_per_user, default_format, allow_custom_prefix, allow_domain_aliases, updated_at
		 ) VALUES (1, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   max_per_user = VALUES(max_per_user),
		   default_format = VALUES(default_format),
		   allow_custom_prefix = VALUES(allow_custom_prefix),
		   allow_domain_aliases = VALUES(allow_domain_aliases),
		   updated_at = VALUES(updated_at)`,
		s.Enabled, s.MaxPerUser, s.DefaultFormat, s.AllowCustomPrefix, s.AllowDomainAliases, time.Now().Unix(),
	)
	return err
}

func (d *SQLDirectory) effectiveMaskedSettings() (MaskedEmailSettings, error) {
	s, found, err := d.GetMaskedEmailSettings()
	if err != nil {
		return MaskedEmailSettings{}, err
	}
	if !found {
		return DefaultMaskedEmailSettings(), nil
	}
	return s, nil
}

func randomIndex(limit int) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(limit)))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()), nil
}

func randomAlnum(length int) (string, error) {
	buf := make([]byte, length)
	for i := range buf {
		idx, err := randomIndex(len(maskedAlnumChars))
		if err != nil {
			return "", err
		}
		buf[i] = maskedAlnumChars[idx]
	}
	return string(buf), nil
}

func generateMaskedLocal(format, prefix string) (string, error) {
	if format == MaskedEmailFormatAlnum {
		if prefix != "" {
			tail, err := randomAlnum(8)
			return prefix + "." + tail, err
		}
		tail, err := randomAlnum(10)
		return "m-" + tail, err
	}
	w2Idx, err := randomIndex(len(maskedWords))
	if err != nil {
		return "", err
	}
	num, err := randomIndex(10000)
	if err != nil {
		return "", err
	}
	if prefix != "" {
		return fmt.Sprintf("%s.%s.%04d", prefix, maskedWords[w2Idx], num), nil
	}
	w1Idx, err := randomIndex(len(maskedWords))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s.%s.%04d", maskedWords[w1Idx], maskedWords[w2Idx], num), nil
}

func generateMaskedPublicID() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "me-" + hex.EncodeToString(raw[:]), nil
}

func normalizeMaskedPrefix(prefix string, allow bool) (string, error) {
	p := strings.ToLower(strings.TrimSpace(prefix))
	if p == "" {
		return "", nil
	}
	if !allow || strings.Contains(p, "..") || !maskedPrefixRe.MatchString(p) {
		return "", ErrMaskedEmailPrefixDenied
	}
	return p, nil
}

func validateMaskedURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > maxMaskedURLLen || strings.ContainsAny(trimmed, "\r\n\t ") {
		return "", ErrMaskedEmailInvalidInput
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", ErrMaskedEmailInvalidInput
	}
	if parsed.Scheme != "" && parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", ErrMaskedEmailInvalidInput
	}
	return trimmed, nil
}

func validateMaskedMeta(forDomain, description, rawURL, createdBy string) (string, string, string, string, error) {
	fd := strings.ToLower(strings.TrimSpace(forDomain))
	desc := strings.TrimSpace(description)
	cb := strings.TrimSpace(createdBy)
	if cb == "" {
		cb = "webmail"
	}
	if len(fd) > maxMaskedForDomainLen || strings.ContainsAny(fd, "\r\n\t ") {
		return "", "", "", "", ErrMaskedEmailInvalidInput
	}
	if len(desc) > maxMaskedDescriptionLen || len(cb) > maxMaskedCreatedByLen {
		return "", "", "", "", ErrMaskedEmailInvalidInput
	}
	cleanURL, err := validateMaskedURL(rawURL)
	if err != nil {
		return "", "", "", "", err
	}
	return fd, desc, cleanURL, cb, nil
}

func normalizeCreateMaskedState(state string) (string, error) {
	st := strings.ToLower(strings.TrimSpace(state))
	if st == "" {
		return MaskedEmailStatePending, nil
	}
	if st == MaskedEmailStatePending || st == MaskedEmailStateEnabled {
		return st, nil
	}
	return "", ErrMaskedEmailInvalidState
}

func resolveMaskedFormat(reqFormat, defaultFormat string) string {
	f := strings.ToLower(strings.TrimSpace(reqFormat))
	if f == MaskedEmailFormatWords || f == MaskedEmailFormatAlnum {
		return f
	}
	if defaultFormat == MaskedEmailFormatAlnum {
		return MaskedEmailFormatAlnum
	}
	return MaskedEmailFormatWords
}

type maskedOwner struct {
	userID     int64
	username   string
	domainID   int64
	domainName string
}

func (d *SQLDirectory) lookupMaskedOwner(username string) (maskedOwner, error) {
	login := strings.ToLower(strings.TrimSpace(username))
	var o maskedOwner
	var addrStatus, displayType, domainStatus int
	var maildir string
	err := d.db.QueryRow(
		`SELECT u.id, u.username, u.domain_id, d.domainname, u.address_status, u.display_type, d.domain_status, u.maildir
		   FROM users u JOIN domains d ON d.id = u.domain_id
		  WHERE u.username = ?`, login,
	).Scan(&o.userID, &o.username, &o.domainID, &o.domainName, &addrStatus, &displayType, &domainStatus, &maildir)
	if errors.Is(err, sql.ErrNoRows) {
		return maskedOwner{}, ErrMaskedEmailNotFound
	}
	if err != nil {
		return maskedOwner{}, err
	}
	row := loginRow{addrStatus: addrStatus, displayType: displayType, domainStatus: domainStatus, maildir: maildir}
	if !row.eligible() {
		return maskedOwner{}, ErrMaskedEmailNotFound
	}
	return o, nil
}

func (d *SQLDirectory) allowedDomainsForOwner(o maskedOwner, allowAliases bool) ([]string, error) {
	out := []string{strings.ToLower(o.domainName)}
	if !allowAliases {
		return out, nil
	}
	rows, err := d.db.Query(
		`SELECT alias_domain FROM domain_aliases
		  WHERE target_domain_id = ? AND status = 0
		  ORDER BY alias_domain`, o.domainID,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var alias string
		if err := rows.Scan(&alias); err != nil {
			return nil, err
		}
		out = append(out, strings.ToLower(strings.TrimSpace(alias)))
	}
	return out, rows.Err()
}

// ListAllowedMaskedEmailDomains returns the primary domain and, when permitted
// by policy, active domain aliases available for creating masked emails.
func (d *SQLDirectory) ListAllowedMaskedEmailDomains(username string) ([]string, error) {
	settings, err := d.effectiveMaskedSettings()
	if err != nil {
		return nil, err
	}
	owner, err := d.lookupMaskedOwner(username)
	if err != nil {
		return nil, err
	}
	return d.allowedDomainsForOwner(owner, settings.AllowDomainAliases)
}

func pickMaskedDomain(requested string, allowed []string) (string, error) {
	if len(allowed) == 0 {
		return "", ErrMaskedEmailDomainDenied
	}
	req := strings.ToLower(strings.TrimSpace(requested))
	if req == "" {
		return allowed[0], nil
	}
	if slices.Contains(allowed, req) {
		return req, nil
	}
	return "", ErrMaskedEmailDomainDenied
}

func checkMaskedAddressFree(q rowQuerier, addr string) (bool, error) {
	var one int
	err := q.QueryRow(
		`SELECT 1 FROM users WHERE username = ?
		 UNION
		 SELECT 1 FROM altnames WHERE altname = ?
		 UNION
		 SELECT 1 FROM aliases WHERE aliasname = ? AND (expires_at = 0 OR expires_at > ?)
		 UNION
		 SELECT 1 FROM mlists WHERE listname = ?
		 UNION
		 SELECT 1 FROM masked_emails WHERE email = ?
		 LIMIT 1`, addr, addr, addr, time.Now().Unix(), addr, addr,
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, nil
}

func allocateMaskedAddress(q rowQuerier, domain, format, prefix string) (string, error) {
	for range maxMaskedEmailAttempts {
		local, err := generateMaskedLocal(format, prefix)
		if err != nil {
			return "", err
		}
		candidate := local + "@" + domain
		free, err := checkMaskedAddressFree(q, candidate)
		if err != nil {
			return "", err
		}
		if free {
			return candidate, nil
		}
	}
	return "", errors.New("directory: could not allocate unique masked email address")
}

// CreateMaskedEmail generates and persists a new disposable masked email for username.
func (d *SQLDirectory) CreateMaskedEmail(username string, req MaskedEmailCreateRequest) (out MaskedEmail, err error) {
	settings, err := d.effectiveMaskedSettings()
	if err != nil {
		return MaskedEmail{}, err
	}
	if !settings.Enabled {
		return MaskedEmail{}, ErrMaskedEmailDisabled
	}
	prefix, err := normalizeMaskedPrefix(req.Prefix, settings.AllowCustomPrefix)
	if err != nil {
		return MaskedEmail{}, err
	}
	state, err := normalizeCreateMaskedState(req.State)
	if err != nil {
		return MaskedEmail{}, err
	}
	forDomain, desc, cleanURL, createdBy, err := validateMaskedMeta(req.ForDomain, req.Description, req.URL, req.CreatedBy)
	if err != nil {
		return MaskedEmail{}, err
	}
	owner, err := d.lookupMaskedOwner(username)
	if err != nil {
		return MaskedEmail{}, err
	}
	allowed, err := d.allowedDomainsForOwner(owner, settings.AllowDomainAliases)
	if err != nil {
		return MaskedEmail{}, err
	}
	domain, err := pickMaskedDomain(req.Domain, allowed)
	if err != nil {
		return MaskedEmail{}, err
	}
	format := resolveMaskedFormat(req.Format, settings.DefaultFormat)
	return d.insertMaskedEmail(owner, domain, format, prefix, state, forDomain, desc, cleanURL, createdBy, settings.MaxPerUser)
}

func (d *SQLDirectory) insertMaskedEmail(owner maskedOwner, domain, format, prefix, state, forDomain, desc, cleanURL, createdBy string, maxPerUser int) (out MaskedEmail, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return MaskedEmail{}, err
	}
	defer rollbackTx(tx, &err)
	var activeCount int
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM masked_emails WHERE user_id = ? AND state IN ('pending', 'enabled', 'disabled')`,
		owner.userID,
	).Scan(&activeCount); err != nil {
		return MaskedEmail{}, err
	}
	if activeCount >= maxPerUser {
		return MaskedEmail{}, ErrMaskedEmailQuotaExceeded
	}
	addr, err := allocateMaskedAddress(tx, domain, format, prefix)
	if err != nil {
		return MaskedEmail{}, err
	}
	pubID, err := generateMaskedPublicID()
	if err != nil {
		return MaskedEmail{}, err
	}
	now := time.Now().Unix()
	if _, err := tx.Exec(
		`INSERT INTO masked_emails (
		   public_id, user_id, username, domain_id, email, state,
		   for_domain, description, url, created_by, message_count,
		   last_message_at, created_at, updated_at, deleted_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, 0)`,
		pubID, owner.userID, owner.username, owner.domainID, addr, state,
		forDomain, desc, cleanURL, createdBy, now, now,
	); err != nil {
		return MaskedEmail{}, err
	}
	if err := tx.Commit(); err != nil {
		return MaskedEmail{}, err
	}
	return MaskedEmail{
		ID: pubID, UserID: owner.userID, Username: owner.username, DomainID: owner.domainID,
		Email: addr, State: state, ForDomain: forDomain, Description: desc, URL: cleanURL,
		CreatedBy: createdBy, CreatedAt: now, UpdatedAt: now,
	}, nil
}

const maskedEmailCols = `public_id, user_id, username, domain_id, email, state, for_domain, description, url, created_by, message_count, last_message_at, created_at, updated_at, deleted_at`

func scanMaskedEmail(scanner interface{ Scan(dest ...any) error }) (MaskedEmail, error) {
	var m MaskedEmail
	err := scanner.Scan(
		&m.ID, &m.UserID, &m.Username, &m.DomainID, &m.Email, &m.State,
		&m.ForDomain, &m.Description, &m.URL, &m.CreatedBy, &m.MessageCount,
		&m.LastMessageAt, &m.CreatedAt, &m.UpdatedAt, &m.DeletedAt,
	)
	return m, err
}

// GetMaskedEmail returns one masked email owned by username.
func (d *SQLDirectory) GetMaskedEmail(username, publicID string) (MaskedEmail, bool, error) {
	login := strings.ToLower(strings.TrimSpace(username))
	m, err := scanMaskedEmail(d.db.QueryRow(
		`SELECT `+maskedEmailCols+` FROM masked_emails WHERE public_id = ? AND username = ?`,
		strings.TrimSpace(publicID), login,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return MaskedEmail{}, false, nil
	}
	if err != nil {
		return MaskedEmail{}, false, err
	}
	return m, true, nil
}

// GetMaskedEmailByID returns one masked email across all users for admin operations.
func (d *SQLDirectory) GetMaskedEmailByID(publicID string) (MaskedEmail, bool, error) {
	m, err := scanMaskedEmail(d.db.QueryRow(
		`SELECT `+maskedEmailCols+` FROM masked_emails WHERE public_id = ?`,
		strings.TrimSpace(publicID),
	))
	if errors.Is(err, sql.ErrNoRows) {
		return MaskedEmail{}, false, nil
	}
	if err != nil {
		return MaskedEmail{}, false, err
	}
	return m, true, nil
}

// ListMaskedEmailsForUser lists masked emails belonging to username.
func (d *SQLDirectory) ListMaskedEmailsForUser(username string, includeDeleted bool) (out []MaskedEmail, err error) {
	login := strings.ToLower(strings.TrimSpace(username))
	q := `SELECT ` + maskedEmailCols + ` FROM masked_emails WHERE username = ?`
	if !includeDeleted {
		q += ` AND state <> 'deleted'`
	}
	q += ` ORDER BY created_at DESC, id DESC`
	rows, err := d.db.Query(q, login)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return collectMaskedEmails(rows)
}

// ListMaskedEmails lists masked emails for admin panels, optionally filtered by domain IDs and state.
func (d *SQLDirectory) ListMaskedEmails(domainID int64, state, search string, limit int) (out []MaskedEmail, err error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	conds := []string{"1=1"}
	args := []any{}
	if domainID > 0 {
		conds = append(conds, "domain_id = ?")
		args = append(args, domainID)
	}
	if st := strings.ToLower(strings.TrimSpace(state)); st != "" {
		conds = append(conds, "state = ?")
		args = append(args, st)
	}
	if needle := strings.ToLower(strings.TrimSpace(search)); needle != "" {
		like := "%" + needle + "%"
		conds = append(conds, "(email LIKE ? OR username LIKE ? OR for_domain LIKE ? OR description LIKE ?)")
		args = append(args, like, like, like, like)
	}
	args = append(args, limit)
	// #nosec G202 -- maskedEmailCols and conds are static literals; values are parameterized
	q := `SELECT ` + maskedEmailCols + ` FROM masked_emails WHERE ` + strings.Join(conds, " AND ") + ` ORDER BY created_at DESC, id DESC LIMIT ?`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return collectMaskedEmails(rows)
}

func collectMaskedEmails(rows *sql.Rows) ([]MaskedEmail, error) {
	out := []MaskedEmail{}
	for rows.Next() {
		m, err := scanMaskedEmail(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func isValidMaskedState(state string) bool {
	switch state {
	case MaskedEmailStatePending, MaskedEmailStateEnabled, MaskedEmailStateDisabled, MaskedEmailStateDeleted:
		return true
	}
	return false
}

func applyMaskedPatchValues(cur MaskedEmail, patch MaskedEmailPatch) (MaskedEmail, error) {
	next := cur
	if patch.State != nil {
		st := strings.ToLower(strings.TrimSpace(*patch.State))
		if !isValidMaskedState(st) {
			return MaskedEmail{}, ErrMaskedEmailInvalidState
		}
		next.State = st
	}
	if patch.ForDomain != nil {
		next.ForDomain = *patch.ForDomain
	}
	if patch.Description != nil {
		next.Description = *patch.Description
	}
	if patch.URL != nil {
		next.URL = *patch.URL
	}
	fd, desc, cleanURL, cb, err := validateMaskedMeta(next.ForDomain, next.Description, next.URL, next.CreatedBy)
	if err != nil {
		return MaskedEmail{}, err
	}
	next.ForDomain, next.Description, next.URL, next.CreatedBy = fd, desc, cleanURL, cb
	return next, nil
}

// UpdateMaskedEmail updates mutable metadata or lifecycle state of a user-owned masked email.
func (d *SQLDirectory) UpdateMaskedEmail(username, publicID string, patch MaskedEmailPatch) (MaskedEmail, error) {
	cur, found, err := d.GetMaskedEmail(username, publicID)
	if err != nil {
		return MaskedEmail{}, err
	}
	if !found {
		return MaskedEmail{}, ErrMaskedEmailNotFound
	}
	if cur.State == MaskedEmailStateDeleted {
		return MaskedEmail{}, ErrMaskedEmailDeleted
	}
	next, err := applyMaskedPatchValues(cur, patch)
	if err != nil {
		return MaskedEmail{}, err
	}
	now := time.Now().Unix()
	deletedAt := cur.DeletedAt
	if next.State == MaskedEmailStateDeleted && deletedAt == 0 {
		deletedAt = now
	}
	if _, err := d.db.Exec(
		`UPDATE masked_emails
		    SET state = ?, for_domain = ?, description = ?, url = ?, updated_at = ?, deleted_at = ?
		  WHERE public_id = ? AND username = ?`,
		next.State, next.ForDomain, next.Description, next.URL, now, deletedAt, cur.ID, cur.Username,
	); err != nil {
		return MaskedEmail{}, err
	}
	next.UpdatedAt = now
	next.DeletedAt = deletedAt
	return next, nil
}

// AdminSetMaskedEmailState updates a masked email state without reviving deleted tombstones.
func (d *SQLDirectory) AdminSetMaskedEmailState(publicID, state string) (MaskedEmail, error) {
	cur, found, err := d.GetMaskedEmailByID(publicID)
	if err != nil {
		return MaskedEmail{}, err
	}
	if !found {
		return MaskedEmail{}, ErrMaskedEmailNotFound
	}
	if cur.State == MaskedEmailStateDeleted {
		return MaskedEmail{}, ErrMaskedEmailDeleted
	}
	st := strings.ToLower(strings.TrimSpace(state))
	if !isValidMaskedState(st) {
		return MaskedEmail{}, ErrMaskedEmailInvalidState
	}
	now := time.Now().Unix()
	deletedAt := cur.DeletedAt
	if st == MaskedEmailStateDeleted && deletedAt == 0 {
		deletedAt = now
	}
	if _, err := d.db.Exec(
		`UPDATE masked_emails SET state = ?, updated_at = ?, deleted_at = ? WHERE public_id = ?`,
		st, now, deletedAt, cur.ID,
	); err != nil {
		return MaskedEmail{}, err
	}
	cur.State = st
	cur.UpdatedAt = now
	cur.DeletedAt = deletedAt
	return cur, nil
}

// DeleteMaskedEmail permanently disables a masked email and keeps the address reserved as a tombstone.
func (d *SQLDirectory) DeleteMaskedEmail(username, publicID string) (MaskedEmail, error) {
	cur, found, err := d.GetMaskedEmail(username, publicID)
	if err != nil {
		return MaskedEmail{}, err
	}
	if !found {
		return MaskedEmail{}, ErrMaskedEmailNotFound
	}
	if cur.State == MaskedEmailStateDeleted {
		return cur, nil
	}
	now := time.Now().Unix()
	if _, err := d.db.Exec(
		`UPDATE masked_emails SET state = 'deleted', updated_at = ?, deleted_at = ? WHERE public_id = ? AND username = ?`,
		now, now, cur.ID, cur.Username,
	); err != nil {
		return MaskedEmail{}, err
	}
	cur.State = MaskedEmailStateDeleted
	cur.UpdatedAt = now
	cur.DeletedAt = now
	return cur, nil
}

// MaskedEmailState returns the lifecycle state of a masked email address for MTA rejection checks.
func (d *SQLDirectory) MaskedEmailState(address string) (string, bool, error) {
	addr := strings.ToLower(strings.TrimSpace(address))
	var state string
	err := d.db.QueryRow(`SELECT state FROM masked_emails WHERE email = ?`, addr).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return state, true, nil
}

// RecordMaskedEmailMessage increments delivery telemetry and activates pending aliases on first mail.
func (d *SQLDirectory) RecordMaskedEmailMessage(address string, receivedAt int64) error {
	addr := strings.ToLower(strings.TrimSpace(address))
	now := time.Now().Unix()
	if receivedAt <= 0 {
		receivedAt = now
	}
	_, err := d.db.Exec(
		`UPDATE masked_emails
		    SET message_count = message_count + 1,
		        last_message_at = GREATEST(last_message_at, ?),
		        state = IF(state = 'pending', 'enabled', state),
		        updated_at = ?
		  WHERE email = ? AND state IN ('pending', 'enabled')`,
		receivedAt, now, addr,
	)
	return err
}

func (d *SQLDirectory) resolveMaskedRouteRow(addr string) (string, int, bool) {
	var maildir string
	var addrStatus, displayType, domainStatus, homeserver int
	err := d.db.QueryRow(
		`SELECT u.maildir, u.address_status, u.display_type, d.domain_status, u.homeserver
		   FROM masked_emails m
		   JOIN users u ON u.id = m.user_id
		   JOIN domains d ON d.id = m.domain_id
		  WHERE m.email = ?
		    AND m.state IN ('enabled', 'pending')
		    AND (
		      SUBSTRING_INDEX(m.email, '@', -1) = d.domainname
		      OR EXISTS (
		        SELECT 1 FROM domain_aliases da
		         WHERE da.alias_domain = SUBSTRING_INDEX(m.email, '@', -1)
		           AND da.target_domain_id = d.id
		           AND da.status = 0
		      )
		    )`,
		addr,
	).Scan(&maildir, &addrStatus, &displayType, &domainStatus, &homeserver)
	if err != nil {
		return "", 0, false
	}
	row := loginRow{maildir: maildir, addrStatus: addrStatus, displayType: displayType, domainStatus: domainStatus}
	if !row.eligibleDelivery() {
		return "", 0, false
	}
	return d.storePath(maildir), homeserver, true
}

func (d *SQLDirectory) appendActiveMaskedIdentities(out []string, userID int64) ([]string, error) {
	rows, err := d.db.Query(
		`SELECT m.email
		   FROM masked_emails m
		   JOIN domains d ON d.id = m.domain_id
		  WHERE m.user_id = ?
		    AND m.state IN ('enabled', 'pending')
		    AND d.domain_status = 0
		    AND (
		      SUBSTRING_INDEX(m.email, '@', -1) = d.domainname
		      OR EXISTS (
		        SELECT 1 FROM domain_aliases da
		         WHERE da.alias_domain = SUBSTRING_INDEX(m.email, '@', -1)
		           AND da.target_domain_id = d.id
		           AND da.status = 0
		      )
		    )
		  ORDER BY m.email`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	seen := make(map[string]bool, len(out))
	for i := range out {
		seen[strings.ToLower(strings.TrimSpace(out[i]))] = true
	}
	for rows.Next() {
		var addr string
		if err := rows.Scan(&addr); err != nil {
			return nil, err
		}
		if addr != "" && !seen[strings.ToLower(addr)] {
			seen[strings.ToLower(addr)] = true
			out = append(out, addr)
		}
	}
	return out, rows.Err()
}
