package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Exchange MRM retention tag types ([MS-OXWSURPT] §2.2.5.1 + hermEX Category rule).
const (
	RetentionTagAll              = "All"
	RetentionTagPersonal         = "Personal"
	RetentionTagCategory         = "Category"
	RetentionTagInbox            = "Inbox"
	RetentionTagSentItems        = "SentItems"
	RetentionTagDeletedItems     = "DeletedItems"
	RetentionTagDrafts           = "Drafts"
	RetentionTagJunkEmail        = "JunkEmail"
	RetentionTagCalendar         = "Calendar"
	RetentionTagContacts         = "Contacts"
	RetentionTagTasks            = "Tasks"
	RetentionTagNotes            = "Notes"
	RetentionTagJournal          = "Journal"
	RetentionTagOutbox           = "Outbox"
	RetentionTagArchive          = "Archive"
	RetentionTagRecoverableItems = "RecoverableItems"
)

// Exchange MRM retention actions ([MS-OXWSURPT] §2.2.5.2).
const (
	RetentionActionNone                     = "None"
	RetentionActionMoveToDeletedItems       = "MoveToDeletedItems"
	RetentionActionDeleteAndAllowRecovery   = "DeleteAndAllowRecovery"
	RetentionActionPermanentlyDelete        = "PermanentlyDelete"
	RetentionActionMarkAsPastRetentionLimit = "MarkAsPastRetentionLimit"
	RetentionActionMoveToArchive            = "MoveToArchive"
)

var validRetentionTagTypes = []string{
	RetentionTagAll, RetentionTagPersonal, RetentionTagCategory,
	RetentionTagInbox, RetentionTagSentItems, RetentionTagDeletedItems,
	RetentionTagDrafts, RetentionTagJunkEmail, RetentionTagCalendar,
	RetentionTagContacts, RetentionTagTasks, RetentionTagNotes,
	RetentionTagJournal, RetentionTagOutbox, RetentionTagArchive,
	RetentionTagRecoverableItems,
}

var validRetentionActions = []string{
	RetentionActionNone,
	RetentionActionMoveToDeletedItems,
	RetentionActionDeleteAndAllowRecovery,
	RetentionActionPermanentlyDelete,
	RetentionActionMarkAsPastRetentionLimit,
	RetentionActionMoveToArchive,
}

const (
	DefaultMRMIntervalMinutes = 60
	MinMRMIntervalMinutes     = 1
	MaxMRMIntervalMinutes     = 10080
	DefaultMRMBatchSize       = 500
	MinMRMBatchSize           = 10
	MaxMRMBatchSize           = 10000
	maxRetentionDays          = 36500
)

// RetentionTag describes one MRM retention or archive tag rule.
type RetentionTag struct {
	ID            int64  `json:"id"`
	GUID          string `json:"guid"`
	Name          string `json:"name"`
	Description   string `json:"description"`
	TagType       string `json:"tag_type"`
	CategoryName  string `json:"category_name,omitempty"`
	RetentionDays int    `json:"retention_days"`
	Action        string `json:"action"`
	IsVisible     bool   `json:"is_visible"`
	IsSystem      bool   `json:"is_system"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
}

// RetentionPolicy groups retention tags for assignment to domains and users.
type RetentionPolicy struct {
	ID                int64          `json:"id"`
	Name              string         `json:"name"`
	Description       string         `json:"description"`
	IsDefaultTemplate bool           `json:"is_default_template"`
	TagIDs            []int64        `json:"tag_ids"`
	Tags              []RetentionTag `json:"tags,omitempty"`
	CreatedAt         int64          `json:"created_at"`
	UpdatedAt         int64          `json:"updated_at"`
}

// EffectiveRetentionPolicy is the resolved MRM policy and hold state for a user.
type EffectiveRetentionPolicy struct {
	Source      string          `json:"source"` // "user" or "domain"
	Policy      RetentionPolicy `json:"policy"`
	Hold        bool            `json:"retention_hold"`
	HoldComment string          `json:"retention_hold_comment,omitempty"`
}

// MRMSettings holds the live Managed Folder Assistant sweep configuration.
type MRMSettings struct {
	Enabled         bool  `json:"enabled"`
	IntervalMinutes int   `json:"interval_minutes"`
	BatchSize       int   `json:"batch_size"`
	DryRun          bool  `json:"dry_run"`
	UpdatedAt       int64 `json:"updated_at"`
}

// MRMRun records one scheduled or manual Managed Folder Assistant execution.
type MRMRun struct {
	ID                int64  `json:"id"`
	NodeID            int    `json:"node_id"`
	TriggerType       string `json:"trigger_type"`
	TriggeredBy       string `json:"triggered_by"`
	DryRun            bool   `json:"dry_run"`
	Status            string `json:"status"`
	MailboxesScanned  int    `json:"mailboxes_scanned"`
	ItemsEvaluated    int64  `json:"items_evaluated"`
	ItemsArchived     int64  `json:"items_archived"`
	ItemsMovedDeleted int64  `json:"items_moved_deleted"`
	ItemsSoftDeleted  int64  `json:"items_soft_deleted"`
	ItemsPurged       int64  `json:"items_purged"`
	ItemsHeldSkipped  int64  `json:"items_held_skipped"`
	ErrorCount        int    `json:"error_count"`
	LastError         string `json:"last_error,omitempty"`
	StartedAt         int64  `json:"started_at"`
	FinishedAt        int64  `json:"finished_at"`
}

// MRMTargetMailbox lists one active user mailbox on the local backend node.
type MRMTargetMailbox struct {
	Username          string
	Maildir           string
	ArchiveEnabled    bool
	ArchiveMaildir    string
	ArchiveQuotaKB    int64
	RetentionPolicyID int64
	RetentionHold     bool
	HoldComment       string
}

// UserRetentionState reports a user's direct/effective policy and hold state.
type UserRetentionState struct {
	Username        string                    `json:"username"`
	PolicyID        int64                     `json:"retention_policy_id"`
	RetentionHold   bool                      `json:"retention_hold"`
	HoldComment     string                    `json:"retention_hold_comment"`
	EffectivePolicy *EffectiveRetentionPolicy `json:"effective_policy,omitempty"`
}

func normalizeRetentionTag(t RetentionTag) RetentionTag {
	t.GUID = strings.ToUpper(strings.TrimSpace(t.GUID))
	t.Name = strings.TrimSpace(t.Name)
	t.Description = strings.TrimSpace(t.Description)
	t.TagType = strings.TrimSpace(t.TagType)
	t.CategoryName = strings.TrimSpace(t.CategoryName)
	if t.TagType != RetentionTagCategory {
		t.CategoryName = ""
	}
	t.Action = strings.TrimSpace(t.Action)
	return t
}

func validateRetentionTag(t RetentionTag) error {
	if containsControlBreak(t.Name) || containsControlBreak(t.Description) || containsControlBreak(t.CategoryName) {
		return errors.New("directory: retention tag fields cannot contain control characters")
	}
	t = normalizeRetentionTag(t)
	if err := validateRetentionTagBounds(t); err != nil {
		return err
	}
	if !slices.Contains(validRetentionTagTypes, t.TagType) {
		return fmt.Errorf("directory: invalid retention tag_type %q", t.TagType)
	}
	if !slices.Contains(validRetentionActions, t.Action) {
		return fmt.Errorf("directory: invalid retention action %q", t.Action)
	}
	return nil
}

func validateRetentionTagBounds(t RetentionTag) error {
	if t.Name == "" || len(t.Name) > 128 {
		return errors.New("directory: retention tag name must be 1..128 bytes")
	}
	if len(t.Description) > 512 {
		return errors.New("directory: retention tag description must be <= 512 bytes")
	}
	if t.TagType == RetentionTagCategory && (t.CategoryName == "" || len(t.CategoryName) > 128) {
		return errors.New("directory: category tag requires category_name (1..128 bytes)")
	}
	if t.RetentionDays < 0 || t.RetentionDays > maxRetentionDays {
		return fmt.Errorf("directory: retention_days must be between 0 and %d", maxRetentionDays)
	}
	return nil
}

// ListRetentionTags returns all configured MRM retention tags ordered by name.
func (d *SQLDirectory) ListRetentionTags() (out []RetentionTag, err error) {
	rows, err := d.db.Query(
		`SELECT id, guid, name, description, tag_type, category_name, retention_days,
		        action, is_visible, is_system, created_at, updated_at
		   FROM retention_tags ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		tag, scanErr := scanRetentionTag(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, tag)
	}
	return out, rows.Err()
}

// GetRetentionTag fetches a single retention tag by numeric ID.
func (d *SQLDirectory) GetRetentionTag(id int64) (RetentionTag, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, guid, name, description, tag_type, category_name, retention_days,
		        action, is_visible, is_system, created_at, updated_at
		   FROM retention_tags WHERE id = ?`, id)
	return scanSingleRetentionTag(row)
}

// GetRetentionTagByGUID fetches a single retention tag by canonical UUID string.
func (d *SQLDirectory) GetRetentionTagByGUID(guid string) (RetentionTag, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, guid, name, description, tag_type, category_name, retention_days,
		        action, is_visible, is_system, created_at, updated_at
		   FROM retention_tags WHERE guid = ?`, strings.ToUpper(strings.TrimSpace(guid)))
	return scanSingleRetentionTag(row)
}

func scanSingleRetentionTag(s rowScanner) (RetentionTag, bool, error) {
	tag, err := scanRetentionTag(s)
	if errors.Is(err, sql.ErrNoRows) {
		return RetentionTag{}, false, nil
	}
	if err != nil {
		return RetentionTag{}, false, err
	}
	return tag, true, nil
}

func scanRetentionTag(s rowScanner) (RetentionTag, error) {
	var t RetentionTag
	var visible, sys int
	err := s.Scan(
		&t.ID, &t.GUID, &t.Name, &t.Description, &t.TagType, &t.CategoryName,
		&t.RetentionDays, &t.Action, &visible, &sys, &t.CreatedAt, &t.UpdatedAt,
	)
	if err != nil {
		return RetentionTag{}, err
	}
	t.IsVisible = visible != 0
	t.IsSystem = sys != 0
	return t, nil
}

// CreateRetentionTag validates and creates a new MRM retention tag.
func (d *SQLDirectory) CreateRetentionTag(t RetentionTag) (int64, error) {
	if err := validateRetentionTag(t); err != nil {
		return 0, err
	}
	t = normalizeRetentionTag(t)
	if t.GUID == "" {
		rawUUID, err := newOABUUID()
		if err != nil {
			return 0, err
		}
		t.GUID = strings.ToUpper(rawUUID)
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO retention_tags
		   (guid, name, description, tag_type, category_name, retention_days, action, is_visible, is_system, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		t.GUID, t.Name, t.Description, t.TagType, t.CategoryName, t.RetentionDays, t.Action, boolToInt(t.IsVisible), now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateRetentionTag updates mutable fields of an existing MRM retention tag.
func (d *SQLDirectory) UpdateRetentionTag(t RetentionTag) (bool, error) {
	if t.ID <= 0 {
		return false, errors.New("directory: retention tag id must be positive")
	}
	if err := validateRetentionTag(t); err != nil {
		return false, err
	}
	cur, found, err := d.GetRetentionTag(t.ID)
	if err != nil || !found {
		return false, err
	}
	t = normalizeRetentionTag(t)
	if err := d.checkTagPolicyCompatibility(t); err != nil {
		return false, err
	}
	_, err = d.db.Exec(
		`UPDATE retention_tags
		    SET name = ?, description = ?, tag_type = ?, category_name = ?,
		        retention_days = ?, action = ?, is_visible = ?, updated_at = ?
		  WHERE id = ?`,
		t.Name, t.Description, t.TagType, t.CategoryName,
		t.RetentionDays, t.Action, boolToInt(t.IsVisible), time.Now().Unix(), cur.ID)
	return err == nil, err
}

func (d *SQLDirectory) checkTagPolicyCompatibility(updated RetentionTag) (err error) {
	rows, err := d.db.Query(`SELECT policy_id FROM retention_policy_tags WHERE tag_id = ?`, updated.ID)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	var pids []int64
	for rows.Next() {
		var pid int64
		if scanErr := rows.Scan(&pid); scanErr != nil {
			return scanErr
		}
		pids = append(pids, pid)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, pid := range pids {
		p, found, pErr := d.GetRetentionPolicy(pid)
		if pErr != nil {
			return pErr
		}
		if !found {
			continue
		}
		replaced := replaceTagInSlice(p.Tags, updated)
		if err := validatePolicyTagCombination(replaced); err != nil {
			return fmt.Errorf("policy %q: %w", p.Name, err)
		}
	}
	return nil
}

func replaceTagInSlice(tags []RetentionTag, updated RetentionTag) []RetentionTag {
	out := make([]RetentionTag, len(tags))
	for i, existing := range tags {
		if existing.ID == updated.ID {
			out[i] = updated
		} else {
			out[i] = existing
		}
	}
	return out
}

// DeleteRetentionTag deletes a retention tag and cascades policy links.
func (d *SQLDirectory) DeleteRetentionTag(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM retention_tags WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func validatePolicyTagCombination(tags []RetentionTag) error {
	var seenNonArchDPT, seenArchDPT bool
	seenRPT := map[string]bool{}
	for _, tag := range tags {
		if err := checkPolicyTagSlot(tag, &seenNonArchDPT, &seenArchDPT, seenRPT); err != nil {
			return err
		}
	}
	return nil
}

func checkPolicyTagSlot(tag RetentionTag, nonArchDPT, archDPT *bool, seenRPT map[string]bool) error {
	if tag.TagType == RetentionTagPersonal || tag.TagType == RetentionTagCategory {
		return nil
	}
	if tag.TagType == RetentionTagAll {
		target := nonArchDPT
		if tag.Action == RetentionActionMoveToArchive {
			target = archDPT
		}
		if *target {
			return errors.New("directory: policy allows at most one archive and one retention Default Policy Tag (All)")
		}
		*target = true
		return nil
	}
	if seenRPT[tag.TagType] {
		return fmt.Errorf("directory: policy may contain at most one %s retention policy tag", tag.TagType)
	}
	seenRPT[tag.TagType] = true
	return nil
}

func validateRetentionPolicy(p RetentionPolicy, tags []RetentionTag) error {
	if containsControlBreak(p.Name) || containsControlBreak(p.Description) {
		return errors.New("directory: retention policy fields cannot contain control characters")
	}
	name := strings.TrimSpace(p.Name)
	if name == "" || len(name) > 128 {
		return errors.New("directory: retention policy name must be 1..128 bytes")
	}
	if len(strings.TrimSpace(p.Description)) > 512 {
		return errors.New("directory: retention policy description must be <= 512 bytes")
	}
	return validatePolicyTagCombination(tags)
}

func (d *SQLDirectory) loadTagsByIDs(tagIDs []int64) (tags []RetentionTag, uniq []int64, err error) {
	seen := map[int64]bool{}
	for _, id := range tagIDs {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		t, found, getErr := d.GetRetentionTag(id)
		if getErr != nil {
			return nil, nil, getErr
		}
		if !found {
			return nil, nil, fmt.Errorf("directory: retention tag %d not found", id)
		}
		uniq = append(uniq, id)
		tags = append(tags, t)
	}
	return tags, uniq, nil
}

// ListRetentionPolicies lists all retention policies with their attached tags.
func (d *SQLDirectory) ListRetentionPolicies() (out []RetentionPolicy, err error) {
	rows, err := d.db.Query(
		`SELECT id, name, description, is_default_template, created_at, updated_at
		   FROM retention_policies ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		p, scanErr := scanRetentionPolicy(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		tags, tagErr := d.tagsForPolicy(out[i].ID)
		if tagErr != nil {
			return nil, tagErr
		}
		out[i].Tags = tags
		out[i].TagIDs = tagIDList(tags)
	}
	return out, nil
}

// GetRetentionPolicy fetches one retention policy with its attached tags.
func (d *SQLDirectory) GetRetentionPolicy(id int64) (RetentionPolicy, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, name, description, is_default_template, created_at, updated_at
		   FROM retention_policies WHERE id = ?`, id)
	p, err := scanRetentionPolicy(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RetentionPolicy{}, false, nil
	}
	if err != nil {
		return RetentionPolicy{}, false, err
	}
	tags, err := d.tagsForPolicy(p.ID)
	if err != nil {
		return RetentionPolicy{}, false, err
	}
	p.Tags = tags
	p.TagIDs = tagIDList(tags)
	return p, true, nil
}

func scanRetentionPolicy(s rowScanner) (RetentionPolicy, error) {
	var p RetentionPolicy
	var tmpl int
	if err := s.Scan(&p.ID, &p.Name, &p.Description, &tmpl, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return RetentionPolicy{}, err
	}
	p.IsDefaultTemplate = tmpl != 0
	return p, nil
}

func tagIDList(tags []RetentionTag) []int64 {
	ids := make([]int64, len(tags))
	for i, t := range tags {
		ids[i] = t.ID
	}
	return ids
}

func (d *SQLDirectory) tagsForPolicy(policyID int64) (out []RetentionTag, err error) {
	rows, err := d.db.Query(
		`SELECT t.id, t.guid, t.name, t.description, t.tag_type, t.category_name,
		        t.retention_days, t.action, t.is_visible, t.is_system, t.created_at, t.updated_at
		   FROM retention_policy_tags pt
		   JOIN retention_tags t ON t.id = pt.tag_id
		  WHERE pt.policy_id = ?
		  ORDER BY t.name ASC`, policyID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		tag, scanErr := scanRetentionTag(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, tag)
	}
	return out, rows.Err()
}

// CreateRetentionPolicy inserts a retention policy and binds its tag links atomically.
func (d *SQLDirectory) CreateRetentionPolicy(p RetentionPolicy) (id int64, err error) {
	tags, uniqIDs, err := d.loadTagsByIDs(p.TagIDs)
	if err != nil {
		return 0, err
	}
	if err := validateRetentionPolicy(p, tags); err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	res, err := tx.Exec(
		`INSERT INTO retention_policies (name, description, is_default_template, created_at, updated_at)
		 VALUES (?, ?, 0, ?, ?)`,
		strings.TrimSpace(p.Name), strings.TrimSpace(p.Description), now, now)
	if err != nil {
		return 0, err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if err := replacePolicyTagLinks(tx, id, uniqIDs); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// UpdateRetentionPolicy updates a retention policy's metadata and tag links.
func (d *SQLDirectory) UpdateRetentionPolicy(p RetentionPolicy) (found bool, err error) {
	if p.ID <= 0 {
		return false, errors.New("directory: retention policy id must be positive")
	}
	tags, uniqIDs, err := d.loadTagsByIDs(p.TagIDs)
	if err != nil {
		return false, err
	}
	if err := validateRetentionPolicy(p, tags); err != nil {
		return false, err
	}
	var exists int64
	if qErr := d.db.QueryRow(`SELECT id FROM retention_policies WHERE id = ?`, p.ID).Scan(&exists); errors.Is(qErr, sql.ErrNoRows) {
		return false, nil
	} else if qErr != nil {
		return false, qErr
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(
		`UPDATE retention_policies SET name = ?, description = ?, updated_at = ? WHERE id = ?`,
		strings.TrimSpace(p.Name), strings.TrimSpace(p.Description), time.Now().Unix(), p.ID); err != nil {
		return false, err
	}
	if err := replacePolicyTagLinks(tx, p.ID, uniqIDs); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func replacePolicyTagLinks(tx *sql.Tx, policyID int64, tagIDs []int64) error {
	if _, err := tx.Exec(`DELETE FROM retention_policy_tags WHERE policy_id = ?`, policyID); err != nil {
		return err
	}
	for _, tid := range tagIDs {
		if _, err := tx.Exec(`INSERT INTO retention_policy_tags (policy_id, tag_id) VALUES (?, ?)`, policyID, tid); err != nil {
			return err
		}
	}
	return nil
}

// DeleteRetentionPolicy deletes a policy and clears domain/user references atomically.
func (d *SQLDirectory) DeleteRetentionPolicy(id int64) (removed bool, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(`UPDATE domains SET default_retention_policy_id = NULL WHERE default_retention_policy_id = ?`, id); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`UPDATE users SET retention_policy_id = NULL WHERE retention_policy_id = ?`, id); err != nil {
		return false, err
	}
	res, err := tx.Exec(`DELETE FROM retention_policies WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, tx.Commit()
}

// SetDomainDefaultRetentionPolicy sets or clears a domain's default retention policy.
func (d *SQLDirectory) SetDomainDefaultRetentionPolicy(domainID int64, policyID *int64) (bool, error) {
	if policyID != nil && *policyID > 0 {
		if _, found, err := d.GetRetentionPolicy(*policyID); err != nil {
			return false, err
		} else if !found {
			return false, fmt.Errorf("directory: retention policy %d not found", *policyID)
		}
	}
	var arg any
	if policyID != nil && *policyID > 0 {
		arg = *policyID
	}
	res, err := d.db.Exec(`UPDATE domains SET default_retention_policy_id = ? WHERE id = ?`, arg, domainID)
	if err != nil {
		return false, err
	}
	return d.updateFound(res, domainExistsQuery, domainID)
}

// SetUserRetention updates a user's assigned retention policy and retention hold flag.
func (d *SQLDirectory) SetUserRetention(username string, policyID *int64, hold bool, comment string) (bool, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	comment = strings.TrimSpace(comment)
	if containsControlBreak(comment) || len(comment) > 512 {
		return false, errors.New("directory: invalid retention hold comment")
	}
	if policyID != nil && *policyID > 0 {
		if _, found, err := d.GetRetentionPolicy(*policyID); err != nil {
			return false, err
		} else if !found {
			return false, fmt.Errorf("directory: retention policy %d not found", *policyID)
		}
	}
	var arg any
	if policyID != nil && *policyID > 0 {
		arg = *policyID
	}
	res, err := d.db.Exec(
		`UPDATE users SET retention_policy_id = ?, retention_hold = ?, retention_hold_comment = ? WHERE username = ?`,
		arg, boolToInt(hold), comment, username)
	if err != nil {
		return false, err
	}
	return d.updateFound(res, userExistsQuery, username)
}

// GetUserRetentionState returns the user's explicit policy, hold state, and effective policy.
func (d *SQLDirectory) GetUserRetentionState(username string) (UserRetentionState, bool, error) {
	u, found, err := d.GetUser(username)
	if err != nil || !found {
		return UserRetentionState{}, false, err
	}
	eff, _, err := d.GetEffectiveUserRetention(u.Username)
	if err != nil {
		return UserRetentionState{}, false, err
	}
	return UserRetentionState{
		Username:        u.Username,
		PolicyID:        u.RetentionPolicyID,
		RetentionHold:   u.RetentionHold,
		HoldComment:     u.RetentionHoldComment,
		EffectivePolicy: eff,
	}, true, nil
}

// GetEffectiveUserRetention resolves a user's active MRM policy (direct user
// override takes precedence over the domain's default policy).
func (d *SQLDirectory) GetEffectiveUserRetention(user string) (*EffectiveRetentionPolicy, bool, error) {
	user = strings.ToLower(strings.TrimSpace(user))
	var userPolID, domPolID sql.NullInt64
	var hold int
	var comment string
	err := d.db.QueryRow(
		`SELECT u.retention_policy_id, d.default_retention_policy_id, u.retention_hold, u.retention_hold_comment
		   FROM users u
		   JOIN domains d ON d.id = u.domain_id
		  WHERE u.username = ?`, user).Scan(&userPolID, &domPolID, &hold, &comment)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	targetID, source := pickPolicySource(userPolID, domPolID)
	if targetID == 0 {
		return nil, true, nil
	}
	pol, found, err := d.GetRetentionPolicy(targetID)
	if err != nil || !found {
		return nil, true, err
	}
	return &EffectiveRetentionPolicy{
		Source:      source,
		Policy:      pol,
		Hold:        hold != 0,
		HoldComment: comment,
	}, true, nil
}

func pickPolicySource(userPolID, domPolID sql.NullInt64) (int64, string) {
	if userPolID.Valid && userPolID.Int64 > 0 {
		return userPolID.Int64, "user"
	}
	if domPolID.Valid && domPolID.Int64 > 0 {
		return domPolID.Int64, "domain"
	}
	return 0, ""
}

// GetMRMSettings reads the global Managed Folder Assistant settings row.
func (d *SQLDirectory) GetMRMSettings() (MRMSettings, bool, error) {
	var s MRMSettings
	var enabled, dry int
	err := d.db.QueryRow(
		`SELECT enabled, interval_minutes, batch_size, dry_run, updated_at
		   FROM mrm_settings WHERE id = 1`).
		Scan(&enabled, &s.IntervalMinutes, &s.BatchSize, &dry, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return MRMSettings{
			Enabled:         true,
			IntervalMinutes: DefaultMRMIntervalMinutes,
			BatchSize:       DefaultMRMBatchSize,
		}, false, nil
	}
	if err != nil {
		return MRMSettings{}, false, err
	}
	s.Enabled = enabled != 0
	s.DryRun = dry != 0
	return s, true, nil
}

// SetMRMSettings validates and stores the Managed Folder Assistant settings.
func (d *SQLDirectory) SetMRMSettings(s MRMSettings) error {
	if s.IntervalMinutes < MinMRMIntervalMinutes || s.IntervalMinutes > MaxMRMIntervalMinutes {
		return fmt.Errorf("directory: interval_minutes must be between %d and %d", MinMRMIntervalMinutes, MaxMRMIntervalMinutes)
	}
	if s.BatchSize < MinMRMBatchSize || s.BatchSize > MaxMRMBatchSize {
		return fmt.Errorf("directory: batch_size must be between %d and %d", MinMRMBatchSize, MaxMRMBatchSize)
	}
	_, err := d.db.Exec(
		`INSERT INTO mrm_settings (id, enabled, interval_minutes, batch_size, dry_run, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled), interval_minutes = VALUES(interval_minutes),
		   batch_size = VALUES(batch_size), dry_run = VALUES(dry_run), updated_at = VALUES(updated_at)`,
		boolToInt(s.Enabled), s.IntervalMinutes, s.BatchSize, boolToInt(s.DryRun), time.Now().Unix())
	return err
}

// CreateMRMRun records the start of one Managed Folder Assistant pass.
func (d *SQLDirectory) CreateMRMRun(run MRMRun) (int64, error) {
	now := run.StartedAt
	if now <= 0 {
		now = time.Now().Unix()
	}
	res, err := d.db.Exec(
		`INSERT INTO mrm_runs (node_id, trigger_type, triggered_by, dry_run, status, started_at)
		 VALUES (?, ?, ?, ?, 'running', ?)`,
		run.NodeID, run.TriggerType, run.TriggeredBy, boolToInt(run.DryRun), now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FinishMRMRun finalizes a recorded MRM run with its execution counters.
func (d *SQLDirectory) FinishMRMRun(run MRMRun) error {
	finished := run.FinishedAt
	if finished <= 0 {
		finished = time.Now().Unix()
	}
	lastErr := run.LastError
	if len(lastErr) > 512 {
		lastErr = lastErr[:512]
	}
	_, err := d.db.Exec(
		`UPDATE mrm_runs
		    SET status = ?, mailboxes_scanned = ?, items_evaluated = ?, items_archived = ?,
		        items_moved_deleted = ?, items_soft_deleted = ?, items_purged = ?,
		        items_held_skipped = ?, error_count = ?, last_error = ?, finished_at = ?
		  WHERE id = ?`,
		run.Status, run.MailboxesScanned, run.ItemsEvaluated, run.ItemsArchived,
		run.ItemsMovedDeleted, run.ItemsSoftDeleted, run.ItemsPurged,
		run.ItemsHeldSkipped, run.ErrorCount, lastErr, finished, run.ID)
	return err
}

// ListMRMRuns returns recent MRM run history records newest-first.
func (d *SQLDirectory) ListMRMRuns(limit int) (out []MRMRun, err error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.db.Query(
		`SELECT id, node_id, trigger_type, triggered_by, dry_run, status,
		        mailboxes_scanned, items_evaluated, items_archived, items_moved_deleted,
		        items_soft_deleted, items_purged, items_held_skipped, error_count,
		        last_error, started_at, finished_at
		   FROM mrm_runs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		r, scanErr := scanMRMRun(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func scanMRMRun(s rowScanner) (MRMRun, error) {
	var r MRMRun
	var dry int
	err := s.Scan(
		&r.ID, &r.NodeID, &r.TriggerType, &r.TriggeredBy, &dry, &r.Status,
		&r.MailboxesScanned, &r.ItemsEvaluated, &r.ItemsArchived, &r.ItemsMovedDeleted,
		&r.ItemsSoftDeleted, &r.ItemsPurged, &r.ItemsHeldSkipped, &r.ErrorCount,
		&r.LastError, &r.StartedAt, &r.FinishedAt,
	)
	if err != nil {
		return MRMRun{}, err
	}
	r.DryRun = dry != 0
	return r, nil
}

// ListMRMTargetMailboxesForHomeserver lists all user mailboxes assigned to nodeID
// that have an effective retention policy (either user-level or domain default).
func (d *SQLDirectory) ListMRMTargetMailboxesForHomeserver(nodeID int) (out []MRMTargetMailbox, err error) {
	rows, err := d.db.Query(
		`SELECT u.username, u.maildir, u.archive_enabled, u.archive_maildir,
		        u.archive_quota_kb, COALESCE(u.retention_policy_id, d.default_retention_policy_id, 0) AS eff_policy,
		        u.retention_hold, u.retention_hold_comment
		   FROM users u
		   JOIN domains d ON d.id = u.domain_id
		  WHERE u.homeserver = ?
		    AND u.maildir <> ''
		    AND u.display_type = ?
		    AND d.domain_status = 0
		    AND (u.address_status & ?) IN (?, ?)
		    AND COALESCE(u.retention_policy_id, d.default_retention_policy_id, 0) > 0
		  ORDER BY u.id ASC`,
		nodeID, dtMailuser, afUserMask, afUserNormal, afUserSharedMbox)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var m MRMTargetMailbox
		var archEnabled, hold int
		if scanErr := rows.Scan(&m.Username, &m.Maildir, &archEnabled, &m.ArchiveMaildir,
			&m.ArchiveQuotaKB, &m.RetentionPolicyID, &hold, &m.HoldComment); scanErr != nil {
			return nil, scanErr
		}
		m.ArchiveEnabled = archEnabled != 0
		m.RetentionHold = hold != 0
		out = append(out, m)
	}
	return out, rows.Err()
}
