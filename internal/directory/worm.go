package directory

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// WORMTargetKindS3 writes immutable objects using AWS S3 Object Lock.
	WORMTargetKindS3 = "s3"
	// WORMTargetKindLocal writes immutable read-only 0400 files on local storage.
	WORMTargetKindLocal = "local_worm"

	// WORMLockModeCompliance prevents deletion or shortening by any principal including root.
	WORMLockModeCompliance = "COMPLIANCE"
	// WORMLockModeGovernance protects objects unless a privileged bypass header is supplied.
	WORMLockModeGovernance = "GOVERNANCE"

	// WORMTSAModeExternal requests RFC 3161 tokens from an external HTTP TSA endpoint.
	WORMTSAModeExternal = "external"
	// WORMTSAModeSelfSigned signs RFC 3161/5816 tokens with a local ECDSA P-256 TSA key.
	WORMTSAModeSelfSigned = "self_signed"
	// WORMTSAModeNone disables RFC 3161 timestamping (Object Lock and SHA-256 chain still apply).
	WORMTSAModeNone = "none"

	// WORMSourceJournaling archives MTA compliance journal messages.
	WORMSourceJournaling = "journaling"
	// WORMSourceArchive archives Online Archive moves from MRM and Webmail.
	WORMSourceArchive = "archive"
	// WORMSourceBoth archives both journaling and Online Archive traffic.
	WORMSourceBoth = "both"

	// WORMQueuePending waits to be picked up by the asynchronous WORM sealer.
	WORMQueuePending = "pending"
	// WORMQueueProcessing indicates an active sealer worker lease.
	WORMQueueProcessing = "processing"
	// WORMQueueSealed indicates the item was written to WORM storage and recorded in worm_records.
	WORMQueueSealed = "sealed"
	// WORMQueueDeadLetter indicates max_attempts was exhausted without sealing.
	WORMQueueDeadLetter = "dead_letter"

	// WORMDefaultRetentionDays is 7 years (~2555 days) for SEC 17a-4 baseline retention.
	WORMDefaultRetentionDays = 2555
	// WORMGenesisPrevHash anchors the first record in each target's SHA-256 hash chain.
	WORMGenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"
	// ErrWORMLockedRecordsExist is returned when deleting a target with active COMPLIANCE or legal-hold records.
	ErrWORMLockedRecordsExist = "directory: worm target has active legal hold or COMPLIANCE retention records"
	// ErrWORMRetentionShorten is returned when attempting to shorten an immutable retention date.
	ErrWORMRetentionShorten = "directory: retain_until cannot be shortened"
)

// WORMTarget configures one immutable storage target and its RFC 3161 TSA settings.
type WORMTarget struct {
	ID                   int64  `json:"id"`
	Name                 string `json:"name"`
	Kind                 string `json:"kind"`
	Enabled              bool   `json:"enabled"`
	S3Endpoint           string `json:"s3_endpoint"`
	S3Region             string `json:"s3_region"`
	S3Bucket             string `json:"s3_bucket"`
	S3Prefix             string `json:"s3_prefix"`
	S3AccessKey          string `json:"-"`
	S3AccessKeySet       bool   `json:"s3_access_key_set"`
	S3SecretKey          string `json:"-"`
	S3SecretKeySet       bool   `json:"s3_secret_key_set"`
	S3PathStyle          bool   `json:"s3_path_style"`
	S3SSE                string `json:"s3_sse"`
	S3KMSKeyID           string `json:"s3_kms_key_id"`
	LocalPath            string `json:"local_path"`
	AllowInternal        bool   `json:"allow_internal"`
	LockMode             string `json:"lock_mode"`
	DefaultRetentionDays int    `json:"default_retention_days"`
	TSAMode              string `json:"tsa_mode"`
	TSAURL               string `json:"tsa_url"`
	TSAPolicyOID         string `json:"tsa_policy_oid"`
	TSAAuthHeader        string `json:"-"`
	TSAAuthHeaderSet     bool   `json:"tsa_auth_header_set"`
	TSACAPEM             string `json:"tsa_ca_pem"`
	SelfTSACertPEM       string `json:"self_tsa_cert_pem"`
	SelfTSAKeyPEM        string `json:"-"`
	SelfTSAKeySet        bool   `json:"self_tsa_key_set"`
	LastTestOK           bool   `json:"last_test_ok"`
	LastTestError        string `json:"last_test_error"`
	LastTestedAt         int64  `json:"last_tested_at"`
	CreatedBy            string `json:"created_by"`
	CreatedAt            int64  `json:"created_at"`
	UpdatedAt            int64  `json:"updated_at"`

	ClearS3AccessKey   bool `json:"-"`
	ClearS3SecretKey   bool `json:"-"`
	ClearTSAAuthHeader bool `json:"-"`
}

// WORMPolicy selects which journaling or Online Archive traffic is sealed to a WORMTarget.
type WORMPolicy struct {
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	ScopeType       string `json:"scope_type"`
	ScopeID         int64  `json:"scope_id"`
	TargetID        int64  `json:"target_id"`
	Enabled         bool   `json:"enabled"`
	SourceType      string `json:"source_type"`
	JournalScope    string `json:"journal_scope"`
	RecipientFilter string `json:"recipient_filter"`
	LockMode        string `json:"lock_mode"`
	RetentionDays   int    `json:"retention_days"`
	AutoLegalHold   bool   `json:"auto_legal_hold"`
	CreatedBy       string `json:"created_by"`
	CreatedAt       int64  `json:"created_at"`
	UpdatedAt       int64  `json:"updated_at"`
}

// WORMQueueItem represents one durable outbox entry waiting to be sealed to WORM storage.
type WORMQueueItem struct {
	ID            int64    `json:"id"`
	PolicyID      int64    `json:"policy_id"`
	TargetID      int64    `json:"target_id"`
	SourceType    string   `json:"source_type"`
	ScopeType     string   `json:"scope_type"`
	ScopeID       int64    `json:"scope_id"`
	DomainID      int64    `json:"domain_id"`
	OrgID         int64    `json:"org_id"`
	Sender        string   `json:"sender"`
	Recipients    []string `json:"recipients"`
	Subject       string   `json:"subject"`
	MessageID     string   `json:"message_id"`
	SHA256        string   `json:"sha256"`
	SizeBytes     int64    `json:"size_bytes"`
	RawEML        []byte   `json:"-"`
	LegalHold     bool     `json:"legal_hold"`
	Status        string   `json:"status"`
	Attempts      int      `json:"attempts"`
	MaxAttempts   int      `json:"max_attempts"`
	NextAttemptAt int64    `json:"next_attempt_at"`
	LastError     string   `json:"last_error"`
	CreatedAt     int64    `json:"created_at"`
	UpdatedAt     int64    `json:"updated_at"`
}

// WORMRecord stores immutable ledger metadata, RFC 3161 token bytes, and chain hashes.
type WORMRecord struct {
	ID           int64    `json:"id"`
	PolicyID     int64    `json:"policy_id"`
	TargetID     int64    `json:"target_id"`
	SourceType   string   `json:"source_type"`
	ScopeType    string   `json:"scope_type"`
	ScopeID      int64    `json:"scope_id"`
	DomainID     int64    `json:"domain_id"`
	OrgID        int64    `json:"org_id"`
	Sender       string   `json:"sender"`
	Recipients   []string `json:"recipients"`
	Subject      string   `json:"subject"`
	MessageID    string   `json:"message_id"`
	SHA256       string   `json:"sha256"`
	SizeBytes    int64    `json:"size_bytes"`
	ObjectKey    string   `json:"object_key"`
	ManifestKey  string   `json:"manifest_key"`
	TSRKey       string   `json:"tsr_key"`
	VersionID    string   `json:"version_id"`
	LockMode     string   `json:"lock_mode"`
	RetainUntil  int64    `json:"retain_until"`
	LegalHold    bool     `json:"legal_hold"`
	TSAMode      string   `json:"tsa_mode"`
	TSAURL       string   `json:"tsa_url"`
	TSASerial    string   `json:"tsa_serial"`
	TSAGenTime   int64    `json:"tsa_gen_time"`
	TSAPolicyOID string   `json:"tsa_policy_oid"`
	TSRDER       []byte   `json:"-"`
	PrevHash     string   `json:"prev_hash"`
	EntryHash    string   `json:"entry_hash"`
	VerifiedAt   int64    `json:"verified_at"`
	VerifyOK     bool     `json:"verify_ok"`
	VerifyError  string   `json:"verify_error"`
	SealedAt     int64    `json:"sealed_at"`
}

// WORMRecordFilter narrows ledger queries by target, scope, source, message, or hold state.
type WORMRecordFilter struct {
	TargetID   int64
	SourceType string
	MessageID  string
	SHA256     string
	LegalHold  *bool
	Limit      int
	Offset     int
}

// WORMChainCheck summarizes SHA-256 hash-chain verification across one target's ledger.
type WORMChainCheck struct {
	TargetID    int64  `json:"target_id"`
	OK          bool   `json:"ok"`
	Count       int    `json:"count"`
	BrokenAtID  int64  `json:"broken_at_id,omitempty"`
	ErrorDetail string `json:"error_detail,omitempty"`
}

// NormalizeWORMTarget applies defaults and trims whitespace on target fields.
func NormalizeWORMTarget(in WORMTarget) WORMTarget {
	in.Name = strings.TrimSpace(in.Name)
	in.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	if in.Kind == "" {
		in.Kind = WORMTargetKindS3
	}
	in.S3Endpoint = strings.TrimRight(strings.TrimSpace(in.S3Endpoint), "/")
	in.S3Region = strings.TrimSpace(in.S3Region)
	if in.S3Region == "" {
		in.S3Region = "us-east-1"
	}
	in.S3Bucket = strings.TrimSpace(in.S3Bucket)
	in.S3Prefix = strings.Trim(strings.TrimSpace(in.S3Prefix), "/")
	in.S3SSE = strings.TrimSpace(in.S3SSE)
	in.S3KMSKeyID = strings.TrimSpace(in.S3KMSKeyID)
	in.LocalPath = strings.TrimSpace(in.LocalPath)
	in.LockMode = strings.ToUpper(strings.TrimSpace(in.LockMode))
	if in.LockMode == "" {
		in.LockMode = WORMLockModeCompliance
	}
	if in.DefaultRetentionDays == 0 {
		in.DefaultRetentionDays = WORMDefaultRetentionDays
	}
	in.TSAMode = strings.ToLower(strings.TrimSpace(in.TSAMode))
	if in.TSAMode == "" {
		in.TSAMode = WORMTSAModeExternal
	}
	in.TSAURL = strings.TrimSpace(in.TSAURL)
	in.TSAPolicyOID = strings.TrimSpace(in.TSAPolicyOID)
	return in
}

// ValidateWORMTarget checks storage kind, retention window, lock mode, and TSA fields.
func ValidateWORMTarget(in WORMTarget) error {
	if in.Name == "" || len([]rune(in.Name)) > 128 {
		return errors.New("directory: worm target name must be 1..128 characters")
	}
	if in.LockMode != WORMLockModeCompliance && in.LockMode != WORMLockModeGovernance {
		return errors.New("directory: lock_mode must be COMPLIANCE or GOVERNANCE")
	}
	if in.DefaultRetentionDays < 1 || in.DefaultRetentionDays > 36500 {
		return errors.New("directory: default_retention_days must be 1..36500")
	}
	if err := validateWORMTargetStorage(in); err != nil {
		return err
	}
	return validateWORMTargetTSA(in)
}

func validateWORMTargetStorage(in WORMTarget) error {
	switch in.Kind {
	case WORMTargetKindS3:
		return validateWORMS3Target(in)
	case WORMTargetKindLocal:
		return validateWORMLocalTarget(in)
	default:
		return errors.New("directory: kind must be s3 or local_worm")
	}
}

func validateWORMS3Target(in WORMTarget) error {
	u, err := url.Parse(in.S3Endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("directory: valid s3_endpoint URL is required")
	}
	if in.S3Bucket == "" {
		return errors.New("directory: s3_bucket is required")
	}
	return nil
}

func validateWORMLocalTarget(in WORMTarget) error {
	if in.LocalPath == "" || !strings.HasPrefix(in.LocalPath, "/") || strings.Contains(in.LocalPath, "..") {
		return errors.New("directory: local_path must be an absolute path without '..'")
	}
	return nil
}

func validateWORMTargetTSA(in WORMTarget) error {
	switch in.TSAMode {
	case WORMTSAModeNone, WORMTSAModeSelfSigned:
		return nil
	case WORMTSAModeExternal:
		u, err := url.Parse(in.TSAURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("directory: valid tsa_url is required for external tsa_mode")
		}
		return nil
	default:
		return errors.New("directory: tsa_mode must be external, self_signed, or none")
	}
}

// NormalizeWORMPolicy trims strings and fills default scope, source, lock mode, and retention.
func NormalizeWORMPolicy(in WORMPolicy) WORMPolicy {
	in.Name = strings.TrimSpace(in.Name)
	in.ScopeType = strings.ToLower(strings.TrimSpace(in.ScopeType))
	if in.ScopeType == "" {
		in.ScopeType = RuleScopeGlobal
	}
	in.SourceType = strings.ToLower(strings.TrimSpace(in.SourceType))
	if in.SourceType == "" {
		in.SourceType = WORMSourceBoth
	}
	in.JournalScope = strings.ToLower(strings.TrimSpace(in.JournalScope))
	if in.JournalScope == "" {
		in.JournalScope = JournalScopeAll
	}
	in.RecipientFilter = strings.ToLower(strings.TrimSpace(in.RecipientFilter))
	in.LockMode = strings.ToUpper(strings.TrimSpace(in.LockMode))
	if in.LockMode == "" {
		in.LockMode = WORMLockModeCompliance
	}
	if in.RetentionDays == 0 {
		in.RetentionDays = WORMDefaultRetentionDays
	}
	return in
}

// ValidateWORMPolicy validates policy fields, scope pairing, and retention bounds.
func ValidateWORMPolicy(in WORMPolicy) error {
	if in.Name == "" || len([]rune(in.Name)) > 128 {
		return errors.New("directory: worm policy name must be 1..128 characters")
	}
	if in.TargetID <= 0 {
		return errors.New("directory: target_id is required")
	}
	if err := validateRuleScope(in.ScopeType, in.ScopeID); err != nil {
		return err
	}
	if in.SourceType != WORMSourceJournaling && in.SourceType != WORMSourceArchive && in.SourceType != WORMSourceBoth {
		return errors.New("directory: source_type must be journaling, archive, or both")
	}
	return validateWORMPolicyMode(in)
}

func validateWORMPolicyMode(in WORMPolicy) error {
	if err := validateJournalScope(in.JournalScope); err != nil {
		return err
	}
	if in.RecipientFilter != "" {
		if err := ValidateAccessPattern(in.RecipientFilter); err != nil {
			return err
		}
	}
	if in.LockMode != WORMLockModeCompliance && in.LockMode != WORMLockModeGovernance {
		return errors.New("directory: lock_mode must be COMPLIANCE or GOVERNANCE")
	}
	if in.RetentionDays < 1 || in.RetentionDays > 36500 {
		return errors.New("directory: retention_days must be 1..36500")
	}
	return nil
}

const wormTargetCols = `id, name, kind, enabled,
	s3_endpoint, s3_region, s3_bucket, s3_prefix, s3_access_key_enc, s3_secret_key_enc,
	s3_path_style, s3_sse, s3_kms_key_id, local_path, allow_internal, lock_mode,
	default_retention_days, tsa_mode, tsa_url, tsa_policy_oid, tsa_auth_header_enc,
	tsa_ca_pem, self_tsa_cert_pem, self_tsa_key_enc,
	last_test_ok, last_test_error, last_tested_at, created_by, created_at, updated_at`

// CreateWORMTarget wraps secrets and stores one WORM destination target.
func (d *SQLDirectory) CreateWORMTarget(in WORMTarget) (WORMTarget, error) {
	in = NormalizeWORMTarget(in)
	if err := ValidateWORMTarget(in); err != nil {
		return WORMTarget{}, err
	}
	sec, err := d.wrapWORMTargetSecrets(in)
	if err != nil {
		return WORMTarget{}, err
	}
	now := time.Now().UTC().Unix()
	res, err := d.db.Exec(
		`INSERT INTO worm_targets
		 (name, kind, enabled, s3_endpoint, s3_region, s3_bucket, s3_prefix,
		  s3_access_key_enc, s3_secret_key_enc, s3_path_style, s3_sse, s3_kms_key_id,
		  local_path, allow_internal, lock_mode, default_retention_days,
		  tsa_mode, tsa_url, tsa_policy_oid, tsa_auth_header_enc, tsa_ca_pem,
		  self_tsa_cert_pem, self_tsa_key_enc, last_test_ok, last_test_error, last_tested_at,
		  created_by, created_at, updated_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,'',0,?,?,?)`,
		in.Name, in.Kind, boolToInt(in.Enabled), in.S3Endpoint, in.S3Region, in.S3Bucket, in.S3Prefix,
		sec.s3Access, sec.s3Secret, boolToInt(in.S3PathStyle), in.S3SSE, in.S3KMSKeyID,
		in.LocalPath, boolToInt(in.AllowInternal), in.LockMode, in.DefaultRetentionDays,
		in.TSAMode, in.TSAURL, in.TSAPolicyOID, sec.tsaAuth, in.TSACAPEM,
		in.SelfTSACertPEM, sec.selfKey, capString(in.CreatedBy, 320), now, now,
	)
	if err != nil {
		return WORMTarget{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return WORMTarget{}, err
	}
	in.ID = id
	in.CreatedAt = now
	in.UpdatedAt = now
	setWORMTargetSecretFlags(&in)
	return in, nil
}

type wrappedWORMSecrets struct {
	s3Access string
	s3Secret string
	tsaAuth  string
	selfKey  string
}

func (d *SQLDirectory) wrapWORMTargetSecrets(in WORMTarget) (wrappedWORMSecrets, error) {
	a, err := d.wrapKey(wrapWORMS3AccessKey, in.S3AccessKey)
	if err != nil {
		return wrappedWORMSecrets{}, err
	}
	s, err := d.wrapKey(wrapWORMS3SecretKey, in.S3SecretKey)
	if err != nil {
		return wrappedWORMSecrets{}, err
	}
	t, err := d.wrapKey(wrapWORMTSAAuth, in.TSAAuthHeader)
	if err != nil {
		return wrappedWORMSecrets{}, err
	}
	k, err := d.wrapKey(wrapWORMSelfTSAKey, in.SelfTSAKeyPEM)
	if err != nil {
		return wrappedWORMSecrets{}, err
	}
	return wrappedWORMSecrets{s3Access: a, s3Secret: s, tsaAuth: t, selfKey: k}, nil
}

func setWORMTargetSecretFlags(t *WORMTarget) {
	t.S3AccessKeySet = t.S3AccessKey != ""
	t.S3SecretKeySet = t.S3SecretKey != ""
	t.TSAAuthHeaderSet = t.TSAAuthHeader != ""
	t.SelfTSAKeySet = t.SelfTSAKeyPEM != ""
}

// UpdateWORMTarget updates a target while preserving omitted secret fields unless explicitly cleared.
func (d *SQLDirectory) UpdateWORMTarget(in WORMTarget) (WORMTarget, bool, error) {
	cur, found, err := d.GetWORMTarget(in.ID)
	if err != nil || !found {
		return WORMTarget{}, false, err
	}
	in = mergeWORMTargetSecrets(in, cur)
	in = NormalizeWORMTarget(in)
	if err := ValidateWORMTarget(in); err != nil {
		return WORMTarget{}, true, err
	}
	sec, err := d.wrapWORMTargetSecrets(in)
	if err != nil {
		return WORMTarget{}, true, err
	}
	now := time.Now().UTC().Unix()
	if _, err := d.db.Exec(
		`UPDATE worm_targets
		    SET name=?, kind=?, enabled=?, s3_endpoint=?, s3_region=?, s3_bucket=?, s3_prefix=?,
		        s3_access_key_enc=?, s3_secret_key_enc=?, s3_path_style=?, s3_sse=?, s3_kms_key_id=?,
		        local_path=?, allow_internal=?, lock_mode=?, default_retention_days=?,
		        tsa_mode=?, tsa_url=?, tsa_policy_oid=?, tsa_auth_header_enc=?, tsa_ca_pem=?, updated_at=?
		  WHERE id=?`,
		in.Name, in.Kind, boolToInt(in.Enabled), in.S3Endpoint, in.S3Region, in.S3Bucket, in.S3Prefix,
		sec.s3Access, sec.s3Secret, boolToInt(in.S3PathStyle), in.S3SSE, in.S3KMSKeyID,
		in.LocalPath, boolToInt(in.AllowInternal), in.LockMode, in.DefaultRetentionDays,
		in.TSAMode, in.TSAURL, in.TSAPolicyOID, sec.tsaAuth, in.TSACAPEM, now, in.ID,
	); err != nil {
		return WORMTarget{}, true, err
	}
	in.SelfTSACertPEM = cur.SelfTSACertPEM
	in.SelfTSAKeyPEM = cur.SelfTSAKeyPEM
	in.CreatedBy = cur.CreatedBy
	in.CreatedAt = cur.CreatedAt
	in.UpdatedAt = now
	setWORMTargetSecretFlags(&in)
	return in, true, nil
}

func mergeWORMTargetSecrets(in, cur WORMTarget) WORMTarget {
	if in.S3AccessKey == "" && !in.ClearS3AccessKey {
		in.S3AccessKey = cur.S3AccessKey
	}
	if in.S3SecretKey == "" && !in.ClearS3SecretKey {
		in.S3SecretKey = cur.S3SecretKey
	}
	if in.TSAAuthHeader == "" && !in.ClearTSAAuthHeader {
		in.TSAAuthHeader = cur.TSAAuthHeader
	}
	if in.SelfTSACertPEM == "" {
		in.SelfTSACertPEM = cur.SelfTSACertPEM
	}
	if in.SelfTSAKeyPEM == "" {
		in.SelfTSAKeyPEM = cur.SelfTSAKeyPEM
	}
	return in
}

// SaveWORMSelfTSAMaterial persists generated self-signed TSA cert and wrapped private key.
func (d *SQLDirectory) SaveWORMSelfTSAMaterial(targetID int64, certPEM, keyPEM string) error {
	wrapped, err := d.wrapKey(wrapWORMSelfTSAKey, keyPEM)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(
		`UPDATE worm_targets SET self_tsa_cert_pem=?, self_tsa_key_enc=?, updated_at=? WHERE id=?`,
		certPEM, wrapped, time.Now().UTC().Unix(), targetID,
	)
	return err
}

// RecordWORMTargetTest updates connectivity test state for one target.
func (d *SQLDirectory) RecordWORMTargetTest(targetID int64, ok bool, errText string, testedAt int64) error {
	_, err := d.db.Exec(
		`UPDATE worm_targets SET last_test_ok=?, last_test_error=?, last_tested_at=?, updated_at=? WHERE id=?`,
		boolToInt(ok), capString(errText, 512), testedAt, testedAt, targetID,
	)
	return err
}

// GetWORMTarget loads and unwraps secrets for one WORM target.
func (d *SQLDirectory) GetWORMTarget(id int64) (WORMTarget, bool, error) {
	row := d.db.QueryRow(`SELECT `+wormTargetCols+` FROM worm_targets WHERE id = ?`, id)
	t, err := d.scanWORMTarget(row)
	if errors.Is(err, sql.ErrNoRows) {
		return WORMTarget{}, false, nil
	}
	if err != nil {
		return WORMTarget{}, false, err
	}
	return t, true, nil
}

// ListWORMTargets lists all configured WORM targets ordered by id.
func (d *SQLDirectory) ListWORMTargets() (out []WORMTarget, err error) {
	rows, err := d.db.Query(`SELECT ` + wormTargetCols + ` FROM worm_targets ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]WORMTarget, 0)
	for rows.Next() {
		t, sErr := d.scanWORMTarget(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) scanWORMTarget(s rowScanner) (WORMTarget, error) {
	var t WORMTarget
	var enabled, pathStyle, allowInt, lastOK int
	var aEnc, sEnc, tEnc, kEnc string
	if err := s.Scan(
		&t.ID, &t.Name, &t.Kind, &enabled,
		&t.S3Endpoint, &t.S3Region, &t.S3Bucket, &t.S3Prefix, &aEnc, &sEnc,
		&pathStyle, &t.S3SSE, &t.S3KMSKeyID, &t.LocalPath, &allowInt, &t.LockMode,
		&t.DefaultRetentionDays, &t.TSAMode, &t.TSAURL, &t.TSAPolicyOID, &tEnc,
		&t.TSACAPEM, &t.SelfTSACertPEM, &kEnc,
		&lastOK, &t.LastTestError, &t.LastTestedAt, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt,
	); err != nil {
		return WORMTarget{}, err
	}
	t.Enabled = enabled != 0
	t.S3PathStyle = pathStyle != 0
	t.AllowInternal = allowInt != 0
	t.LastTestOK = lastOK != 0
	if err := d.unwrapWORMTargetSecrets(&t, aEnc, sEnc, tEnc, kEnc); err != nil {
		return WORMTarget{}, err
	}
	setWORMTargetSecretFlags(&t)
	return t, nil
}

func (d *SQLDirectory) unwrapWORMTargetSecrets(t *WORMTarget, aEnc, sEnc, tEnc, kEnc string) error {
	a, err := d.unwrapKey(wrapWORMS3AccessKey, aEnc)
	if err != nil {
		return err
	}
	s, err := d.unwrapKey(wrapWORMS3SecretKey, sEnc)
	if err != nil {
		return err
	}
	auth, err := d.unwrapKey(wrapWORMTSAAuth, tEnc)
	if err != nil {
		return err
	}
	key, err := d.unwrapKey(wrapWORMSelfTSAKey, kEnc)
	if err != nil {
		return err
	}
	t.S3AccessKey = a.plain
	t.S3SecretKey = s.plain
	t.TSAAuthHeader = auth.plain
	t.SelfTSAKeyPEM = key.plain
	return nil
}

// DeleteWORMTarget deletes a target only when no active legal hold or COMPLIANCE retention record exists.
func (d *SQLDirectory) DeleteWORMTarget(id int64) (bool, error) {
	now := time.Now().UTC().Unix()
	var locked int
	if err := d.db.QueryRow(
		`SELECT COUNT(*) FROM worm_records WHERE target_id = ? AND (legal_hold = 1 OR (lock_mode = ? AND retain_until > ?))`,
		id, WORMLockModeCompliance, now,
	).Scan(&locked); err != nil {
		return false, err
	}
	if locked > 0 {
		return true, errors.New(ErrWORMLockedRecordsExist)
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	deleted, err := execDeleteWORMTargetTx(tx, id)
	if err != nil {
		return false, errors.Join(err, tx.Rollback())
	}
	return deleted, tx.Commit()
}

func execDeleteWORMTargetTx(tx *sql.Tx, id int64) (bool, error) {
	for _, stmt := range []string{
		`DELETE FROM worm_records WHERE target_id = ?`,
		`DELETE FROM worm_queue WHERE target_id = ?`,
		`DELETE FROM worm_policies WHERE target_id = ?`,
	} {
		if _, err := tx.Exec(stmt, id); err != nil {
			return false, err
		}
	}
	res, err := tx.Exec(`DELETE FROM worm_targets WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// CreateWORMPolicy creates a WORM archiving policy linked to an existing target.
func (d *SQLDirectory) CreateWORMPolicy(in WORMPolicy) (WORMPolicy, error) {
	in = NormalizeWORMPolicy(in)
	if err := ValidateWORMPolicy(in); err != nil {
		return WORMPolicy{}, err
	}
	if err := d.ensureRuleScopeExists(in.ScopeType, in.ScopeID); err != nil {
		return WORMPolicy{}, err
	}
	now := time.Now().UTC().Unix()
	res, err := d.db.Exec(
		`INSERT INTO worm_policies
		 (name, scope_type, scope_id, target_id, enabled, source_type, journal_scope,
		  recipient_filter, lock_mode, retention_days, auto_legal_hold, created_by, created_at, updated_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		in.Name, in.ScopeType, in.ScopeID, in.TargetID, boolToInt(in.Enabled),
		in.SourceType, in.JournalScope, in.RecipientFilter, in.LockMode,
		in.RetentionDays, boolToInt(in.AutoLegalHold), capString(in.CreatedBy, 320), now, now,
	)
	if err != nil {
		return WORMPolicy{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return WORMPolicy{}, err
	}
	in.ID = id
	in.CreatedAt = now
	in.UpdatedAt = now
	return in, nil
}

// UpdateWORMPolicy modifies an existing WORM policy.
func (d *SQLDirectory) UpdateWORMPolicy(in WORMPolicy) (WORMPolicy, bool, error) {
	cur, found, err := d.GetWORMPolicy(in.ID)
	if err != nil || !found {
		return WORMPolicy{}, false, err
	}
	in = NormalizeWORMPolicy(in)
	if err := ValidateWORMPolicy(in); err != nil {
		return WORMPolicy{}, true, err
	}
	if err := d.ensureRuleScopeExists(in.ScopeType, in.ScopeID); err != nil {
		return WORMPolicy{}, true, err
	}
	now := time.Now().UTC().Unix()
	if _, err := d.db.Exec(
		`UPDATE worm_policies
		    SET name=?, scope_type=?, scope_id=?, target_id=?, enabled=?, source_type=?,
		        journal_scope=?, recipient_filter=?, lock_mode=?, retention_days=?,
		        auto_legal_hold=?, updated_at=?
		  WHERE id=?`,
		in.Name, in.ScopeType, in.ScopeID, in.TargetID, boolToInt(in.Enabled),
		in.SourceType, in.JournalScope, in.RecipientFilter, in.LockMode,
		in.RetentionDays, boolToInt(in.AutoLegalHold), now, in.ID,
	); err != nil {
		return WORMPolicy{}, true, err
	}
	in.CreatedBy = cur.CreatedBy
	in.CreatedAt = cur.CreatedAt
	in.UpdatedAt = now
	return in, true, nil
}

// DeleteWORMPolicy removes one WORM policy without affecting already-sealed records.
func (d *SQLDirectory) DeleteWORMPolicy(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM worm_policies WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// GetWORMPolicy fetches one WORM policy by ID.
func (d *SQLDirectory) GetWORMPolicy(id int64) (WORMPolicy, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, name, scope_type, scope_id, target_id, enabled, source_type,
		        journal_scope, recipient_filter, lock_mode, retention_days, auto_legal_hold,
		        created_by, created_at, updated_at
		   FROM worm_policies WHERE id = ?`, id,
	)
	p, err := scanWORMPolicy(row)
	if errors.Is(err, sql.ErrNoRows) {
		return WORMPolicy{}, false, nil
	}
	if err != nil {
		return WORMPolicy{}, false, err
	}
	return p, true, nil
}

// ListWORMPolicies returns all WORM policies ordered by scope specificity then ID.
func (d *SQLDirectory) ListWORMPolicies() (out []WORMPolicy, err error) {
	return d.queryWORMPolicies(``)
}

// ListActiveWORMPolicies returns enabled WORM policies for traffic matching.
func (d *SQLDirectory) ListActiveWORMPolicies() (out []WORMPolicy, err error) {
	return d.queryWORMPolicies(`WHERE enabled = 1`)
}

func (d *SQLDirectory) queryWORMPolicies(where string) (out []WORMPolicy, err error) {
	rows, err := d.db.Query(
		// #nosec G202 -- static SQL clause assembly; values are parameterized
		`SELECT id, name, scope_type, scope_id, target_id, enabled, source_type,
		        journal_scope, recipient_filter, lock_mode, retention_days, auto_legal_hold,
		        created_by, created_at, updated_at
		   FROM worm_policies ` + where + ` ORDER BY id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]WORMPolicy, 0)
	for rows.Next() {
		p, sErr := scanWORMPolicy(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func scanWORMPolicy(s rowScanner) (WORMPolicy, error) {
	var p WORMPolicy
	var enabled, autoHold int
	if err := s.Scan(
		&p.ID, &p.Name, &p.ScopeType, &p.ScopeID, &p.TargetID, &enabled,
		&p.SourceType, &p.JournalScope, &p.RecipientFilter, &p.LockMode,
		&p.RetentionDays, &autoHold, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt,
	); err != nil {
		return WORMPolicy{}, err
	}
	p.Enabled = enabled != 0
	p.AutoLegalHold = autoHold != 0
	return p, nil
}

// EnqueueWORMItem durably queues raw .eml bytes for asynchronous WORM sealing.
func (d *SQLDirectory) EnqueueWORMItem(in WORMQueueItem) (int64, error) {
	if in.TargetID <= 0 || len(in.RawEML) == 0 {
		return 0, errors.New("directory: target_id and raw_eml are required")
	}
	sum := sha256.Sum256(in.RawEML)
	shaHex := hex.EncodeToString(sum[:])
	rcptBytes, err := json.Marshal(normalizeRecipientSlice(in.Recipients))
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC().Unix()
	maxAttempts := in.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 10
	}
	res, err := d.db.Exec(
		`INSERT INTO worm_queue
		 (policy_id, target_id, source_type, scope_type, scope_id, domain_id, org_id,
		  sender, recipients_json, subject, message_id, sha256, size_bytes, raw_eml,
		  legal_hold, status, attempts, max_attempts, next_attempt_at, last_error, created_at, updated_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'pending',0,?,?, '', ?,?)`,
		in.PolicyID, in.TargetID, defaultString(in.SourceType, WORMSourceJournaling),
		defaultString(in.ScopeType, RuleScopeGlobal), in.ScopeID, in.DomainID, in.OrgID,
		capString(strings.ToLower(strings.TrimSpace(in.Sender)), 320), string(rcptBytes),
		capString(in.Subject, 255), capString(in.MessageID, 255), shaHex, len(in.RawEML),
		in.RawEML, boolToInt(in.LegalHold), maxAttempts, now, now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func defaultString(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return strings.TrimSpace(val)
}

// ClaimDueWORMQueueItems fetches pending queue rows ready for sealing and marks them processing.
func (d *SQLDirectory) ClaimDueWORMQueueItems(nowUnix int64, limit int) (out []WORMQueueItem, err error) {
	if limit <= 0 || limit > 200 {
		limit = 25
	}
	rows, err := d.db.Query(
		`SELECT id, policy_id, target_id, source_type, scope_type, scope_id, domain_id, org_id,
		        sender, recipients_json, subject, message_id, sha256, size_bytes, raw_eml,
		        legal_hold, status, attempts, max_attempts, next_attempt_at, last_error, created_at, updated_at
		   FROM worm_queue
		  WHERE status = 'pending' AND next_attempt_at <= ?
		  ORDER BY id ASC
		  LIMIT ?`, nowUnix, limit,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]WORMQueueItem, 0)
	for rows.Next() {
		item, sErr := scanWORMQueueItem(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, item)
	}
	if rErr := rows.Err(); rErr != nil {
		return nil, rErr
	}
	for i := range out {
		if _, uErr := d.db.Exec(`UPDATE worm_queue SET status='processing', updated_at=? WHERE id=?`, nowUnix, out[i].ID); uErr != nil {
			return nil, uErr
		}
		out[i].Status = WORMQueueProcessing
	}
	return out, nil
}

// ListWORMQueue lists queue entries without exposing raw .eml payloads.
func (d *SQLDirectory) ListWORMQueue(status string, limit int) (out []WORMQueueItem, err error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT id, policy_id, target_id, source_type, scope_type, scope_id, domain_id, org_id,
	                 sender, recipients_json, subject, message_id, sha256, size_bytes, '' AS raw_eml,
	                 legal_hold, status, attempts, max_attempts, next_attempt_at, last_error, created_at, updated_at
	            FROM worm_queue`
	var args []any
	if st := strings.TrimSpace(status); st != "" {
		query += ` WHERE status = ?`
		args = append(args, st)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]WORMQueueItem, 0)
	for rows.Next() {
		item, sErr := scanWORMQueueItem(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func scanWORMQueueItem(s rowScanner) (WORMQueueItem, error) {
	var q WORMQueueItem
	var rcptJSON string
	var hold int
	if err := s.Scan(
		&q.ID, &q.PolicyID, &q.TargetID, &q.SourceType, &q.ScopeType, &q.ScopeID,
		&q.DomainID, &q.OrgID, &q.Sender, &rcptJSON, &q.Subject, &q.MessageID,
		&q.SHA256, &q.SizeBytes, &q.RawEML, &hold, &q.Status, &q.Attempts,
		&q.MaxAttempts, &q.NextAttemptAt, &q.LastError, &q.CreatedAt, &q.UpdatedAt,
	); err != nil {
		return WORMQueueItem{}, err
	}
	q.LegalHold = hold != 0
	if rcptJSON != "" {
		if uErr := json.Unmarshal([]byte(rcptJSON), &q.Recipients); uErr != nil {
			return WORMQueueItem{}, uErr
		}
	}
	if q.Recipients == nil {
		q.Recipients = []string{}
	}
	return q, nil
}

// ComputeWORMEntryHash calculates the deterministic SHA-256 chain hash over immutable seal fields.
// Mutable post-seal metadata (retain_until extensions, legal_hold toggles) is verified against the storage backend.
func ComputeWORMEntryHash(prevHash string, rec WORMRecord) string {
	parts := []string{
		prevHash,
		strconv.FormatInt(rec.TargetID, 10),
		rec.SourceType,
		rec.SHA256,
		rec.ObjectKey,
		rec.VersionID,
		rec.LockMode,
		rec.TSASerial,
		strconv.FormatInt(rec.SealedAt, 10),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}

// MarkWORMQueueSealed appends a hash-chained worm_records row and clears raw_eml from worm_queue.
func (d *SQLDirectory) MarkWORMQueueSealed(queueID int64, rec WORMRecord) (WORMRecord, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return WORMRecord{}, err
	}
	saved, err := insertWORMRecordTx(tx, rec)
	if err != nil {
		return WORMRecord{}, errors.Join(err, tx.Rollback())
	}
	if queueID > 0 {
		if _, uErr := tx.Exec(
			`UPDATE worm_queue SET status='sealed', raw_eml='', last_error='', updated_at=? WHERE id=?`,
			saved.SealedAt, queueID,
		); uErr != nil {
			return WORMRecord{}, errors.Join(uErr, tx.Rollback())
		}
	}
	return saved, tx.Commit()
}

// RecordWORMSealed stores a directly sealed record (without a queue row) in the target hash chain.
func (d *SQLDirectory) RecordWORMSealed(rec WORMRecord) (WORMRecord, error) {
	return d.MarkWORMQueueSealed(0, rec)
}

func insertWORMRecordTx(tx *sql.Tx, rec WORMRecord) (WORMRecord, error) {
	prevHash := WORMGenesisPrevHash
	var lastHash string
	err := tx.QueryRow(`SELECT entry_hash FROM worm_records WHERE target_id = ? ORDER BY id DESC LIMIT 1 FOR UPDATE`, rec.TargetID).Scan(&lastHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return WORMRecord{}, err
	}
	if lastHash != "" {
		prevHash = lastHash
	}
	if rec.SealedAt == 0 {
		rec.SealedAt = time.Now().UTC().Unix()
	}
	rec.PrevHash = prevHash
	rec.EntryHash = ComputeWORMEntryHash(prevHash, rec)
	rcptBytes, mErr := json.Marshal(normalizeRecipientSlice(rec.Recipients))
	if mErr != nil {
		return WORMRecord{}, mErr
	}
	res, eErr := tx.Exec(
		`INSERT INTO worm_records
		 (policy_id, target_id, source_type, scope_type, scope_id, domain_id, org_id,
		  sender, recipients_json, subject, message_id, sha256, size_bytes,
		  object_key, manifest_key, tsr_key, version_id, lock_mode, retain_until, legal_hold,
		  tsa_mode, tsa_url, tsa_serial, tsa_gen_time, tsa_policy_oid, tsr_der,
		  prev_hash, entry_hash, verified_at, verify_ok, verify_error, sealed_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,'',?)`,
		rec.PolicyID, rec.TargetID, defaultString(rec.SourceType, WORMSourceJournaling),
		defaultString(rec.ScopeType, RuleScopeGlobal), rec.ScopeID, rec.DomainID, rec.OrgID,
		capString(strings.ToLower(strings.TrimSpace(rec.Sender)), 320), string(rcptBytes),
		capString(rec.Subject, 255), capString(rec.MessageID, 255), rec.SHA256, rec.SizeBytes,
		rec.ObjectKey, rec.ManifestKey, rec.TSRKey, rec.VersionID, rec.LockMode, rec.RetainUntil, boolToInt(rec.LegalHold),
		rec.TSAMode, rec.TSAURL, capString(rec.TSASerial, 128), rec.TSAGenTime, rec.TSAPolicyOID,
		nonNilBytes(rec.TSRDER), rec.PrevHash, rec.EntryHash, rec.VerifiedAt, rec.SealedAt,
	)
	if eErr != nil {
		return WORMRecord{}, eErr
	}
	id, idErr := res.LastInsertId()
	if idErr != nil {
		return WORMRecord{}, idErr
	}
	rec.ID = id
	return rec, nil
}

func nonNilBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// MarkWORMQueueRetry schedules exponential backoff retry or transitions exhausted items to dead_letter.
func (d *SQLDirectory) MarkWORMQueueRetry(queueID int64, errText string, nowUnix int64) error {
	var attempts, maxAttempts int
	if err := d.db.QueryRow(`SELECT attempts, max_attempts FROM worm_queue WHERE id = ?`, queueID).Scan(&attempts, &maxAttempts); err != nil {
		return err
	}
	attempts++
	status := WORMQueuePending
	backoff := min(int64(30)<<min(attempts-1, 8), 3600)
	nextAt := nowUnix + backoff
	if attempts >= maxAttempts {
		status = WORMQueueDeadLetter
		nextAt = 0
	}
	_, err := d.db.Exec(
		`UPDATE worm_queue SET status=?, attempts=?, next_attempt_at=?, last_error=?, updated_at=? WHERE id=?`,
		status, attempts, nextAt, capString(errText, 512), nowUnix, queueID,
	)
	return err
}

// RetryWORMDeadLetters requeues dead-lettered items back to pending for another pass.
func (d *SQLDirectory) RetryWORMDeadLetters(nowUnix int64) (int64, error) {
	res, err := d.db.Exec(
		`UPDATE worm_queue SET status='pending', attempts=0, next_attempt_at=?, last_error='', updated_at=?
		  WHERE status='dead_letter'`,
		nowUnix, nowUnix,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

const wormRecordCols = `id, policy_id, target_id, source_type, scope_type, scope_id, domain_id, org_id,
	sender, recipients_json, subject, message_id, sha256, size_bytes,
	object_key, manifest_key, tsr_key, version_id, lock_mode, retain_until, legal_hold,
	tsa_mode, tsa_url, tsa_serial, tsa_gen_time, tsa_policy_oid, tsr_der,
	prev_hash, entry_hash, verified_at, verify_ok, verify_error, sealed_at`

// GetWORMRecord fetches one sealed record including its RFC 3161 TSR bytes.
func (d *SQLDirectory) GetWORMRecord(id int64) (WORMRecord, bool, error) {
	row := d.db.QueryRow(`SELECT `+wormRecordCols+` FROM worm_records WHERE id = ?`, id)
	r, err := scanWORMRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return WORMRecord{}, false, nil
	}
	if err != nil {
		return WORMRecord{}, false, err
	}
	return r, true, nil
}

// ListWORMRecords returns sealed ledger entries matching f newest first.
func (d *SQLDirectory) ListWORMRecords(f WORMRecordFilter) (out []WORMRecord, err error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	where, args := buildWORMRecordWhere(f)
	args = append(args, limit, max(f.Offset, 0))
	// #nosec G202 -- wormRecordCols and where are static literals; values are parameterized
	rows, err := d.db.Query(`SELECT `+wormRecordCols+` FROM worm_records`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]WORMRecord, 0)
	for rows.Next() {
		r, sErr := scanWORMRecord(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func buildWORMRecordWhere(f WORMRecordFilter) (string, []any) {
	var conds []string
	var args []any
	if f.TargetID > 0 {
		conds = append(conds, "target_id = ?")
		args = append(args, f.TargetID)
	}
	if s := strings.TrimSpace(f.SourceType); s != "" {
		conds = append(conds, "source_type = ?")
		args = append(args, s)
	}
	if m := strings.TrimSpace(f.MessageID); m != "" {
		conds = append(conds, "message_id = ?")
		args = append(args, m)
	}
	if h := strings.ToLower(strings.TrimSpace(f.SHA256)); h != "" {
		conds = append(conds, "sha256 = ?")
		args = append(args, h)
	}
	if f.LegalHold != nil {
		conds = append(conds, "legal_hold = ?")
		args = append(args, boolToInt(*f.LegalHold))
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func scanWORMRecord(s rowScanner) (WORMRecord, error) {
	var r WORMRecord
	var rcptJSON string
	var hold, vOK int
	if err := s.Scan(
		&r.ID, &r.PolicyID, &r.TargetID, &r.SourceType, &r.ScopeType, &r.ScopeID,
		&r.DomainID, &r.OrgID, &r.Sender, &rcptJSON, &r.Subject, &r.MessageID,
		&r.SHA256, &r.SizeBytes, &r.ObjectKey, &r.ManifestKey, &r.TSRKey, &r.VersionID,
		&r.LockMode, &r.RetainUntil, &hold, &r.TSAMode, &r.TSAURL, &r.TSASerial,
		&r.TSAGenTime, &r.TSAPolicyOID, &r.TSRDER, &r.PrevHash, &r.EntryHash,
		&r.VerifiedAt, &vOK, &r.VerifyError, &r.SealedAt,
	); err != nil {
		return WORMRecord{}, err
	}
	r.LegalHold = hold != 0
	r.VerifyOK = vOK != 0
	if rcptJSON != "" {
		if uErr := json.Unmarshal([]byte(rcptJSON), &r.Recipients); uErr != nil {
			return WORMRecord{}, uErr
		}
	}
	if r.Recipients == nil {
		r.Recipients = []string{}
	}
	return r, nil
}

// ExtendWORMRecordRetention extends retain_until strictly forward; shortening is rejected.
func (d *SQLDirectory) ExtendWORMRecordRetention(id, newRetainUntil int64) (bool, error) {
	var cur int64
	if err := d.db.QueryRow(`SELECT retain_until FROM worm_records WHERE id = ?`, id).Scan(&cur); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if newRetainUntil <= cur {
		return true, errors.New(ErrWORMRetentionShorten)
	}
	_, err := d.db.Exec(`UPDATE worm_records SET retain_until = ? WHERE id = ? AND retain_until < ?`, newRetainUntil, id, newRetainUntil)
	return true, err
}

// SetWORMRecordLegalHold updates legal_hold state recorded in the ledger.
func (d *SQLDirectory) SetWORMRecordLegalHold(id int64, hold bool) (bool, error) {
	res, err := d.db.Exec(`UPDATE worm_records SET legal_hold = ? WHERE id = ?`, boolToInt(hold), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	var one int
	if err := d.db.QueryRow(`SELECT 1 FROM worm_records WHERE id = ?`, id).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// RecordWORMVerification stores the outcome of verifying object bytes, lock state, and RFC 3161 token.
func (d *SQLDirectory) RecordWORMVerification(id int64, ok bool, errText string, verifiedAt int64) error {
	_, err := d.db.Exec(
		`UPDATE worm_records SET verified_at = ?, verify_ok = ?, verify_error = ? WHERE id = ?`,
		verifiedAt, boolToInt(ok), capString(errText, 512), id,
	)
	return err
}

// VerifyWORMHashChain recomputes every entry_hash link for one target chronologically.
func (d *SQLDirectory) VerifyWORMHashChain(targetID int64) (check WORMChainCheck, err error) {
	check = WORMChainCheck{TargetID: targetID, OK: true}
	rows, err := d.db.Query(`SELECT `+wormRecordCols+` FROM worm_records WHERE target_id = ? ORDER BY id ASC`, targetID)
	if err != nil {
		return check, err
	}
	defer closeRows(rows, &err)
	expectedPrev := WORMGenesisPrevHash
	for rows.Next() {
		rec, sErr := scanWORMRecord(rows)
		if sErr != nil {
			return check, sErr
		}
		check.Count++
		wantHash := ComputeWORMEntryHash(expectedPrev, rec)
		if rec.PrevHash != expectedPrev || rec.EntryHash != wantHash {
			check.OK = false
			check.BrokenAtID = rec.ID
			check.ErrorDetail = fmt.Sprintf("hash chain mismatch at record %d", rec.ID)
			return check, nil
		}
		expectedPrev = rec.EntryHash
	}
	return check, rows.Err()
}

// HasActiveUserLegalHold checks whether any participant email has an active litigation or eDiscovery hold.
func (d *SQLDirectory) HasActiveUserLegalHold(emails []string, nowUnix int64) (bool, error) {
	clean := normalizeRecipientSlice(emails)
	if len(clean) == 0 {
		return false, nil
	}
	parts := make([]string, len(clean))
	args := make([]any, 0, len(clean)*2+1)
	for i := range clean {
		parts[i] = "?"
		args = append(args, clean[i])
	}
	inClause := strings.Join(parts, ",")
	args = append(args, nowUnix)
	var cnt int
	err := d.db.QueryRow(
		// #nosec G202 -- inClause is a list of "?" placeholders
		`SELECT COUNT(*) FROM litigation_holds lh
		   JOIN users u ON u.username IN (`+inClause+`)
		   LEFT JOIN domains d ON d.id = u.domain_id
		  WHERE (
		     (lh.target_type = 'user' AND lh.target_id = u.id)
		     OR (lh.target_type = 'domain' AND lh.target_id = u.domain_id)
		     OR (lh.target_type = 'org' AND d.org_id > 0 AND lh.target_id = d.org_id)
		   )
		    AND lh.enabled = 1
		    AND (lh.expires_at = 0 OR lh.expires_at > ?)`,
		args...,
	).Scan(&cnt)
	if err != nil {
		return false, err
	}
	return cnt > 0, nil
}
