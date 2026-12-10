package directory

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Migration provider constants shared by migration endpoints, batches, and jobs.
const (
	MigrationProviderIMAPXOAUTH2     = "imap_xoauth2"
	MigrationProviderM365Graph       = "m365_graph"
	MigrationProviderExchangeEWS     = "exchange_ews"
	MigrationProviderGoogleWorkspace = "google_workspace"
)

// ValidMigrationProvider reports whether p is a supported migration endpoint provider.
func ValidMigrationProvider(p string) bool {
	switch p {
	case MigrationProviderIMAPXOAUTH2, MigrationProviderM365Graph, MigrationProviderExchangeEWS, MigrationProviderGoogleWorkspace:
		return true
	default:
		return false
	}
}

// MigrationProviderJobKind maps a migration endpoint provider to its MigrationJob kind.
func MigrationProviderJobKind(provider string) string {
	switch provider {
	case MigrationProviderIMAPXOAUTH2:
		return MigrationKindIMAPSync
	case MigrationProviderM365Graph:
		return MigrationKindM365Graph
	case MigrationProviderExchangeEWS:
		return MigrationKindExchangeEWS
	case MigrationProviderGoogleWorkspace:
		return MigrationKindGoogleWorkspace
	default:
		return ""
	}
}

// MigrationEndpoint stores reusable connector configuration and encrypted credentials.
type MigrationEndpoint struct {
	ID                  int64  `json:"id"`
	Name                string `json:"name"`
	Provider            string `json:"provider"`
	DomainID            int64  `json:"domain_id"`
	Host                string `json:"host"`
	Port                int    `json:"port"`
	TLSMode             string `json:"tls_mode"`
	VerifyTLS           bool   `json:"verify_tls"`
	EndpointURL         string `json:"endpoint_url"`
	TenantID            string `json:"tenant_id"`
	ClientID            string `json:"client_id"`
	ClientSecret        string `json:"-"`
	ClientSecretSet     bool   `json:"client_secret_set"`
	TokenURL            string `json:"token_url"`
	Scopes              string `json:"scopes"`
	AuthMode            string `json:"auth_mode"`
	ServiceAccountJSON  string `json:"-"`
	ServiceAccountSet   bool   `json:"service_account_set"`
	ServiceAccountEmail string `json:"service_account_email"`
	Username            string `json:"username"`
	Password            string `json:"-"`
	PasswordSet         bool   `json:"password_set"`
	OptionsJSON         string `json:"options_json"`
	Enabled             bool   `json:"enabled"`
	CreatedBy           string `json:"created_by"`
	CreatedAt           int64  `json:"created_at"`
	UpdatedAt           int64  `json:"updated_at"`
}

// MigrationBatch coordinates multi-user delta sync and cutover orchestration.
type MigrationBatch struct {
	ID                  int64  `json:"id"`
	Name                string `json:"name"`
	EndpointID          int64  `json:"endpoint_id"`
	DomainID            int64  `json:"domain_id"`
	Status              string `json:"status"`
	SyncIntervalMinutes int    `json:"sync_interval_minutes"`
	CutoverAt           int64  `json:"cutover_at"`
	AutoCutover         bool   `json:"auto_cutover"`
	SyncMail            bool   `json:"sync_mail"`
	SyncCalendar        bool   `json:"sync_calendar"`
	SyncContacts        bool   `json:"sync_contacts"`
	SyncTasks           bool   `json:"sync_tasks"`
	SyncRules           bool   `json:"sync_rules"`
	SyncPermissions     bool   `json:"sync_permissions"`
	SyncPublicFolders   bool   `json:"sync_public_folders"`
	MirrorDeletes       bool   `json:"mirror_deletes"`
	UpdateExisting      bool   `json:"update_existing"`
	DryRun              bool   `json:"dry_run"`
	LastSyncAt          int64  `json:"last_sync_at"`
	NextSyncAt          int64  `json:"next_sync_at"`
	CompletedAt         int64  `json:"completed_at"`
	ErrorSummary        string `json:"error_summary"`
	CreatedBy           string `json:"created_by"`
	CreatedAt           int64  `json:"created_at"`
	UpdatedAt           int64  `json:"updated_at"`
}

// MigrationBatchMapping pairs one remote source identity with a local hermEX user.
type MigrationBatchMapping struct {
	SourceUser  string `json:"source_user"`
	TargetEmail string `json:"target_email"`
}

// MigrationBatchDetail pairs a batch with its member jobs.
type MigrationBatchDetail struct {
	Batch MigrationBatch `json:"batch"`
	Jobs  []MigrationJob `json:"jobs"`
}

// MigrationItemMapping records a migrated source object against its local folder/message ID.
type MigrationItemMapping struct {
	JobID        int64  `json:"job_id"`
	ItemKind     string `json:"item_kind"`
	SourceIDHash string `json:"source_id_hash"`
	SourceID     string `json:"source_id"`
	FolderID     int64  `json:"folder_id"`
	DestObjectID int64  `json:"dest_object_id"`
	UpdatedAt    int64  `json:"updated_at"`
}

const endpointSelectCols = `id, name, provider, domain_id, host, port, tls_mode, verify_tls,
	endpoint_url, tenant_id, client_id, client_secret_enc, token_url, scopes, auth_mode,
	service_account_json_enc, service_account_email, username, password_enc, options_json,
	enabled, created_by, created_at, updated_at`

type endpointSecrets struct {
	clientSecret string
	saJSON       string
	password     string
}

func scanMigrationEndpointRow(sc interface{ Scan(...any) error }) (MigrationEndpoint, endpointSecrets, error) {
	var ep MigrationEndpoint
	var sec endpointSecrets
	var saNull, opts sql.NullString
	var verify, enabled int
	err := sc.Scan(
		&ep.ID, &ep.Name, &ep.Provider, &ep.DomainID, &ep.Host, &ep.Port, &ep.TLSMode, &verify,
		&ep.EndpointURL, &ep.TenantID, &ep.ClientID, &sec.clientSecret, &ep.TokenURL, &ep.Scopes, &ep.AuthMode,
		&saNull, &ep.ServiceAccountEmail, &ep.Username, &sec.password, &opts,
		&enabled, &ep.CreatedBy, &ep.CreatedAt, &ep.UpdatedAt,
	)
	if err != nil {
		return MigrationEndpoint{}, endpointSecrets{}, err
	}
	sec.saJSON = saNull.String
	ep.OptionsJSON = opts.String
	ep.VerifyTLS = verify != 0
	ep.Enabled = enabled != 0
	ep.ClientSecretSet = sec.clientSecret != ""
	ep.ServiceAccountSet = sec.saJSON != ""
	ep.PasswordSet = sec.password != ""
	return ep, sec, nil
}

func validateMigrationEndpoint(ep MigrationEndpoint) (MigrationEndpoint, error) {
	ep.Name = strings.TrimSpace(ep.Name)
	ep.Provider = strings.ToLower(strings.TrimSpace(ep.Provider))
	if ep.Name == "" || len([]rune(ep.Name)) > 128 || strings.ContainsAny(ep.Name, "\r\n") {
		return MigrationEndpoint{}, errors.New("directory: endpoint name must be 1..128 printable characters")
	}
	if !ValidMigrationProvider(ep.Provider) {
		return MigrationEndpoint{}, fmt.Errorf("directory: invalid migration provider %q", ep.Provider)
	}
	ep.AuthMode = normalizeEndpointAuthMode(ep.Provider, ep.AuthMode)
	ep.Host = strings.TrimSpace(ep.Host)
	ep.EndpointURL = strings.TrimSpace(ep.EndpointURL)
	ep.TenantID = strings.TrimSpace(ep.TenantID)
	ep.ClientID = strings.TrimSpace(ep.ClientID)
	ep.TokenURL = strings.TrimSpace(ep.TokenURL)
	ep.Scopes = strings.TrimSpace(ep.Scopes)
	ep.ServiceAccountEmail = strings.TrimSpace(ep.ServiceAccountEmail)
	ep.Username = strings.TrimSpace(ep.Username)
	return validateProviderEndpointFields(ep)
}

func normalizeEndpointAuthMode(provider, raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v != "" {
		return v
	}
	switch provider {
	case MigrationProviderIMAPXOAUTH2:
		return MigrationAuthXOAUTH2
	case MigrationProviderGoogleWorkspace:
		return MigrationAuthServiceAccount
	default:
		return MigrationAuthClientCreds
	}
}

func validateProviderEndpointFields(ep MigrationEndpoint) (MigrationEndpoint, error) {
	switch ep.Provider {
	case MigrationProviderIMAPXOAUTH2:
		return normalizeIMAPEndpointProvider(ep)
	case MigrationProviderExchangeEWS:
		if ep.EndpointURL == "" {
			return MigrationEndpoint{}, errors.New("directory: endpoint_url is required for exchange_ews endpoint")
		}
	case MigrationProviderM365Graph:
		if ep.ClientID == "" && ep.TokenURL == "" {
			return MigrationEndpoint{}, errors.New("directory: client_id or token_url is required for m365_graph endpoint")
		}
	case MigrationProviderGoogleWorkspace:
		if err := extractServiceAccountEmail(&ep); err != nil {
			return MigrationEndpoint{}, err
		}
	}
	return ep, nil
}

func normalizeIMAPEndpointProvider(ep MigrationEndpoint) (MigrationEndpoint, error) {
	if ep.Host == "" {
		return MigrationEndpoint{}, errors.New("directory: host is required for imap_xoauth2 endpoint")
	}
	if ep.Port <= 0 {
		ep.Port = 993
	}
	if strings.TrimSpace(ep.TLSMode) == "" {
		ep.TLSMode = "ssl"
	}
	return ep, nil
}

func extractServiceAccountEmail(ep *MigrationEndpoint) error {
	raw := strings.TrimSpace(ep.ServiceAccountJSON)
	if raw == "" {
		return nil
	}
	var parsed struct {
		ClientEmail string `json:"client_email"`
		PrivateKey  string `json:"private_key"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return fmt.Errorf("directory: invalid service_account_json: %w", err)
	}
	if strings.TrimSpace(parsed.ClientEmail) == "" || strings.TrimSpace(parsed.PrivateKey) == "" {
		return errors.New("directory: service_account_json must contain client_email and private_key")
	}
	if ep.ServiceAccountEmail == "" {
		ep.ServiceAccountEmail = strings.TrimSpace(parsed.ClientEmail)
	}
	return nil
}

func (d *SQLDirectory) wrapEndpointSecrets(ep MigrationEndpoint) (endpointSecrets, error) {
	var sec endpointSecrets
	var err error
	if sec.clientSecret, err = d.wrapKey(wrapMigrationEndpointSec, ep.ClientSecret); err != nil {
		return endpointSecrets{}, err
	}
	if sec.saJSON, err = d.wrapKey(wrapMigrationEndpointSA, ep.ServiceAccountJSON); err != nil {
		return endpointSecrets{}, err
	}
	if sec.password, err = d.wrapKey(wrapMigrationEndpointPass, ep.Password); err != nil {
		return endpointSecrets{}, err
	}
	return sec, nil
}

func (d *SQLDirectory) unwrapEndpointSecrets(ep *MigrationEndpoint, sec endpointSecrets) error {
	if sec.clientSecret != "" {
		p, err := d.unwrapKey(wrapMigrationEndpointSec, sec.clientSecret)
		if err != nil {
			return err
		}
		ep.ClientSecret = p.plain
	}
	if sec.saJSON != "" {
		p, err := d.unwrapKey(wrapMigrationEndpointSA, sec.saJSON)
		if err != nil {
			return err
		}
		ep.ServiceAccountJSON = p.plain
	}
	if sec.password != "" {
		p, err := d.unwrapKey(wrapMigrationEndpointPass, sec.password)
		if err != nil {
			return err
		}
		ep.Password = p.plain
	}
	return nil
}

// CreateMigrationEndpoint stores a reusable cloud/IMAP migration endpoint profile.
func (d *SQLDirectory) CreateMigrationEndpoint(ep MigrationEndpoint) (int64, error) {
	clean, err := validateMigrationEndpoint(ep)
	if err != nil {
		return 0, err
	}
	sec, err := d.wrapEndpointSecrets(clean)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO migration_endpoints
		  (name, provider, domain_id, host, port, tls_mode, verify_tls,
		   endpoint_url, tenant_id, client_id, client_secret_enc, token_url, scopes, auth_mode,
		   service_account_json_enc, service_account_email, username, password_enc, options_json,
		   enabled, created_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		clean.Name, clean.Provider, clean.DomainID, clean.Host, clean.Port, clean.TLSMode, boolToInt(clean.VerifyTLS),
		clean.EndpointURL, clean.TenantID, clean.ClientID, sec.clientSecret, clean.TokenURL, clean.Scopes, clean.AuthMode,
		sec.saJSON, clean.ServiceAccountEmail, clean.Username, sec.password, clean.OptionsJSON,
		boolToInt(clean.Enabled), strings.TrimSpace(clean.CreatedBy), now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateMigrationEndpoint updates an endpoint, keeping stored secrets when empty strings are supplied.
func (d *SQLDirectory) UpdateMigrationEndpoint(ep MigrationEndpoint) (bool, error) {
	if ep.ID <= 0 {
		return false, errors.New("directory: endpoint id must be positive")
	}
	cur, curSec, found, err := d.getMigrationEndpointRaw(ep.ID)
	if err != nil || !found {
		return found, err
	}
	clean, err := validateMigrationEndpoint(mergeEndpointDefaults(cur, ep))
	if err != nil {
		return false, err
	}
	sec, err := d.mergeUpdatedEndpointSecrets(clean, curSec)
	if err != nil {
		return false, err
	}
	if err = execDBNoResult(d.db,
		`UPDATE migration_endpoints
		    SET name = ?, provider = ?, domain_id = ?, host = ?, port = ?, tls_mode = ?, verify_tls = ?,
		        endpoint_url = ?, tenant_id = ?, client_id = ?, client_secret_enc = ?, token_url = ?, scopes = ?, auth_mode = ?,
		        service_account_json_enc = ?, service_account_email = ?, username = ?, password_enc = ?, options_json = ?,
		        enabled = ?, updated_at = ?
		  WHERE id = ?`,
		clean.Name, clean.Provider, clean.DomainID, clean.Host, clean.Port, clean.TLSMode, boolToInt(clean.VerifyTLS),
		clean.EndpointURL, clean.TenantID, clean.ClientID, sec.clientSecret, clean.TokenURL, clean.Scopes, clean.AuthMode,
		sec.saJSON, clean.ServiceAccountEmail, clean.Username, sec.password, clean.OptionsJSON,
		boolToInt(clean.Enabled), time.Now().Unix(), clean.ID,
	); err != nil {
		return false, err
	}
	return true, nil
}

func mergeEndpointDefaults(cur, upd MigrationEndpoint) MigrationEndpoint {
	upd.Name = fallbackNonEmpty(upd.Name, cur.Name)
	upd.Provider = fallbackNonEmpty(upd.Provider, cur.Provider)
	upd.Host = fallbackNonEmpty(upd.Host, cur.Host)
	upd.Port = fallbackPositiveInt(upd.Port, cur.Port)
	upd.TLSMode = fallbackNonEmpty(upd.TLSMode, cur.TLSMode)
	upd.EndpointURL = fallbackNonEmpty(upd.EndpointURL, cur.EndpointURL)
	upd.TenantID = fallbackNonEmpty(upd.TenantID, cur.TenantID)
	upd.ClientID = fallbackNonEmpty(upd.ClientID, cur.ClientID)
	upd.TokenURL = fallbackNonEmpty(upd.TokenURL, cur.TokenURL)
	upd.Scopes = fallbackNonEmpty(upd.Scopes, cur.Scopes)
	upd.AuthMode = fallbackNonEmpty(upd.AuthMode, cur.AuthMode)
	upd.Username = fallbackNonEmpty(upd.Username, cur.Username)
	upd.OptionsJSON = fallbackNonEmpty(upd.OptionsJSON, cur.OptionsJSON)
	if upd.ServiceAccountEmail == "" && upd.ServiceAccountJSON == "" {
		upd.ServiceAccountEmail = cur.ServiceAccountEmail
	}
	return upd
}

func fallbackNonEmpty(val, cur string) string {
	if strings.TrimSpace(val) != "" {
		return val
	}
	return cur
}

func fallbackPositiveInt(val, cur int) int {
	if val > 0 {
		return val
	}
	return cur
}

func (d *SQLDirectory) mergeUpdatedEndpointSecrets(clean MigrationEndpoint, curSec endpointSecrets) (endpointSecrets, error) {
	wrapped, err := d.wrapEndpointSecrets(clean)
	if err != nil {
		return endpointSecrets{}, err
	}
	if clean.ClientSecret == "" {
		wrapped.clientSecret = curSec.clientSecret
	}
	if clean.ServiceAccountJSON == "" {
		wrapped.saJSON = curSec.saJSON
	}
	if clean.Password == "" {
		wrapped.password = curSec.password
	}
	return wrapped, nil
}

func (d *SQLDirectory) getMigrationEndpointRaw(id int64) (MigrationEndpoint, endpointSecrets, bool, error) {
	row := d.db.QueryRow(`SELECT `+endpointSelectCols+` FROM migration_endpoints WHERE id = ?`, id)
	ep, sec, err := scanMigrationEndpointRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return MigrationEndpoint{}, endpointSecrets{}, false, nil
	}
	return ep, sec, err == nil, err
}

// GetMigrationEndpoint reads one endpoint with secrets redacted.
func (d *SQLDirectory) GetMigrationEndpoint(id int64) (MigrationEndpoint, bool, error) {
	ep, sec, found, err := d.getMigrationEndpointRaw(id)
	if err != nil || !found {
		return MigrationEndpoint{}, found, err
	}
	ep.ClientSecretSet = sec.clientSecret != ""
	return ep, true, nil
}

// GetMigrationEndpointWithSecrets returns an endpoint with plaintext decrypted credentials for worker/test use.
func (d *SQLDirectory) GetMigrationEndpointWithSecrets(id int64) (MigrationEndpoint, bool, error) {
	ep, sec, found, err := d.getMigrationEndpointRaw(id)
	if err != nil || !found {
		return MigrationEndpoint{}, found, err
	}
	if err := d.unwrapEndpointSecrets(&ep, sec); err != nil {
		return MigrationEndpoint{}, false, err
	}
	return ep, true, nil
}

// ListMigrationEndpoints returns migration endpoints visible to the given domain scope.
func (d *SQLDirectory) ListMigrationEndpoints(domainIDs []int64, all bool) (out []MigrationEndpoint, err error) {
	if !all && len(domainIDs) == 0 {
		return nil, nil
	}
	query, args := buildEndpointListQuery(domainIDs, all)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		ep, sec, sErr := scanMigrationEndpointRow(rows)
		if sErr != nil {
			return nil, sErr
		}
		ep.ClientSecretSet = sec.clientSecret != ""
		out = append(out, ep)
	}
	return out, rows.Err()
}

func buildEndpointListQuery(domainIDs []int64, all bool) (string, []any) {
	base := `SELECT ` + endpointSelectCols + ` FROM migration_endpoints`
	if all {
		return base + ` ORDER BY id DESC`, nil
	}
	ph := make([]string, len(domainIDs))
	args := make([]any, len(domainIDs))
	for i, did := range domainIDs {
		ph[i] = "?"
		args[i] = did
	}
	return base + ` WHERE domain_id IN (` + strings.Join(ph, ",") + `) ORDER BY id DESC`, args
}

// DeleteMigrationEndpoint removes an endpoint if no active/scheduled batches or jobs reference it.
func (d *SQLDirectory) DeleteMigrationEndpoint(id int64) (bool, error) {
	var refs int
	if err := d.db.QueryRow(
		`SELECT COUNT(*) FROM migration_batches WHERE endpoint_id = ? AND status NOT IN (?, ?, ?)`,
		id, MigrationStatusCompleted, MigrationStatusCancelled, MigrationStatusDone,
	).Scan(&refs); err != nil {
		return false, err
	}
	if refs > 0 {
		return false, errors.New("directory: cannot delete endpoint referenced by active migration batches")
	}
	res, err := d.db.Exec(`DELETE FROM migration_endpoints WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

const batchSelectCols = `id, name, endpoint_id, domain_id, status, sync_interval_minutes,
	cutover_at, auto_cutover, sync_mail, sync_calendar, sync_contacts, sync_tasks,
	sync_rules, sync_permissions, sync_public_folders, mirror_deletes, update_existing,
	dry_run, last_sync_at, next_sync_at, completed_at, error_summary, created_by, created_at, updated_at`

func scanMigrationBatch(sc interface{ Scan(...any) error }) (MigrationBatch, error) {
	var b MigrationBatch
	var autoCut, mail, cal, contacts, tasks, rules, perms, pf, mirror, updEx, dry int
	err := sc.Scan(
		&b.ID, &b.Name, &b.EndpointID, &b.DomainID, &b.Status, &b.SyncIntervalMinutes,
		&b.CutoverAt, &autoCut, &mail, &cal, &contacts, &tasks,
		&rules, &perms, &pf, &mirror, &updEx, &dry,
		&b.LastSyncAt, &b.NextSyncAt, &b.CompletedAt, &b.ErrorSummary, &b.CreatedBy, &b.CreatedAt, &b.UpdatedAt,
	)
	if err != nil {
		return MigrationBatch{}, err
	}
	b.AutoCutover = autoCut != 0
	b.SyncMail = mail != 0
	b.SyncCalendar = cal != 0
	b.SyncContacts = contacts != 0
	b.SyncTasks = tasks != 0
	b.SyncRules = rules != 0
	b.SyncPermissions = perms != 0
	b.SyncPublicFolders = pf != 0
	b.MirrorDeletes = mirror != 0
	b.UpdateExisting = updEx != 0
	b.DryRun = dry != 0
	return b, nil
}

type batchScopeOptsJSON struct {
	SyncMail          bool `json:"sync_mail"`
	SyncCalendar      bool `json:"sync_calendar"`
	SyncContacts      bool `json:"sync_contacts"`
	SyncTasks         bool `json:"sync_tasks"`
	SyncRules         bool `json:"sync_rules"`
	SyncPermissions   bool `json:"sync_permissions"`
	SyncPublicFolders bool `json:"sync_public_folders"`
	MirrorDeletes     bool `json:"mirror_deletes,omitempty"`
	UpdateExisting    bool `json:"update_existing"`
	DryRun            bool `json:"dry_run,omitempty"`
}

// CreateMigrationBatch creates a batch and queues initial/scheduled jobs for every user mapping.
func (d *SQLDirectory) CreateMigrationBatch(b MigrationBatch, mappings []MigrationBatchMapping) (int64, error) {
	b.Name = strings.TrimSpace(b.Name)
	if b.Name == "" || b.EndpointID <= 0 || len(mappings) == 0 {
		return 0, errors.New("directory: batch name, endpoint_id, and at least one mapping are required")
	}
	ep, found, err := d.GetMigrationEndpoint(b.EndpointID)
	if err != nil {
		return 0, err
	}
	if !found || !ep.Enabled {
		return 0, fmt.Errorf("directory: migration endpoint %d not found or disabled", b.EndpointID)
	}
	kind := MigrationProviderJobKind(ep.Provider)
	optsRaw, err := marshalBatchOptions(b)
	if err != nil {
		return 0, err
	}
	return d.insertBatchAndJobsTx(b, ep, kind, string(optsRaw), mappings)
}

func marshalBatchOptions(b MigrationBatch) ([]byte, error) {
	return json.Marshal(batchScopeOptsJSON{
		SyncMail:          b.SyncMail,
		SyncCalendar:      b.SyncCalendar,
		SyncContacts:      b.SyncContacts,
		SyncTasks:         b.SyncTasks,
		SyncRules:         b.SyncRules,
		SyncPermissions:   b.SyncPermissions,
		SyncPublicFolders: b.SyncPublicFolders,
		MirrorDeletes:     b.MirrorDeletes,
		UpdateExisting:    b.UpdateExisting,
		DryRun:            b.DryRun,
	})
}

func (d *SQLDirectory) insertBatchAndJobsTx(b MigrationBatch, ep MigrationEndpoint, kind, optsJSON string, mappings []MigrationBatchMapping) (batchID int64, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)

	now := time.Now().Unix()
	nextSync := int64(0)
	if b.SyncIntervalMinutes > 0 {
		nextSync = now + int64(b.SyncIntervalMinutes)*60
	}
	res, err := tx.Exec(
		`INSERT INTO migration_batches
		  (name, endpoint_id, domain_id, status, sync_interval_minutes, cutover_at, auto_cutover,
		   sync_mail, sync_calendar, sync_contacts, sync_tasks, sync_rules, sync_permissions,
		   sync_public_folders, mirror_deletes, update_existing, dry_run, last_sync_at, next_sync_at,
		   completed_at, error_summary, created_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, '', ?, ?, ?)`,
		b.Name, b.EndpointID, b.DomainID, MigrationStatusPending, b.SyncIntervalMinutes, b.CutoverAt, boolToInt(b.AutoCutover),
		boolToInt(b.SyncMail), boolToInt(b.SyncCalendar), boolToInt(b.SyncContacts), boolToInt(b.SyncTasks),
		boolToInt(b.SyncRules), boolToInt(b.SyncPermissions), boolToInt(b.SyncPublicFolders),
		boolToInt(b.MirrorDeletes), boolToInt(b.UpdateExisting), boolToInt(b.DryRun),
		nextSync, strings.TrimSpace(b.CreatedBy), now, now,
	)
	if err != nil {
		return 0, err
	}
	batchID, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if err = insertBatchMemberJobs(tx, batchID, b, ep, kind, optsJSON, mappings, now); err != nil {
		return 0, err
	}
	return batchID, tx.Commit()
}

func insertBatchMemberJobs(tx *sql.Tx, batchID int64, b MigrationBatch, ep MigrationEndpoint, kind, optsJSON string, mappings []MigrationBatchMapping, now int64) error {
	srcHost := ep.Host
	if srcHost == "" {
		srcHost = ep.EndpointURL
	}
	if srcHost == "" {
		srcHost = ep.Provider
	}
	for i := range mappings {
		srcUser := strings.TrimSpace(mappings[i].SourceUser)
		dstEmail := strings.ToLower(strings.TrimSpace(mappings[i].TargetEmail))
		if srcUser == "" || dstEmail == "" {
			return errors.New("directory: batch mapping source_user and target_email are required")
		}
		var domID int64
		if err := tx.QueryRow(`SELECT domain_id FROM users WHERE username = ?`, dstEmail).Scan(&domID); errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("directory: target user %q not found", dstEmail)
		} else if err != nil {
			return err
		}
		if err := execTxNoResult(tx,
			`INSERT INTO migration_jobs
			  (kind, status, phase, domain_id, endpoint_id, batch_id, target_email, source_host, source_port, source_tls,
			   source_verify, source_user, source_pass_enc, auth_mode, oauth_token_enc, source_path, options_json,
			   sync_interval_minutes, next_sync_at, last_sync_at, cutover_at, watermark_json, report_json,
			   error_summary, created_by, created_at, updated_at, started_at, finished_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, '', '', ?, ?, ?, 0, ?, '', '', '', ?, ?, ?, 0, 0)`,
			kind, MigrationStatusPending, MigrationPhaseInitial, domID, ep.ID, batchID, dstEmail,
			srcHost, ep.Port, ep.TLSMode, ep.VerifyTLS, srcUser, ep.AuthMode, optsJSON,
			b.SyncIntervalMinutes, now, b.CutoverAt, b.CreatedBy, now, now,
		); err != nil {
			return err
		}
	}
	return nil
}

// GetMigrationBatch reads one migration batch and its jobs.
func (d *SQLDirectory) GetMigrationBatch(id int64) (MigrationBatchDetail, bool, error) {
	b, err := scanMigrationBatch(d.db.QueryRow(`SELECT `+batchSelectCols+` FROM migration_batches WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return MigrationBatchDetail{}, false, nil
	}
	if err != nil {
		return MigrationBatchDetail{}, false, err
	}
	jobs, err := d.ListMigrationJobsByBatch(id)
	if err != nil {
		return MigrationBatchDetail{}, false, err
	}
	return MigrationBatchDetail{Batch: b, Jobs: jobs}, true, nil
}

// ListMigrationBatches lists migration batches scoped to domainIDs unless all is true.
func (d *SQLDirectory) ListMigrationBatches(domainIDs []int64, all bool) (out []MigrationBatch, err error) {
	if !all && len(domainIDs) == 0 {
		return nil, nil
	}
	query, args := buildBatchListQuery(domainIDs, all)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		b, sErr := scanMigrationBatch(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func buildBatchListQuery(domainIDs []int64, all bool) (string, []any) {
	base := `SELECT ` + batchSelectCols + ` FROM migration_batches`
	if all {
		return base + ` ORDER BY id DESC`, nil
	}
	ph := make([]string, len(domainIDs))
	args := make([]any, len(domainIDs))
	for i, did := range domainIDs {
		ph[i] = "?"
		args[i] = did
	}
	return base + ` WHERE domain_id IN (` + strings.Join(ph, ",") + `) ORDER BY id DESC`, args
}

// ListMigrationJobsByBatch returns all jobs belonging to batchID.
func (d *SQLDirectory) ListMigrationJobsByBatch(batchID int64) (out []MigrationJob, err error) {
	rows, err := d.db.Query(`SELECT `+migrationJobCols+` FROM migration_jobs WHERE batch_id = ? ORDER BY id`, batchID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		j, sec, sErr := scanMigrationJobRow(rows)
		if sErr != nil {
			return nil, sErr
		}
		j.SourcePassSet = sec.pass != ""
		out = append(out, j)
	}
	return out, rows.Err()
}

// FinishMigrationCycle records one sync cycle completion, keeping credentials intact for future delta cycles.
func (d *SQLDirectory) FinishMigrationCycle(id int64, status, phase string, p MigrationProgress, watermarkJSON, reportJSON string, nextSyncAt int64, errSummary string) error {
	now := time.Now().Unix()
	finishedAt := int64(0)
	if status == MigrationStatusDone || status == MigrationStatusCompleted || status == MigrationStatusCancelled || (status == MigrationStatusFailed && nextSyncAt == 0) {
		finishedAt = now
	}
	if finishedAt > 0 {
		return execDBNoResult(d.db,
			`UPDATE migration_jobs
			    SET status = ?, phase = ?, source_pass_enc = '', oauth_token_enc = '',
			        total_items = ?, copied_items = ?, skipped_items = ?, failed_items = ?,
			        folders_total = ?, folders_done = ?, current_folder = ?,
			        watermark_json = ?, report_json = ?, last_sync_at = ?, next_sync_at = 0,
			        error_summary = ?, updated_at = ?, finished_at = ?
			  WHERE id = ?`,
			status, phase, p.TotalItems, p.CopiedItems, p.SkippedItems, p.FailedItems,
			p.FoldersTotal, p.FoldersDone, capString(p.CurrentFolder, 255),
			watermarkJSON, reportJSON, now, capString(errSummary, 1024), now, finishedAt, id,
		)
	}
	return execDBNoResult(d.db,
		`UPDATE migration_jobs
		    SET status = ?, phase = ?,
		        total_items = ?, copied_items = ?, skipped_items = ?, failed_items = ?,
		        folders_total = ?, folders_done = ?, current_folder = ?,
		        watermark_json = ?, report_json = ?, last_sync_at = ?, next_sync_at = ?,
		        error_summary = ?, updated_at = ?
		  WHERE id = ?`,
		status, phase, p.TotalItems, p.CopiedItems, p.SkippedItems, p.FailedItems,
		p.FoldersTotal, p.FoldersDone, capString(p.CurrentFolder, 255),
		watermarkJSON, reportJSON, now, nextSyncAt, capString(errSummary, 1024), now, id,
	)
}

// TriggerMigrationDelta queues a synced or failed scheduled job for an immediate delta pass.
func (d *SQLDirectory) TriggerMigrationDelta(id int64) (bool, error) {
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`UPDATE migration_jobs
		    SET status = ?, phase = ?, next_sync_at = ?, error_summary = '', updated_at = ?
		  WHERE id = ? AND status IN (?, ?, ?)`,
		MigrationStatusPending, MigrationPhaseDelta, now, now,
		id, MigrationStatusSynced, MigrationStatusPaused, MigrationStatusFailed,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// TriggerMigrationCutover queues immediate or scheduled final cutover on a migration job.
func (d *SQLDirectory) TriggerMigrationCutover(id int64, cutoverAt int64) (bool, error) {
	now := time.Now().Unix()
	status := MigrationStatusPending
	phase := MigrationPhaseCutover
	if cutoverAt > now {
		status = MigrationStatusCutoverPending
	} else {
		cutoverAt = now
	}
	res, err := d.db.Exec(
		`UPDATE migration_jobs
		    SET status = ?, phase = ?, cutover_at = ?, next_sync_at = ?, error_summary = '', updated_at = ?
		  WHERE id = ? AND status NOT IN (?, ?, ?)`,
		status, phase, cutoverAt, cutoverAt, now,
		id, MigrationStatusCompleted, MigrationStatusCancelled, MigrationStatusDone,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// TriggerMigrationBatchDelta triggers an immediate delta pass across all synced jobs of a batch.
func (d *SQLDirectory) TriggerMigrationBatchDelta(batchID int64) (int64, error) {
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`UPDATE migration_jobs
		    SET status = ?, phase = ?, next_sync_at = ?, error_summary = '', updated_at = ?
		  WHERE batch_id = ? AND status IN (?, ?, ?)`,
		MigrationStatusPending, MigrationPhaseDelta, now, now,
		batchID, MigrationStatusSynced, MigrationStatusPaused, MigrationStatusFailed,
	)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n > 0 {
		if bErr := d.RecomputeMigrationBatchStatus(batchID); bErr != nil {
			return n, bErr
		}
	}
	return n, nil
}

// TriggerMigrationBatchCutover schedules or immediately runs cutover for every active job in a batch.
func (d *SQLDirectory) TriggerMigrationBatchCutover(batchID int64, cutoverAt int64) (int64, error) {
	now := time.Now().Unix()
	status := MigrationStatusPending
	phase := MigrationPhaseCutover
	if cutoverAt > now {
		status = MigrationStatusCutoverPending
	} else {
		cutoverAt = now
	}
	res, err := d.db.Exec(
		`UPDATE migration_jobs
		    SET status = ?, phase = ?, cutover_at = ?, next_sync_at = ?, error_summary = '', updated_at = ?
		  WHERE batch_id = ? AND status NOT IN (?, ?, ?)`,
		status, phase, cutoverAt, cutoverAt, now,
		batchID, MigrationStatusCompleted, MigrationStatusCancelled, MigrationStatusDone,
	)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if bErr := execDBNoResult(d.db,
		`UPDATE migration_batches SET status = ?, cutover_at = ?, auto_cutover = 1, updated_at = ? WHERE id = ?`,
		status, cutoverAt, now, batchID,
	); bErr != nil {
		return n, bErr
	}
	return n, nil
}

// PauseMigrationBatch pauses non-terminal jobs of a batch.
func (d *SQLDirectory) PauseMigrationBatch(batchID int64) (bool, error) {
	return d.updateBatchJobsState(batchID, MigrationStatusPaused, []string{MigrationStatusPending, MigrationStatusSynced, MigrationStatusCutoverPending})
}

// ResumeMigrationBatch resumes paused/failed jobs of a batch.
func (d *SQLDirectory) ResumeMigrationBatch(batchID int64) (bool, error) {
	return d.updateBatchJobsState(batchID, MigrationStatusPending, []string{MigrationStatusPaused, MigrationStatusFailed})
}

func (d *SQLDirectory) updateBatchJobsState(batchID int64, nextStatus string, fromStatuses []string) (bool, error) {
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`UPDATE migration_jobs SET status = ?, updated_at = ? WHERE batch_id = ? AND status IN (?, ?, ?)`,
		nextStatus, now, batchID, argAt(fromStatuses, 0), argAt(fromStatuses, 1), argAt(fromStatuses, 2),
	)
	if err != nil {
		return false, err
	}
	if bErr := execDBNoResult(d.db, `UPDATE migration_batches SET status = ?, updated_at = ? WHERE id = ?`, nextStatus, now, batchID); bErr != nil {
		return false, bErr
	}
	n, err := res.RowsAffected()
	return n > 0 || err == nil, err
}

func argAt(items []string, idx int) string {
	if idx < len(items) {
		return items[idx]
	}
	return ""
}

// CancelMigrationBatch cancels all non-running/non-terminal jobs in a batch and wipes secrets on cancelled rows.
func (d *SQLDirectory) CancelMigrationBatch(batchID int64) (bool, error) {
	now := time.Now().Unix()
	if err := execDBNoResult(d.db,
		`UPDATE migration_jobs
		    SET status = ?, source_pass_enc = '', oauth_token_enc = '', updated_at = ?, finished_at = ?
		  WHERE batch_id = ? AND status IN (?, ?, ?, ?)`,
		MigrationStatusCancelled, now, now, batchID,
		MigrationStatusPending, MigrationStatusPaused, MigrationStatusSynced, MigrationStatusCutoverPending,
	); err != nil {
		return false, err
	}
	return true, d.RecomputeMigrationBatchStatus(batchID)
}

// DeleteMigrationBatch deletes a completed/cancelled batch and its job records.
func (d *SQLDirectory) DeleteMigrationBatch(batchID int64) (bool, error) {
	var active int
	if err := d.db.QueryRow(
		`SELECT COUNT(*) FROM migration_jobs WHERE batch_id = ? AND status IN (?, ?, ?, ?)`,
		batchID, MigrationStatusPending, MigrationStatusRunning, MigrationStatusSynced, MigrationStatusCutoverPending,
	).Scan(&active); err != nil {
		return false, err
	}
	if active > 0 {
		return false, errors.New("directory: cancel active jobs before deleting batch")
	}
	if err := execDBNoResult(d.db, `DELETE FROM migration_item_map WHERE job_id IN (SELECT id FROM migration_jobs WHERE batch_id = ?)`, batchID); err != nil {
		return false, err
	}
	if err := execDBNoResult(d.db, `DELETE FROM migration_jobs WHERE batch_id = ?`, batchID); err != nil {
		return false, err
	}
	res, err := d.db.Exec(`DELETE FROM migration_batches WHERE id = ?`, batchID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RecomputeMigrationBatchStatus rolls up member job statuses onto the parent batch row.
func (d *SQLDirectory) RecomputeMigrationBatchStatus(batchID int64) error {
	if batchID <= 0 {
		return nil
	}
	jobs, err := d.ListMigrationJobsByBatch(batchID)
	if err != nil || len(jobs) == 0 {
		return err
	}
	summary := summarizeBatchJobs(jobs)
	now := time.Now().Unix()
	completedAt := int64(0)
	if summary.status == MigrationStatusCompleted || summary.status == MigrationStatusDone {
		completedAt = now
	}
	return execDBNoResult(d.db,
		`UPDATE migration_batches SET status = ?, last_sync_at = ?, next_sync_at = ?, completed_at = ?, error_summary = ?, updated_at = ? WHERE id = ?`,
		summary.status, summary.lastSync, summary.nextSync, completedAt, capString(summary.errMsg, 1024), now, batchID,
	)
}

type batchRollup struct {
	status   string
	lastSync int64
	nextSync int64
	errMsg   string
}

func summarizeBatchJobs(jobs []MigrationJob) batchRollup {
	counts := map[string]int{}
	var r batchRollup
	for i := range jobs {
		j := jobs[i]
		counts[j.Status]++
		if j.LastSyncAt > r.lastSync {
			r.lastSync = j.LastSyncAt
		}
		if j.NextSyncAt > 0 && (r.nextSync == 0 || j.NextSyncAt < r.nextSync) {
			r.nextSync = j.NextSyncAt
		}
		if j.ErrorSummary != "" && r.errMsg == "" {
			r.errMsg = j.ErrorSummary
		}
	}
	r.status = pickBatchStatus(counts, len(jobs))
	return r
}

func pickBatchStatus(counts map[string]int, total int) string {
	switch {
	case counts[MigrationStatusRunning] > 0:
		return MigrationStatusRunning
	case counts[MigrationStatusPending] > 0:
		return MigrationStatusPending
	case counts[MigrationStatusCutoverPending] > 0:
		return MigrationStatusCutoverPending
	case counts[MigrationStatusSynced] > 0:
		return MigrationStatusSynced
	case counts[MigrationStatusPaused] > 0:
		return MigrationStatusPaused
	case counts[MigrationStatusFailed] > 0:
		return MigrationStatusFailed
	case counts[MigrationStatusCompleted] == total:
		return MigrationStatusCompleted
	case counts[MigrationStatusCancelled] == total:
		return MigrationStatusCancelled
	default:
		return MigrationStatusDone
	}
}

func hashMigrationSourceID(sourceID string) string {
	sum := sha256.Sum256([]byte(sourceID))
	return hex.EncodeToString(sum[:])
}

// LookupMigrationItem returns the stored local folder and object ID for a migrated source ID.
func (d *SQLDirectory) LookupMigrationItem(jobID int64, kind, sourceID string) (folderID, destObjectID int64, found bool, err error) {
	if jobID <= 0 || sourceID == "" {
		return 0, 0, false, nil
	}
	err = d.db.QueryRow(
		`SELECT folder_id, dest_object_id FROM migration_item_map WHERE job_id = ? AND item_kind = ? AND source_id_hash = ?`,
		jobID, kind, hashMigrationSourceID(sourceID),
	).Scan(&folderID, &destObjectID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false, nil
	}
	return folderID, destObjectID, err == nil, err
}

// UpsertMigrationItem persists a source->destination object mapping for idempotent updates/deletes.
func (d *SQLDirectory) UpsertMigrationItem(jobID int64, kind, sourceID string, folderID, destObjectID int64) error {
	if jobID <= 0 || sourceID == "" {
		return nil
	}
	return execDBNoResult(d.db,
		`INSERT INTO migration_item_map (job_id, item_kind, source_id_hash, source_id, folder_id, dest_object_id, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE folder_id = VALUES(folder_id), dest_object_id = VALUES(dest_object_id), updated_at = VALUES(updated_at)`,
		jobID, kind, hashMigrationSourceID(sourceID), capString(sourceID, 512), folderID, destObjectID, time.Now().Unix(),
	)
}

// DeleteMigrationItem removes one entry from migration_item_map.
func (d *SQLDirectory) DeleteMigrationItem(jobID int64, kind, sourceID string) error {
	if jobID <= 0 || sourceID == "" {
		return nil
	}
	return execDBNoResult(d.db,
		`DELETE FROM migration_item_map WHERE job_id = ? AND item_kind = ? AND source_id_hash = ?`,
		jobID, kind, hashMigrationSourceID(sourceID),
	)
}
