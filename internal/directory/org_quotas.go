package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

var (
	// ErrOrgQuotaExceeded indicates an organization seat/domain/list limit would be exceeded.
	ErrOrgQuotaExceeded = errors.New("directory: organization quota exceeded")
	// ErrOrgStorageExceeded indicates an organization allocated or snapshot storage limit is reached.
	ErrOrgStorageExceeded = errors.New("directory: organization storage quota exceeded")
	// ErrOrgDailySendLimit indicates an organization reached its UTC daily external send limit.
	ErrOrgDailySendLimit = errors.New("directory: organization daily send limit reached")
)

// OrgQuotaError describes which tenant quota cap refused an operation.
type OrgQuotaError struct {
	Resource  string
	OrgID     int64
	Limit     int64
	Current   int64
	Requested int64
}

func (e *OrgQuotaError) Error() string {
	return fmt.Sprintf("directory: organization %d %s limit exceeded (%d+%d > %d)",
		e.OrgID, e.Resource, e.Current, e.Requested, e.Limit)
}

func (e *OrgQuotaError) Unwrap() error {
	switch e.Resource {
	case "storage_mb":
		return ErrOrgStorageExceeded
	case "daily_sends":
		return ErrOrgDailySendLimit
	default:
		return ErrOrgQuotaExceeded
	}
}

// OrgQuotas defines multi-tenant resource caps for one organization (0 = unlimited).
type OrgQuotas struct {
	MaxUsers           int64 `json:"max_users"`
	MaxDomains         int64 `json:"max_domains"`
	MaxSharedMailboxes int64 `json:"max_shared_mailboxes"`
	MaxMLists          int64 `json:"max_mlists"`
	MaxStorageMB       int64 `json:"max_storage_mb"`
	MaxDailySends      int64 `json:"max_daily_sends"`
}

// OrgUsage reports live tenant consumption across all domains in an organization.
type OrgUsage struct {
	Users              int64 `json:"users"`
	Domains            int64 `json:"domains"`
	SharedMailboxes    int64 `json:"shared_mailboxes"`
	MLists             int64 `json:"mlists"`
	AllocatedStorageKB int64 `json:"allocated_storage_kb"`
	SnapshotUsedBytes  int64 `json:"snapshot_used_bytes"`
	DailySendsUTC      int64 `json:"daily_sends_utc"`
}

// OrgQuotaStatus pairs configured caps with live tenant usage for API, UI, CLI, and MCP.
type OrgQuotaStatus struct {
	OrgID  int64     `json:"org_id"`
	Quotas OrgQuotas `json:"quotas"`
	Usage  OrgUsage  `json:"usage"`
}

// OrgDailySendLimiter is implemented by directory stores that enforce UTC daily org send caps.
type OrgDailySendLimiter interface {
	TryConsumeOrgDailySend(from string, externalCount int, now time.Time) error
	RefundOrgDailySend(from string, externalCount int, now time.Time) error
}

// OrgStorageChecker is implemented by directory stores that check latest org storage usage snapshots.
type OrgStorageChecker interface {
	IsOrgOverStorageLimit(email string) (bool, error)
}

func validateOrgQuotas(q OrgQuotas) error {
	for _, field := range []struct {
		name string
		val  int64
	}{
		{"max_users", q.MaxUsers},
		{"max_domains", q.MaxDomains},
		{"max_shared_mailboxes", q.MaxSharedMailboxes},
		{"max_mlists", q.MaxMLists},
		{"max_storage_mb", q.MaxStorageMB},
		{"max_daily_sends", q.MaxDailySends},
	} {
		if field.val < 0 || field.val > math.MaxUint32 {
			return fmt.Errorf("directory: %s must be between 0 and %d", field.name, math.MaxUint32)
		}
	}
	return nil
}

// GetOrgQuotas reads an organization's configured tenant limits.
func (d *SQLDirectory) GetOrgQuotas(orgID int64) (OrgQuotas, bool, error) {
	if orgID <= 0 {
		return OrgQuotas{}, false, nil
	}
	return queryOrgQuotas(d.db, orgID, false)
}

func queryOrgQuotas(q rowQuerier, orgID int64, forUpdate bool) (OrgQuotas, bool, error) {
	stmt := `SELECT max_users, max_domains, max_shared_mailboxes, max_mlists, max_storage_mb, max_daily_sends
	           FROM orgs WHERE id = ?`
	if forUpdate {
		stmt += ` FOR UPDATE`
	}
	var out OrgQuotas
	err := q.QueryRow(stmt, orgID).Scan(
		&out.MaxUsers, &out.MaxDomains, &out.MaxSharedMailboxes,
		&out.MaxMLists, &out.MaxStorageMB, &out.MaxDailySends,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return OrgQuotas{}, false, nil
	}
	if err != nil {
		return OrgQuotas{}, false, err
	}
	return out, true, nil
}

// SetOrgQuotas persists an organization's tenant limits (0 = unlimited).
// Lowering a limit below current usage is allowed; existing resources stay intact
// and only new allocations past the cap are refused.
func (d *SQLDirectory) SetOrgQuotas(orgID int64, q OrgQuotas) (bool, error) {
	if orgID <= 0 {
		return false, errors.New("directory: organization id must be positive")
	}
	if err := validateOrgQuotas(q); err != nil {
		return false, err
	}
	res, err := d.db.Exec(
		`UPDATE orgs SET
		   max_users = ?, max_domains = ?, max_shared_mailboxes = ?,
		   max_mlists = ?, max_storage_mb = ?, max_daily_sends = ?
		 WHERE id = ?`,
		q.MaxUsers, q.MaxDomains, q.MaxSharedMailboxes,
		q.MaxMLists, q.MaxStorageMB, q.MaxDailySends, orgID,
	)
	if err != nil {
		return false, err
	}
	return d.updateFound(res, orgExistsQuery, orgID)
}

// GetOrgUsage reads current domain, user, shared mailbox, mailing list,
// allocated quota, snapshot disk usage, and UTC daily send counts for orgID.
func (d *SQLDirectory) GetOrgUsage(orgID int64, now time.Time) (OrgUsage, error) {
	if orgID <= 0 {
		return OrgUsage{}, nil
	}
	return queryOrgUsage(d.db, orgID, now)
}

// GetOrgQuotaStatus returns configured limits alongside live usage for orgID.
func (d *SQLDirectory) GetOrgQuotaStatus(orgID int64, now time.Time) (OrgQuotaStatus, bool, error) {
	quotas, found, err := d.GetOrgQuotas(orgID)
	if err != nil || !found {
		return OrgQuotaStatus{}, found, err
	}
	usage, err := d.GetOrgUsage(orgID, now)
	if err != nil {
		return OrgQuotaStatus{}, false, err
	}
	return OrgQuotaStatus{OrgID: orgID, Quotas: quotas, Usage: usage}, true, nil
}

func queryOrgUsage(q rowQuerier, orgID int64, now time.Time) (OrgUsage, error) {
	var u OrgUsage
	if err := q.QueryRow(`SELECT COUNT(*) FROM domains WHERE org_id = ?`, orgID).Scan(&u.Domains); err != nil {
		return OrgUsage{}, err
	}
	users, shared, allocKB, err := queryOrgUserTotals(q, `d.org_id = ?`, orgID)
	if err != nil {
		return OrgUsage{}, err
	}
	u.Users, u.SharedMailboxes, u.AllocatedStorageKB = users, shared, allocKB
	if err := q.QueryRow(
		`SELECT COUNT(*) FROM mlists m JOIN domains d ON d.id = m.domain_id WHERE d.org_id = ?`, orgID,
	).Scan(&u.MLists); err != nil {
		return OrgUsage{}, err
	}
	usedBytes, err := queryLatestOrgSnapshotBytes(q, orgID)
	if err != nil {
		return OrgUsage{}, err
	}
	u.SnapshotUsedBytes = usedBytes
	day := now.UTC().Format("2006-01-02")
	err = q.QueryRow(`SELECT sent_count FROM org_daily_sends WHERE org_id = ? AND day_utc = ?`, orgID, day).Scan(&u.DailySendsUTC)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return OrgUsage{}, err
	}
	return u, nil
}

func queryOrgUserTotals(q rowQuerier, whereClause string, arg int64) (users, shared, allocKB int64, err error) {
	query := `SELECT
		COALESCE(SUM(CASE WHEN u.display_type = ? AND (u.address_status & ?) <> ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN u.display_type = ? AND (u.address_status & ?) = ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(u.allocated_storage_kb), 0)
	  FROM users u
	  JOIN domains d ON d.id = u.domain_id
	 WHERE ` + whereClause
	err = q.QueryRow(query, dtMailuser, afUserMask, afUserSharedMbox, dtMailuser, afUserMask, afUserSharedMbox, arg).
		Scan(&users, &shared, &allocKB)
	return users, shared, allocKB, err
}

func queryLatestOrgSnapshotBytes(q rowQuerier, orgID int64) (int64, error) {
	var used int64
	err := q.QueryRow(
		`SELECT COALESCE(SUM(used_bytes), 0)
		   FROM storage_usage_snapshots
		  WHERE org_id = ?
		    AND snapshot_date = (SELECT MAX(snapshot_date) FROM storage_usage_snapshots WHERE org_id = ?)`,
		orgID, orgID,
	).Scan(&used)
	return used, err
}

func queryLatestDomainSnapshotBytes(q rowQuerier, domainID int64) (int64, error) {
	var used int64
	err := q.QueryRow(
		`SELECT COALESCE(SUM(used_bytes), 0)
		   FROM storage_usage_snapshots
		  WHERE domain_id = ?
		    AND snapshot_date = (SELECT MAX(snapshot_date) FROM storage_usage_snapshots WHERE domain_id = ?)`,
		domainID, domainID,
	).Scan(&used)
	return used, err
}

func seatCountsForUser(status, displayType int) (users, shared int64) {
	if displayType != dtMailuser {
		return 0, 0
	}
	if status&afUserMask == afUserSharedMbox {
		return 0, 1
	}
	return 1, 0
}

func checkQuotaCap(orgID int64, resource string, limit, current, requested int64) error {
	if limit <= 0 || requested <= 0 {
		return nil
	}
	if current+requested > limit {
		return &OrgQuotaError{
			Resource:  resource,
			OrgID:     orgID,
			Limit:     limit,
			Current:   current,
			Requested: requested,
		}
	}
	return nil
}

func txDomainOrgID(tx *sql.Tx, domainID int64) (int64, error) {
	var orgID int64
	err := tx.QueryRow(`SELECT org_id FROM domains WHERE id = ?`, domainID).Scan(&orgID)
	if err != nil {
		return 0, err
	}
	return orgID, nil
}

func checkOrgUserSeatTx(tx *sql.Tx, domainID, addUsers, addShared int64) error {
	if addUsers <= 0 && addShared <= 0 {
		return nil
	}
	orgID, quotas, active, err := loadActiveOrgSeatQuotasTx(tx, domainID)
	if err != nil || !active {
		return err
	}
	users, shared, _, err := queryOrgUserTotals(tx, `d.org_id = ?`, orgID)
	if err != nil {
		return err
	}
	if err := checkQuotaCap(orgID, "users", quotas.MaxUsers, users, addUsers); err != nil {
		return err
	}
	return checkQuotaCap(orgID, "shared_mailboxes", quotas.MaxSharedMailboxes, shared, addShared)
}

func loadActiveOrgSeatQuotasTx(tx *sql.Tx, domainID int64) (int64, OrgQuotas, bool, error) {
	orgID, err := txDomainOrgID(tx, domainID)
	if err != nil || orgID <= 0 {
		return 0, OrgQuotas{}, false, err
	}
	quotas, found, err := queryOrgQuotas(tx, orgID, true)
	if err != nil || !found {
		return 0, OrgQuotas{}, false, err
	}
	return orgID, quotas, quotas.MaxUsers > 0 || quotas.MaxSharedMailboxes > 0, nil
}

func checkOrgMListSeatTx(tx *sql.Tx, domainID int64) error {
	orgID, err := txDomainOrgID(tx, domainID)
	if err != nil || orgID <= 0 {
		return err
	}
	quotas, found, err := queryOrgQuotas(tx, orgID, true)
	if err != nil || !found || quotas.MaxMLists <= 0 {
		return err
	}
	var current int64
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM mlists m JOIN domains d ON d.id = m.domain_id WHERE d.org_id = ?`, orgID,
	).Scan(&current); err != nil {
		return err
	}
	return checkQuotaCap(orgID, "mlists", quotas.MaxMLists, current, 1)
}

func checkOrgDomainAttachTx(tx *sql.Tx, domainID, orgID int64) error {
	if orgID <= 0 {
		return nil
	}
	quotas, found, err := queryOrgQuotas(tx, orgID, true)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("directory: organization %d not found", orgID)
	}
	usage, err := queryOrgUsage(tx, orgID, time.Now().UTC())
	if err != nil {
		return err
	}
	return checkDomainTotalsAgainstQuotas(tx, domainID, orgID, quotas, usage)
}

func checkDomainTotalsAgainstQuotas(tx *sql.Tx, domainID, orgID int64, quotas OrgQuotas, usage OrgUsage) error {
	if err := checkQuotaCap(orgID, "domains", quotas.MaxDomains, usage.Domains, 1); err != nil {
		return err
	}
	domUsers, domShared, domAllocKB, err := queryOrgUserTotals(tx, `u.domain_id = ?`, domainID)
	if err != nil {
		return err
	}
	if err := checkQuotaCap(orgID, "users", quotas.MaxUsers, usage.Users, domUsers); err != nil {
		return err
	}
	if err := checkQuotaCap(orgID, "shared_mailboxes", quotas.MaxSharedMailboxes, usage.SharedMailboxes, domShared); err != nil {
		return err
	}
	if err := checkDomainMListsAndStorage(tx, domainID, orgID, quotas, usage, domAllocKB); err != nil {
		return err
	}
	return nil
}

func checkDomainMListsAndStorage(tx *sql.Tx, domainID, orgID int64, quotas OrgQuotas, usage OrgUsage, domAllocKB int64) error {
	var domMLists int64
	if err := tx.QueryRow(`SELECT COUNT(*) FROM mlists WHERE domain_id = ?`, domainID).Scan(&domMLists); err != nil {
		return err
	}
	if err := checkQuotaCap(orgID, "mlists", quotas.MaxMLists, usage.MLists, domMLists); err != nil {
		return err
	}
	if quotas.MaxStorageMB <= 0 {
		return nil
	}
	if err := checkQuotaCap(orgID, "storage_mb", quotas.MaxStorageMB*1024, usage.AllocatedStorageKB, domAllocKB); err != nil {
		return err
	}
	domUsedBytes, err := queryLatestDomainSnapshotBytes(tx, domainID)
	if err != nil {
		return err
	}
	return checkQuotaCap(orgID, "storage_mb", quotas.MaxStorageMB*1024*1024, usage.SnapshotUsedBytes, domUsedBytes)
}

func (d *SQLDirectory) orgIDForEmail(email string) (int64, error) {
	dom := addrDomain(strings.ToLower(strings.TrimSpace(email)))
	if dom == "" {
		return 0, nil
	}
	var orgID int64
	err := d.db.QueryRow(`SELECT org_id FROM domains WHERE domainname = ?`, dom).Scan(&orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return orgID, err
}

// CheckOrgStorageQuotaForNewUser checks whether adding a mailbox with initialStorageKB
// would push its domain's organization past max_storage_mb.
func (d *SQLDirectory) CheckOrgStorageQuotaForNewUser(email string, initialStorageKB int64) error {
	if initialStorageKB < 0 {
		return errors.New("directory: storage quota cannot be negative")
	}
	if initialStorageKB == 0 {
		return nil
	}
	orgID, err := d.orgIDForEmail(email)
	if err != nil || orgID <= 0 {
		return err
	}
	quotas, found, err := d.GetOrgQuotas(orgID)
	if err != nil || !found || quotas.MaxStorageMB <= 0 {
		return err
	}
	_, _, allocKB, err := queryOrgUserTotals(d.db, `d.org_id = ?`, orgID)
	if err != nil {
		return err
	}
	return checkQuotaCap(orgID, "storage_mb", quotas.MaxStorageMB*1024, allocKB, initialStorageKB)
}

// SetUserAllocatedQuotaKB validates and updates a user's centrally tracked
// allocated storage quota (KiB). Decreasing or keeping the existing quota is
// always allowed even when an org sits above a lowered cap.
func (d *SQLDirectory) SetUserAllocatedQuotaKB(username string, storageKB int64) error {
	return d.setUserAllocatedQuotaBy(`u.username = ?`, strings.ToLower(strings.TrimSpace(username)), storageKB)
}

// SetUserAllocatedQuotaKBByMaildir updates allocated_storage_kb for the account
// owning maildir so bulk CSV provisioning honors organization storage caps.
func (d *SQLDirectory) SetUserAllocatedQuotaKBByMaildir(maildir string, storageKB int64) error {
	return d.setUserAllocatedQuotaBy(`u.maildir = ?`, strings.TrimSpace(maildir), storageKB)
}

func (d *SQLDirectory) setUserAllocatedQuotaBy(whereClause, value string, storageKB int64) (err error) {
	if storageKB < 0 || storageKB > math.MaxUint32 {
		return fmt.Errorf("directory: storage quota must be between 0 and %d KiB", math.MaxUint32)
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	var userID, orgID, oldKB int64
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	err = tx.QueryRow(
		`SELECT u.id, d.org_id, u.allocated_storage_kb
		   FROM users u JOIN domains d ON d.id = u.domain_id
		  WHERE `+whereClause+` FOR UPDATE`, value).Scan(&userID, &orgID, &oldKB)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := checkAllocatedStorageIncreaseTx(tx, orgID, oldKB, storageKB); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE users SET allocated_storage_kb = ? WHERE id = ?`, storageKB, userID); err != nil {
		return err
	}
	return tx.Commit()
}

func checkAllocatedStorageIncreaseTx(tx *sql.Tx, orgID, oldKB, newKB int64) error {
	if orgID <= 0 || newKB <= oldKB {
		return nil
	}
	quotas, found, err := queryOrgQuotas(tx, orgID, true)
	if err != nil || !found || quotas.MaxStorageMB <= 0 {
		return err
	}
	_, _, allocKB, err := queryOrgUserTotals(tx, `d.org_id = ?`, orgID)
	if err != nil {
		return err
	}
	return checkQuotaCap(orgID, "storage_mb", quotas.MaxStorageMB*1024, allocKB-oldKB, newKB)
}

// IsOrgOverStorageLimit reports whether the latest storage_usage_snapshots sum
// for email's organization meets or exceeds max_storage_mb.
func (d *SQLDirectory) IsOrgOverStorageLimit(email string) (bool, error) {
	orgID, err := d.orgIDForEmail(email)
	if err != nil || orgID <= 0 {
		return false, err
	}
	quotas, found, err := d.GetOrgQuotas(orgID)
	if err != nil || !found || quotas.MaxStorageMB <= 0 {
		return false, err
	}
	usedBytes, err := queryLatestOrgSnapshotBytes(d.db, orgID)
	if err != nil {
		return false, err
	}
	return usedBytes >= quotas.MaxStorageMB*1024*1024, nil
}

// TryConsumeOrgDailySend atomically increments the sender org's UTC-day external
// recipient counter, returning ErrOrgDailySendLimit when max_daily_sends would
// be exceeded.
func (d *SQLDirectory) TryConsumeOrgDailySend(from string, externalCount int, now time.Time) (err error) {
	if externalCount <= 0 {
		return nil
	}
	orgID, err := d.orgIDForEmail(from)
	if err != nil || orgID <= 0 {
		return err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if err := consumeOrgDailySendTx(tx, orgID, externalCount, now.UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

func consumeOrgDailySendTx(tx *sql.Tx, orgID int64, externalCount int, now time.Time) error {
	quotas, found, err := queryOrgQuotas(tx, orgID, true)
	if err != nil || !found || quotas.MaxDailySends <= 0 {
		return err
	}
	day := now.Format("2006-01-02")
	if _, err := tx.Exec(
		`INSERT INTO org_daily_sends (org_id, day_utc, sent_count, updated_at)
		 VALUES (?, ?, 0, ?)
		 ON DUPLICATE KEY UPDATE org_id = org_id`,
		orgID, day, now.Unix()); err != nil {
		return err
	}
	var current int64
	if err := tx.QueryRow(
		`SELECT sent_count FROM org_daily_sends WHERE org_id = ? AND day_utc = ? FOR UPDATE`,
		orgID, day,
	).Scan(&current); err != nil {
		return err
	}
	if err := checkQuotaCap(orgID, "daily_sends", quotas.MaxDailySends, current, int64(externalCount)); err != nil {
		return err
	}
	_, err = tx.Exec(
		`UPDATE org_daily_sends SET sent_count = sent_count + ?, updated_at = ? WHERE org_id = ? AND day_utc = ?`,
		externalCount, now.Unix(), orgID, day)
	return err
}

// RefundOrgDailySend decrements an org's UTC-day counter (clamped at 0) when a
// pre-counted send fails before relaying.
func (d *SQLDirectory) RefundOrgDailySend(from string, externalCount int, now time.Time) error {
	if externalCount <= 0 {
		return nil
	}
	orgID, err := d.orgIDForEmail(from)
	if err != nil || orgID <= 0 {
		return err
	}
	day := now.UTC().Format("2006-01-02")
	_, err = d.db.Exec(
		`UPDATE org_daily_sends
		    SET sent_count = CASE WHEN sent_count > ? THEN sent_count - ? ELSE 0 END,
		        updated_at = ?
		  WHERE org_id = ? AND day_utc = ?`,
		externalCount, externalCount, now.UTC().Unix(), orgID, day)
	return err
}
