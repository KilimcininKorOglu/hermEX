package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"
)

// PurgeDomain hard-removes a domain and everything scoped to it in one
// transaction, then (when deleteFiles is set) removes the on-disk mailboxes and
// the domain directory. It reports ok=false for an unknown id.
//
// The cascade mirrors the per-user delete done domain-wide. Foreign keys carry
// most of it: deleting the domain row cascades its users, and each user cascades
// its altnames, admin-role grants, named-role assignments, and properties; a
// distribution list's pseudo-user cascades its membership rows. The rows with no
// foreign key to a user (aliases, forwards, fetchmail entries) are removed
// explicitly first, while the users still exist to be matched; aliases are cleared
// from both ends, since one addressed INTO this domain belongs to a user elsewhere
// and no user-keyed delete would reach it. Role permissions
// scoped to this domain (DomainAdmin/DomainAdminRO with the domain's id) are
// removed too; an emptied role is left in place (harmless, admin-deletable), a
// deliberate, safe deviation from deleting it.
//
// File deletion happens only after the database transaction commits, so a
// storage error never leaves the directory half-purged. A path it cannot remove
// is reported with ok=true and an error wrapping ErrPurgeFilesRemain: the domain
// is gone, but its leftover files need an operator.
func (d *SQLDirectory) PurgeDomain(domainID int64, deleteFiles bool) (bool, error) {
	var homedir, domainname string
	var domainHS int
	err := d.db.QueryRow(`SELECT homedir, domainname, homeserver FROM domains WHERE id = ?`, domainID).Scan(&homedir, &domainname, &domainHS)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	held, err := d.DomainHasActiveLitigationHold(domainID, time.Now())
	if err != nil {
		return false, err
	}
	if held {
		return false, fmt.Errorf("%w: cannot purge domain %s", ErrLitigationHoldActive, domainname)
	}

	var targets []domainMaildirTarget
	if deleteFiles {
		if targets, err = d.domainMaildirTargets(domainID); err != nil {
			return false, err
		}
	}

	if err := d.purgeDomainTx(domainID, domainname); err != nil {
		return false, err
	}
	d.EmitWebhookEvent(WebhookEvent{
		EventType:  WebhookEventDirectoryDomainDeleted,
		DomainID:   domainID,
		DomainName: domainname,
		Actor:      "directory",
		Data:       map[string]any{"domain_id": domainID, "domain": domainname, "delete_files": deleteFiles},
	})
	if deleteFiles {
		if err := d.removePurgedDomainFiles(targets, domainHS, homedir); err != nil {
			return true, fmt.Errorf("%w: %w", ErrPurgeFilesRemain, err)
		}
	}
	return true, nil
}

// ErrPurgeFilesRemain marks a purge whose rows are gone but whose on-disk files
// could not all be removed.
var ErrPurgeFilesRemain = errors.New("directory: domain purged, but some of its files could not be removed")

type domainMaildirTarget struct {
	maildir    string
	homeserver int
}

// purgeDomainTx runs the whole cascade in one transaction, so a failure leaves
// the directory as it was.
func (d *SQLDirectory) purgeDomainTx(domainID int64, domainname string) (err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if err := purgeDomainRows(tx, domainID, domainname); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *SQLDirectory) removePurgedDomainFiles(targets []domainMaildirTarget, domainHS int, homedir string) error {
	var errs []error
	for _, t := range targets {
		if err := d.removeMaildirForNode(t.homeserver, t.maildir); err != nil {
			errs = append(errs, err)
		}
	}
	if homedir != "" {
		if err := d.removeDomainHomedirForNode(domainHS, homedir); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func removeDirStrict(path string) error {
	return os.RemoveAll(path)
}

func (d *SQLDirectory) domainMaildirTargets(domainID int64) (targets []domainMaildirTarget, err error) {
	rows, err := d.db.Query(
		`SELECT maildir, homeserver FROM users WHERE domain_id = ? AND maildir <> ''
		 UNION ALL
		 SELECT archive_maildir, homeserver FROM users WHERE domain_id = ? AND archive_maildir <> ''`,
		domainID, domainID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var t domainMaildirTarget
		if err := rows.Scan(&t.maildir, &t.homeserver); err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}
	return targets, rows.Err()
}

// purgeDomainRows deletes, in one transaction, every row scoped to the domain
// that no foreign key would carry away with it.
func purgeDomainRows(tx *sql.Tx, domainID int64, domainname string) error {
	const usersOfDomain = `SELECT username FROM users WHERE domain_id = ?`
	statements := []struct {
		query string
		args  []any
	}{
		{`DELETE FROM aliases WHERE mainname IN (` + usersOfDomain + `)`, []any{domainID}},
		// Also the aliases pointing INTO this domain from a user elsewhere. Those
		// are keyed by address string with no foreign key, so nothing above reaches
		// them, and each is reported by Identities as an address its owner may send
		// as: left behind, they would let an account in a surviving domain keep
		// claiming addresses in the one that was just removed.
		{`DELETE FROM aliases WHERE SUBSTRING_INDEX(aliasname, '@', -1) = ?`, []any{domainname}},
		{`DELETE FROM masked_emails WHERE domain_id = ? OR user_id IN (SELECT id FROM users WHERE domain_id = ?)`, []any{domainID, domainID}},
		{`DELETE FROM forwards WHERE username IN (` + usersOfDomain + `)`, []any{domainID}},
		{`DELETE FROM expiring_grants WHERE domain_id = ? OR owner_username IN (` + usersOfDomain + `)`, []any{domainID, domainID}},
		{`DELETE FROM fetchmail WHERE mailbox IN (` + usersOfDomain + `)`, []any{domainID}},
		{`DELETE FROM mlists WHERE domain_id = ?`, []any{domainID}},
		{`DELETE FROM role_permissions WHERE permission IN (?, ?) AND params = ?`,
			[]any{PermDomainAdmin, PermDomainAdminRO, strconv.FormatInt(domainID, 10)}},
		{`DELETE FROM create_defaults WHERE scope_id = ?`, []any{domainID}},
		{`DELETE FROM journal_rules WHERE scope_type = 'domain' AND scope_id = ?`, []any{domainID}},
		{`DELETE FROM litigation_holds WHERE target_type = 'domain' AND target_id = ?`, []any{domainID}},
		{`DELETE FROM litigation_holds WHERE target_type = 'user' AND target_id IN (SELECT id FROM users WHERE domain_id = ?)`, []any{domainID}},
		{`DELETE FROM dlp_incidents WHERE scope_type = 'domain' AND scope_id = ?`, []any{domainID}},
		{`DELETE FROM dlp_rules WHERE scope_type = 'domain' AND scope_id = ?`, []any{domainID}},
		{`DELETE FROM egress_pool_assignments WHERE scope_type = 'domain' AND scope_id = ?`, []any{domainID}},
		{`DELETE FROM migration_item_map WHERE job_id IN (SELECT id FROM migration_jobs WHERE domain_id = ?)`, []any{domainID}},
		{`DELETE FROM migration_jobs WHERE domain_id = ?`, []any{domainID}},
		{`DELETE FROM migration_batches WHERE domain_id = ?`, []any{domainID}},
		{`DELETE FROM migration_endpoints WHERE domain_id = ?`, []any{domainID}},
		{`DELETE FROM oab_oals WHERE oab_guid IN (SELECT oab_guid FROM oab_tenants WHERE scope_type = 'domain' AND scope_id = ?)`, []any{domainID}},
		{`DELETE FROM oab_tenants WHERE scope_type = 'domain' AND scope_id = ?`, []any{domainID}},
		{`DELETE FROM dkim_keys WHERE domain IN (SELECT alias_domain FROM domain_aliases WHERE target_domain_id = ?)`, []any{domainID}},
		{`DELETE FROM dkim_rotation_policies WHERE domain IN (SELECT alias_domain FROM domain_aliases WHERE target_domain_id = ?)`, []any{domainID}},
		{`DELETE FROM domain_dmarc_policies WHERE domain_id = ?`, []any{domainID}},
		{`DELETE FROM domain_spf_flattener WHERE domain_id = ?`, []any{domainID}},
		{`DELETE FROM central_signature_templates WHERE scope_type = 'domain' AND scope_id = ?`, []any{domainID}},
		{`DELETE FROM campaign_banners WHERE scope_type = 'domain' AND scope_id = ?`, []any{domainID}},
		{`DELETE FROM mail_merge_recipients WHERE job_id IN (SELECT id FROM mail_merge_jobs WHERE user_id IN (SELECT id FROM users WHERE domain_id = ?))`, []any{domainID}},
		{`DELETE FROM mail_merge_jobs WHERE user_id IN (SELECT id FROM users WHERE domain_id = ?)`, []any{domainID}},
		{`DELETE FROM branding_assets WHERE scope_type = 'domain' AND scope_id = ?`, []any{domainID}},
		{`DELETE FROM system_email_templates WHERE scope_type = 'domain' AND scope_id = ?`, []any{domainID}},
		{`DELETE FROM quota_warning_policies WHERE scope_type = 'domain' AND scope_id = ?`, []any{domainID}},
		{`DELETE FROM quota_warning_state WHERE user_email IN (` + usersOfDomain + `)`, []any{domainID}},
		{`DELETE FROM storage_usage_snapshots WHERE domain_id = ?`, []any{domainID}},
		{`DELETE FROM storage_attachment_stats WHERE domain_id = ?`, []any{domainID}},
		// Last: the domain row itself, whose foreign keys carry away the users and
		// domain_aliases rows.
		{`DELETE FROM domains WHERE id = ?`, []any{domainID}},
	}
	for _, s := range statements {
		if _, err := tx.Exec(s.query, s.args...); err != nil {
			return err
		}
	}
	return nil
}
