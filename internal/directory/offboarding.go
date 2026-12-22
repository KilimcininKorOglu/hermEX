package directory

import (
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

// OffboardAdminRevokeSummary reports administrative privilege records cleared during offboarding.
type OffboardAdminRevokeSummary struct {
	AdminRoles int64 `json:"admin_roles"`
	UserRoles  int64 `json:"user_roles"`
	JITGrants  int64 `json:"jit_grants"`
}

// OffboardSecurityClearSummary reports second-factor and mobile push records cleared during offboarding.
type OffboardSecurityClearSummary struct {
	TOTPRecords    int64 `json:"totp_records"`
	WebAuthnCreds  int64 `json:"webauthn_credentials"`
	RecoveryCodes  int64 `json:"recovery_codes"`
	MobilePushDevs int64 `json:"mobile_push_devices"`
}

// RevokeAllUserAdminAccess deletes direct admin_roles, named user_roles, and
// revokes pending/active JIT grants for userID in one transaction.
func (d *SQLDirectory) RevokeAllUserAdminAccess(userID int64, email, actor string) (out OffboardAdminRevokeSummary, err error) {
	if userID <= 0 {
		uid, found, uErr := d.userIDFor(email)
		if uErr != nil || !found {
			return out, uErr
		}
		userID = uid
	}
	now := time.Now().Unix()
	note := "revoked by offboarding"
	actor = strings.ToLower(strings.TrimSpace(actor))
	tx, err := d.db.Begin()
	if err != nil {
		return out, err
	}
	defer rollbackTx(tx, &err)
	if out.AdminRoles, err = txExecRowsAffected(tx, `DELETE FROM admin_roles WHERE user_id = ?`, userID); err != nil {
		return out, err
	}
	if out.UserRoles, err = txExecRowsAffected(tx, `DELETE FROM user_roles WHERE user_id = ?`, userID); err != nil {
		return out, err
	}
	out.JITGrants, err = txExecRowsAffected(
		tx,
		`UPDATE jit_grants
		    SET status = ?, revoked_by = ?, revoked_at = ?, decision_note = ?, updated_at = ?
		  WHERE user_id = ? AND status IN (?, ?)`,
		JITStatusRevoked, actor, now, note, now, userID, JITStatusActive, JITStatusPending,
	)
	if err != nil {
		return out, err
	}
	return out, tx.Commit()
}

// ClearAllUser2FAAndPush removes TOTP secrets, WebAuthn credentials, shared
// recovery codes, and registered mobile push tokens for email in one transaction.
func (d *SQLDirectory) ClearAllUser2FAAndPush(email string) (out OffboardSecurityClearSummary, err error) {
	canon := strings.ToLower(strings.TrimSpace(email))
	uid, found, err := d.userIDFor(canon)
	if err != nil || !found {
		return out, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return out, err
	}
	defer rollbackTx(tx, &err)
	if out.TOTPRecords, err = txExecRowsAffected(tx, `DELETE FROM user_totp WHERE user_id = ?`, uid); err != nil {
		return out, err
	}
	if out.WebAuthnCreds, err = txExecRowsAffected(tx, `DELETE FROM user_webauthn_credentials WHERE user_id = ?`, uid); err != nil {
		return out, err
	}
	if out.RecoveryCodes, err = txExecRowsAffected(tx, `DELETE FROM user_totp_recovery WHERE user_id = ?`, uid); err != nil {
		return out, err
	}
	if out.MobilePushDevs, err = txExecRowsAffected(tx, `DELETE FROM mobile_push_devices WHERE username = ?`, canon); err != nil {
		return out, err
	}
	return out, tx.Commit()
}

// HideUserFromGAL merges mask bits (typically HideFromGAL|HideFromResolve) into
// the user's PR_ATTR_HIDDEN mask and recomputes users.hide_mask atomically.
func (d *SQLDirectory) HideUserFromGAL(username string, mask uint32) (changed bool, err error) {
	canon := strings.ToLower(strings.TrimSpace(username))
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	var userID int64
	if err = tx.QueryRow(`SELECT id FROM users WHERE username = ? FOR UPDATE`, canon).Scan(&userID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	props, err := loadUserHidePropsTx(tx, userID)
	if err != nil {
		return false, err
	}
	curMask := HideMask(props)
	nextMask := curMask | mask
	if nextMask == curMask {
		return false, tx.Commit()
	}
	if err = writeUserHideMaskTx(tx, userID, nextMask); err != nil {
		return false, err
	}
	if err = syncHideMask(tx, userID); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func txExecRowsAffected(tx *sql.Tx, query string, args ...any) (int64, error) {
	res, err := tx.Exec(query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// FormatHideMask formats a hide mask integer for logging/reporting.
func FormatHideMask(mask uint32) string {
	return strconv.FormatUint(uint64(mask), 10)
}
