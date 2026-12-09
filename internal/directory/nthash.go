package directory

import (
	"database/sql"
	"encoding/hex"
	"strings"

	"hermex/internal/logging"
	"hermex/internal/ntlm"
)

// NTHashProvider supplies candidate 16-byte NTLM NT hashes for NTLMv2 RPC
// authentication while enforcing 2FA app-password and OAuth policies.
type NTHashProvider interface {
	NTHashes(user string) ([][16]byte, error)
}

func (d *SQLDirectory) wrapNTHash(context, password string) (string, error) {
	if password == "" {
		return "", nil
	}
	sum := ntlm.NTHash(password)
	return d.wrapKey(context, hex.EncodeToString(sum[:]))
}

func (d *SQLDirectory) unwrapNTHash(context, stored string) ([16]byte, bool, error) {
	if stored == "" {
		return [16]byte{}, false, nil
	}
	u, err := d.unwrapKey(context, stored)
	if err != nil {
		return [16]byte{}, false, err
	}
	raw, err := hex.DecodeString(u.plain)
	if err != nil || len(raw) != 16 {
		return [16]byte{}, false, nil
	}
	var out [16]byte
	copy(out[:], raw)
	return out, true, nil
}

func (d *SQLDirectory) backfillUserNTHash(row loginRow, password string) {
	if row.ntHash != "" || password == "" {
		return
	}
	wrapped, err := d.wrapNTHash(wrapUserNTHash, password)
	if err != nil || wrapped == "" {
		d.warn("directory.nt_hash_wrap.fail", err, logging.Fields{"user_id": row.id})
		return
	}
	res, err := d.db.Exec(`UPDATE users SET nt_hash = ? WHERE id = ? AND nt_hash = ''`, wrapped, row.id)
	if err != nil || res == nil {
		d.warn("directory.nt_hash_backfill.fail", err, logging.Fields{"user_id": row.id})
	}
}

func (d *SQLDirectory) backfillAppPassNTHash(appID int64, secret string) {
	if appID <= 0 || secret == "" {
		return
	}
	var existing string
	if err := d.db.QueryRow(`SELECT nt_hash FROM app_passwords WHERE id = ?`, appID).Scan(&existing); err != nil || existing != "" {
		return
	}
	wrapped, err := d.wrapNTHash(wrapAppPassNTHash, secret)
	if err != nil || wrapped == "" {
		d.warn("directory.apppass_nt_hash_wrap.fail", err, logging.Fields{"id": appID})
		return
	}
	res, err := d.db.Exec(`UPDATE app_passwords SET nt_hash = ? WHERE id = ? AND nt_hash = ''`, wrapped, appID)
	if err != nil || res == nil {
		d.warn("directory.apppass_nt_hash_backfill.fail", err, logging.Fields{"id": appID})
	}
}

func (d *SQLDirectory) hashUserCredentials(password string) (string, string, error) {
	hash, err := sqlCryptNewHash(password)
	if err != nil {
		return "", "", err
	}
	ntHash, err := d.wrapNTHash(wrapUserNTHash, password)
	if err != nil {
		return "", "", err
	}
	return hash, ntHash, nil
}

// NTHashes returns eligible wrapped/unwrapped NT hashes for user, enforcing
// account eligibility, forced password change, OAuth-only policy, and 2FA
// app-password isolation fail-closed.
func (d *SQLDirectory) NTHashes(user string) ([][16]byte, error) {
	login := strings.ToLower(strings.TrimSpace(user))
	row, twoFA, ok, err := d.ntHashAccountState(login)
	if err != nil || !ok {
		return nil, err
	}
	var out [][16]byte
	if !twoFA && len(row.externid) == 0 {
		h, hasHash, uErr := d.unwrapNTHash(wrapUserNTHash, row.ntHash)
		if uErr == nil && hasHash {
			out = append(out, h)
		}
	}
	appHashes, err := d.appPassNTHashes(row.id)
	if err != nil {
		return nil, err
	}
	return append(out, appHashes...), nil
}

func (d *SQLDirectory) ntHashAccountState(login string) (loginRow, bool, bool, error) {
	row, found, err := d.resolve(login)
	if err != nil || !found || !row.eligible() || row.mustChange {
		return loginRow{}, false, false, err
	}
	reqOAuth, err := d.DomainRequiresOAuth(login)
	if err != nil || reqOAuth {
		return loginRow{}, false, false, err
	}
	twoFA, err := SecondFactorEnabled(d, login)
	if err != nil {
		return loginRow{}, false, false, err
	}
	return row, twoFA, true, nil
}

func (d *SQLDirectory) appPassNTHashes(userID int64) (out [][16]byte, err error) {
	rows, err := d.db.Query(`SELECT nt_hash FROM app_passwords WHERE user_id = ? AND nt_hash != ''`, userID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var stored sql.NullString
		if scanErr := rows.Scan(&stored); scanErr != nil {
			return nil, scanErr
		}
		h, ok, uErr := d.unwrapNTHash(wrapAppPassNTHash, stored.String)
		if uErr == nil && ok {
			out = append(out, h)
		}
	}
	return out, rows.Err()
}
