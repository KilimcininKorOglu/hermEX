package directory

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

const ssoProviderSelectCols = `
	id, slug, name, provider_type, enabled, webmail_enabled, admin_enabled,
	enforce_local_2fa, disable_password_login,
	issuer, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri, end_session_endpoint,
	client_id, client_secret, scopes, email_claim,
	saml_idp_entity_id, saml_sso_url, saml_slo_url, saml_idp_certs_pem,
	saml_sp_cert_pem, saml_sp_key_pem, saml_name_id_format, saml_email_attribute,
	saml_sign_requests, saml_want_assertions_signed, saml_metadata_url, created_at, updated_at`

func (d *SQLDirectory) wrapSSOProviderSecrets(p SSOProvider) (wrappedSecret, wrappedSPKey string, err error) {
	wrappedSecret, err = d.wrapKey(wrapSSOClientSecret, p.ClientSecret)
	if err != nil {
		return "", "", err
	}
	wrappedSPKey, err = d.wrapKey(wrapSSOSPKey, p.SAMLSPKeyPEM)
	if err != nil {
		return "", "", err
	}
	return wrappedSecret, wrappedSPKey, nil
}

func (d *SQLDirectory) scanSSOProvider(row interface{ Scan(...any) error }) (SSOProvider, error) {
	var p SSOProvider
	var rawSecret, rawSPKey string
	var en, wm, adm, l2fa, disPw, signReq, wantSigned int
	err := row.Scan(
		&p.ID, &p.Slug, &p.Name, &p.ProviderType, &en, &wm, &adm, &l2fa, &disPw,
		&p.Issuer, &p.AuthorizationEndpoint, &p.TokenEndpoint, &p.UserinfoEndpoint,
		&p.JWKSURI, &p.EndSessionEndpoint, &p.ClientID, &rawSecret, &p.Scopes, &p.EmailClaim,
		&p.SAMLIdPEntityID, &p.SAMLSSOURL, &p.SAMLSLOURL, &p.SAMLIdPCertsPEM,
		&p.SAMLSPCertPEM, &rawSPKey, &p.SAMLNameIDFormat, &p.SAMLEmailAttribute,
		&signReq, &wantSigned, &p.SAMLMetadataURL, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return SSOProvider{}, err
	}
	return d.populateDecodedProvider(p, rawSecret, rawSPKey, en, wm, adm, l2fa, disPw, signReq, wantSigned)
}

func (d *SQLDirectory) populateDecodedProvider(p SSOProvider, rawSecret, rawSPKey string, en, wm, adm, l2fa, disPw, signReq, wantSigned int) (SSOProvider, error) {
	sec, err := d.unwrapKey(wrapSSOClientSecret, rawSecret)
	if err != nil {
		return SSOProvider{}, err
	}
	spKey, err := d.unwrapKey(wrapSSOSPKey, rawSPKey)
	if err != nil {
		return SSOProvider{}, err
	}
	p.ClientSecret = sec.plain
	p.SAMLSPKeyPEM = spKey.plain
	p.Enabled = en != 0
	p.WebmailEnabled = wm != 0
	p.AdminEnabled = adm != 0
	p.EnforceLocal2FA = l2fa != 0
	p.DisablePasswordLogin = disPw != 0
	p.SAMLSignRequests = signReq != 0
	p.SAMLWantAssertionsSigned = wantSigned != 0
	return p, nil
}

// CreateSSOProvider inserts a new OIDC, OAuth 2.0, or SAML 2.0 SSO provider.
func (d *SQLDirectory) CreateSSOProvider(p SSOProvider) (int64, error) {
	if err := p.normalizeAndValidate(); err != nil {
		return 0, err
	}
	sec, spKey, err := d.wrapSSOProviderSecrets(p)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO sso_providers (
		   slug, name, provider_type, enabled, webmail_enabled, admin_enabled,
		   enforce_local_2fa, disable_password_login,
		   issuer, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri, end_session_endpoint,
		   client_id, client_secret, scopes, email_claim,
		   saml_idp_entity_id, saml_sso_url, saml_slo_url, saml_idp_certs_pem,
		   saml_sp_cert_pem, saml_sp_key_pem, saml_name_id_format, saml_email_attribute,
		   saml_sign_requests, saml_want_assertions_signed, saml_metadata_url, created_at, updated_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Slug, p.Name, p.ProviderType, boolInt(p.Enabled), boolInt(p.WebmailEnabled),
		boolInt(p.AdminEnabled), boolInt(p.EnforceLocal2FA), boolInt(p.DisablePasswordLogin),
		p.Issuer, p.AuthorizationEndpoint, p.TokenEndpoint, p.UserinfoEndpoint,
		p.JWKSURI, p.EndSessionEndpoint, p.ClientID, sec, p.Scopes, p.EmailClaim,
		p.SAMLIdPEntityID, p.SAMLSSOURL, p.SAMLSLOURL, p.SAMLIdPCertsPEM,
		p.SAMLSPCertPEM, spKey, p.SAMLNameIDFormat, p.SAMLEmailAttribute,
		boolInt(p.SAMLSignRequests), boolInt(p.SAMLWantAssertionsSigned), p.SAMLMetadataURL, now, now,
	)
	if isDuplicateKey(err) {
		return 0, ErrSSOProviderSlug
	}
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateSSOProvider updates an existing SSO provider; empty secrets keep existing values.
func (d *SQLDirectory) UpdateSSOProvider(p SSOProvider) (bool, error) {
	if err := p.normalizeAndValidate(); err != nil {
		return false, err
	}
	existing, found, err := d.GetSSOProvider(p.ID)
	if err != nil || !found {
		return false, err
	}
	if p.ClientSecret == "" {
		p.ClientSecret = existing.ClientSecret
	}
	if p.SAMLSPCertPEM == "" {
		p.SAMLSPCertPEM = existing.SAMLSPCertPEM
	}
	if p.SAMLSPKeyPEM == "" {
		p.SAMLSPKeyPEM = existing.SAMLSPKeyPEM
	}
	return d.execSSOProviderUpdate(p)
}

func (d *SQLDirectory) execSSOProviderUpdate(p SSOProvider) (bool, error) {
	sec, spKey, err := d.wrapSSOProviderSecrets(p)
	if err != nil {
		return false, err
	}
	now := time.Now().Unix()
	_, err = d.db.Exec(
		`UPDATE sso_providers
		    SET slug = ?, name = ?, provider_type = ?, enabled = ?, webmail_enabled = ?, admin_enabled = ?,
		        enforce_local_2fa = ?, disable_password_login = ?,
		        issuer = ?, authorization_endpoint = ?, token_endpoint = ?, userinfo_endpoint = ?, jwks_uri = ?, end_session_endpoint = ?,
		        client_id = ?, client_secret = ?, scopes = ?, email_claim = ?,
		        saml_idp_entity_id = ?, saml_sso_url = ?, saml_slo_url = ?, saml_idp_certs_pem = ?,
		        saml_sp_cert_pem = ?, saml_sp_key_pem = ?, saml_name_id_format = ?, saml_email_attribute = ?,
		        saml_sign_requests = ?, saml_want_assertions_signed = ?, saml_metadata_url = ?, updated_at = ?
		  WHERE id = ?`,
		p.Slug, p.Name, p.ProviderType, boolInt(p.Enabled), boolInt(p.WebmailEnabled),
		boolInt(p.AdminEnabled), boolInt(p.EnforceLocal2FA), boolInt(p.DisablePasswordLogin),
		p.Issuer, p.AuthorizationEndpoint, p.TokenEndpoint, p.UserinfoEndpoint,
		p.JWKSURI, p.EndSessionEndpoint, p.ClientID, sec, p.Scopes, p.EmailClaim,
		p.SAMLIdPEntityID, p.SAMLSSOURL, p.SAMLSLOURL, p.SAMLIdPCertsPEM,
		p.SAMLSPCertPEM, spKey, p.SAMLNameIDFormat, p.SAMLEmailAttribute,
		boolInt(p.SAMLSignRequests), boolInt(p.SAMLWantAssertionsSigned), p.SAMLMetadataURL, now, p.ID,
	)
	if isDuplicateKey(err) {
		return false, ErrSSOProviderSlug
	}
	return err == nil, err
}

// GetSSOProvider fetches one SSO provider by primary key id.
func (d *SQLDirectory) GetSSOProvider(id int64) (SSOProvider, bool, error) {
	row := d.db.QueryRow(`SELECT `+ssoProviderSelectCols+` FROM sso_providers WHERE id = ?`, id)
	p, err := d.scanSSOProvider(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SSOProvider{}, false, nil
	}
	if err != nil {
		return SSOProvider{}, false, err
	}
	return p, true, nil
}

// GetSSOProviderBySlug fetches one SSO provider by its URL slug.
func (d *SQLDirectory) GetSSOProviderBySlug(slug string) (SSOProvider, bool, error) {
	clean := strings.ToLower(strings.TrimSpace(slug))
	row := d.db.QueryRow(`SELECT `+ssoProviderSelectCols+` FROM sso_providers WHERE slug = ?`, clean)
	p, err := d.scanSSOProvider(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SSOProvider{}, false, nil
	}
	if err != nil {
		return SSOProvider{}, false, err
	}
	return p, true, nil
}

// ListSSOProviders returns every configured SSO provider ordered by name.
func (d *SQLDirectory) ListSSOProviders() (out []SSOProvider, err error) {
	rows, err := d.db.Query(`SELECT ` + ssoProviderSelectCols + ` FROM sso_providers ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		p, scanErr := d.scanSSOProvider(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListEnabledSSOProviders lists active SSO providers enabled for the target portal.
func (d *SQLDirectory) ListEnabledSSOProviders(target string) (out []SSOProvider, err error) {
	col := "webmail_enabled"
	if target == SSOTargetAdmin {
		col = "admin_enabled"
	} else if !validSSOTarget(target) {
		return nil, errors.New("directory: invalid sso target")
	}
	rows, err := d.db.Query(
		`SELECT ` + ssoProviderSelectCols + ` FROM sso_providers WHERE enabled = 1 AND ` + col + ` = 1 ORDER BY name, id`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		p, scanErr := d.scanSSOProvider(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteSSOProvider deletes an SSO provider by id (cascading bindings, states, sessions).
func (d *SQLDirectory) DeleteSSOProvider(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM sso_providers WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// BindSSODomain attaches one mail domain to an SSOProvider.
func (d *SQLDirectory) BindSSODomain(b SSODomainBinding) (int64, error) {
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO sso_domain_bindings (domain_id, provider_id, enforce_sso, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		b.DomainID, b.ProviderID, boolInt(b.EnforceSSO), boolInt(b.Enabled), now, now,
	)
	if isDuplicateKey(err) {
		return 0, ErrSSODomainBound
	}
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateSSODomainBinding updates an existing domain SSO binding.
func (d *SQLDirectory) UpdateSSODomainBinding(b SSODomainBinding) (bool, error) {
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`UPDATE sso_domain_bindings
		    SET provider_id = ?, enforce_sso = ?, enabled = ?, updated_at = ?
		  WHERE id = ?`,
		b.ProviderID, boolInt(b.EnforceSSO), boolInt(b.Enabled), now, b.ID,
	)
	if err != nil {
		return false, err
	}
	return confirmSSOBindingUpdated(res, d.db, b.ID)
}

func confirmSSOBindingUpdated(res sql.Result, db *sql.DB, id int64) (bool, error) {
	n, err := res.RowsAffected()
	if err != nil || n > 0 {
		return n > 0, err
	}
	var one int
	if err := db.QueryRow(`SELECT 1 FROM sso_domain_bindings WHERE id = ?`, id).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// GetSSODomainBinding fetches one domain SSO binding by id.
func (d *SQLDirectory) GetSSODomainBinding(id int64) (SSODomainBinding, bool, error) {
	var b SSODomainBinding
	var enf, en int
	err := d.db.QueryRow(
		`SELECT b.id, b.domain_id, d.domainname, b.provider_id, p.slug, p.name, p.provider_type,
		        b.enforce_sso, b.enabled, b.created_at, b.updated_at
		   FROM sso_domain_bindings b
		   JOIN domains d ON d.id = b.domain_id
		   JOIN sso_providers p ON p.id = b.provider_id
		  WHERE b.id = ?`, id,
	).Scan(
		&b.ID, &b.DomainID, &b.Domain, &b.ProviderID, &b.ProviderSlug,
		&b.ProviderName, &b.ProviderType, &enf, &en, &b.CreatedAt, &b.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return SSODomainBinding{}, false, nil
	}
	if err != nil {
		return SSODomainBinding{}, false, err
	}
	b.EnforceSSO = enf != 0
	b.Enabled = en != 0
	return b, true, nil
}

// ListSSODomainBindings returns domain SSO bindings (filtered by domainID > 0 when given).
func (d *SQLDirectory) ListSSODomainBindings(domainID int64) (out []SSODomainBinding, err error) {
	q := `SELECT b.id, b.domain_id, d.domainname, b.provider_id, p.slug, p.name, p.provider_type,
	             b.enforce_sso, b.enabled, b.created_at, b.updated_at
	        FROM sso_domain_bindings b
	        JOIN domains d ON d.id = b.domain_id
	        JOIN sso_providers p ON p.id = b.provider_id`
	var args []any
	if domainID > 0 {
		q += ` WHERE b.domain_id = ?`
		args = append(args, domainID)
	}
	q += ` ORDER BY d.domainname`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var b SSODomainBinding
		var enf, en int
		if err := rows.Scan(
			&b.ID, &b.DomainID, &b.Domain, &b.ProviderID, &b.ProviderSlug,
			&b.ProviderName, &b.ProviderType, &enf, &en, &b.CreatedAt, &b.UpdatedAt,
		); err != nil {
			return nil, err
		}
		b.EnforceSSO = enf != 0
		b.Enabled = en != 0
		out = append(out, b)
	}
	return out, rows.Err()
}

// DeleteSSODomainBinding deletes one domain SSO binding by id.
func (d *SQLDirectory) DeleteSSODomainBinding(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM sso_domain_bindings WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// LookupSSODomainPolicy resolves the active SSO binding policy for an email address
// or bare domain name.
func (d *SQLDirectory) LookupSSODomainPolicy(addrOrDomain string) (SSODomainPolicy, error) {
	dom := strings.ToLower(strings.TrimSpace(addrOrDomain))
	if at := strings.LastIndexByte(dom, '@'); at >= 0 {
		dom = dom[at+1:]
	}
	if dom == "" {
		return SSODomainPolicy{}, nil
	}
	var pol SSODomainPolicy
	var enf int
	err := d.db.QueryRow(
		`SELECT b.enforce_sso, p.id, p.slug, p.name, p.provider_type
		   FROM sso_domain_bindings b
		   JOIN domains d ON d.id = b.domain_id
		   JOIN sso_providers p ON p.id = b.provider_id
		  WHERE LOWER(d.domainname) = ? AND d.domain_status = 0 AND b.enabled = 1 AND p.enabled = 1
		  LIMIT 1`, dom,
	).Scan(&enf, &pol.ProviderID, &pol.ProviderSlug, &pol.ProviderName, &pol.ProviderType)
	if errors.Is(err, sql.ErrNoRows) {
		return SSODomainPolicy{}, nil
	}
	if err != nil {
		return SSODomainPolicy{}, err
	}
	pol.Bound = true
	pol.EnforceSSO = enf != 0
	return pol, nil
}

// IsPasswordLoginDisabledForPortal checks whether local password login is disabled
// globally via an enabled provider for the portal, or by domain SSO enforcement.
func (d *SQLDirectory) IsPasswordLoginDisabledForPortal(target, email string) (bool, error) {
	col := "webmail_enabled"
	if target == SSOTargetAdmin {
		col = "admin_enabled"
	} else if !validSSOTarget(target) {
		return false, errors.New("directory: invalid sso target")
	}
	var n int
	if err := d.db.QueryRow(
		`SELECT COUNT(*) FROM sso_providers WHERE enabled = 1 AND ` + col + ` = 1 AND disable_password_login = 1`,
	).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	if target == SSOTargetWebmail && strings.TrimSpace(email) != "" {
		pol, err := d.LookupSSODomainPolicy(email)
		if err != nil {
			return false, err
		}
		if pol.Bound && pol.EnforceSSO {
			return true, nil
		}
	}
	return false, nil
}

// ResolveActiveUserForSSO looks up an existing, eligible hermEX mailbox account by
// email or alias without ever auto-creating accounts (no JIT provisioning).
func (d *SQLDirectory) ResolveActiveUserForSSO(address string) (SSOUserResolution, bool, error) {
	clean := strings.ToLower(strings.TrimSpace(address))
	if clean == "" {
		return SSOUserResolution{}, false, nil
	}
	row, found, err := d.resolve(clean)
	if err != nil || !found || !row.eligible() {
		return SSOUserResolution{}, false, err
	}
	var canon string
	if err := d.db.QueryRow(`SELECT username FROM users WHERE id = ?`, row.id).Scan(&canon); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SSOUserResolution{}, false, nil
		}
		return SSOUserResolution{}, false, err
	}
	return SSOUserResolution{
		UserID:     row.id,
		Email:      strings.ToLower(strings.TrimSpace(canon)),
		Maildir:    d.storePath(row.maildir),
		MustChange: row.mustChange,
	}, true, nil
}

// CreateSSOAuthState saves one short-lived SSO authorization state in SQL.
func (d *SQLDirectory) CreateSSOAuthState(st SSOAuthState) error {
	_, err := d.db.Exec(
		`INSERT INTO sso_auth_states
		   (state_hash, provider_id, target, request_id, nonce, code_verifier, redirect_uri, next_path, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		st.StateHash, st.ProviderID, st.Target, st.RequestID, st.Nonce,
		st.CodeVerifier, st.RedirectURI, st.NextPath, st.ExpiresAt,
	)
	return err
}

// ConsumeSSOAuthState atomically reads and deletes an unexpired SSO auth state.
func (d *SQLDirectory) ConsumeSSOAuthState(stateHash string, providerID int64, target string, now int64) (out SSOAuthState, found bool, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return SSOAuthState{}, false, err
	}
	defer rollbackTx(tx, &err)

	var st SSOAuthState
	err = tx.QueryRow(
		`SELECT state_hash, provider_id, target, request_id, nonce, code_verifier, redirect_uri, next_path, expires_at
		   FROM sso_auth_states
		  WHERE state_hash = ? FOR UPDATE`, stateHash,
	).Scan(&st.StateHash, &st.ProviderID, &st.Target, &st.RequestID, &st.Nonce,
		&st.CodeVerifier, &st.RedirectURI, &st.NextPath, &st.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SSOAuthState{}, false, nil
	}
	if err != nil {
		return SSOAuthState{}, false, err
	}
	if _, err := tx.Exec(`DELETE FROM sso_auth_states WHERE state_hash = ?`, stateHash); err != nil {
		return SSOAuthState{}, false, err
	}
	if st.ProviderID != providerID || st.Target != target || st.ExpiresAt < now {
		if err := tx.Commit(); err != nil {
			return SSOAuthState{}, false, err
		}
		return SSOAuthState{}, false, nil
	}
	if err := tx.Commit(); err != nil {
		return SSOAuthState{}, false, err
	}
	return st, true, nil
}

// RecordSAMLAssertionReplay persists a consumed SAML Assertion ID to reject replays.
// Returns (true, nil) when recorded for the first time, or (false, nil) on duplicate.
func (d *SQLDirectory) RecordSAMLAssertionReplay(replayKey string, expiresAt int64) (bool, error) {
	_, err := d.db.Exec(
		`INSERT INTO sso_assertion_replays (replay_key, expires_at) VALUES (?, ?)`,
		replayKey, expiresAt,
	)
	if isDuplicateKey(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// SaveSSOSession stores a federated SSO session linked to a webmail or admin session JTI.
func (d *SQLDirectory) SaveSSOSession(sess SSOSession) error {
	hint, err := d.wrapKey(wrapSSOIDToken, sess.IDTokenHint)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err = d.db.Exec(
		`INSERT INTO sso_sessions
		   (session_jti, provider_id, target, user_id, user_email, saml_name_id, saml_name_id_format, saml_session_index, id_token_hint, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   saml_name_id = VALUES(saml_name_id),
		   saml_name_id_format = VALUES(saml_name_id_format),
		   saml_session_index = VALUES(saml_session_index),
		   id_token_hint = VALUES(id_token_hint),
		   expires_at = VALUES(expires_at)`,
		sess.SessionJTI, sess.ProviderID, sess.Target, sess.UserID,
		strings.ToLower(strings.TrimSpace(sess.UserEmail)),
		sess.SAMLNameID, sess.SAMLNameIDFormat, sess.SAMLSessionIndex,
		hint, sess.ExpiresAt, now,
	)
	return err
}

// GetSSOSession retrieves the SSO metadata tied to sessionJTI, if any.
func (d *SQLDirectory) GetSSOSession(sessionJTI string) (SSOSession, bool, error) {
	var s SSOSession
	var rawHint string
	err := d.db.QueryRow(
		`SELECT session_jti, provider_id, target, user_id, user_email,
		        saml_name_id, saml_name_id_format, saml_session_index, id_token_hint, expires_at, created_at
		   FROM sso_sessions WHERE session_jti = ?`, sessionJTI,
	).Scan(
		&s.SessionJTI, &s.ProviderID, &s.Target, &s.UserID, &s.UserEmail,
		&s.SAMLNameID, &s.SAMLNameIDFormat, &s.SAMLSessionIndex, &rawHint, &s.ExpiresAt, &s.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return SSOSession{}, false, nil
	}
	if err != nil {
		return SSOSession{}, false, err
	}
	unwrapped, err := d.unwrapKey(wrapSSOIDToken, rawHint)
	if err != nil {
		return SSOSession{}, false, err
	}
	s.IDTokenHint = unwrapped.plain
	return s, true, nil
}

// DeleteSSOSession removes one SSO session record by its session_jti.
func (d *SQLDirectory) DeleteSSOSession(sessionJTI string) error {
	_, err := d.db.Exec(`DELETE FROM sso_sessions WHERE session_jti = ?`, sessionJTI)
	return err
}

// TerminateSAMLSSOSessions revokes every hermEX session and SSO session matching an IdP SLO request.
func (d *SQLDirectory) TerminateSAMLSSOSessions(providerID int64, nameID, sessionIndex string) (int64, error) {
	jtis, targets, err := d.findMatchingSAMLSessions(providerID, nameID, sessionIndex)
	if err != nil || len(jtis) == 0 {
		return 0, err
	}
	var count int64
	for i := range jtis {
		if err := d.revokePortalSessionByJTI(targets[i], jtis[i]); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

func (d *SQLDirectory) findMatchingSAMLSessions(providerID int64, nameID, sessionIndex string) (jtis, targets []string, err error) {
	q := `SELECT session_jti, target FROM sso_sessions WHERE provider_id = ? AND saml_name_id = ?`
	args := []any{providerID, nameID}
	if strings.TrimSpace(sessionIndex) != "" {
		q += ` AND saml_session_index = ?`
		args = append(args, sessionIndex)
	}
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var jti, tgt string
		if scanErr := rows.Scan(&jti, &tgt); scanErr != nil {
			return nil, nil, scanErr
		}
		jtis = append(jtis, jti)
		targets = append(targets, tgt)
	}
	return jtis, targets, rows.Err()
}

func (d *SQLDirectory) revokePortalSessionByJTI(target, jti string) error {
	if target == SSOTargetAdmin {
		if _, err := d.db.Exec(`DELETE FROM admin_sessions WHERE jti = ?`, jti); err != nil {
			return err
		}
	} else {
		if _, err := d.db.Exec(`DELETE FROM webmail_sessions WHERE jti = ?`, jti); err != nil {
			return err
		}
	}
	_, err := d.db.Exec(`DELETE FROM sso_sessions WHERE session_jti = ?`, jti)
	return err
}

// PruneExpiredSSOData removes expired SSO auth states, SAML replay markers, and sessions.
func (d *SQLDirectory) PruneExpiredSSOData(now int64) (int64, error) {
	var total int64
	for _, stmt := range []string{
		`DELETE FROM sso_auth_states WHERE expires_at <= ?`,
		`DELETE FROM sso_assertion_replays WHERE expires_at <= ?`,
		`DELETE FROM sso_sessions WHERE expires_at <= ?`,
	} {
		res, err := d.db.Exec(stmt, now)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}
