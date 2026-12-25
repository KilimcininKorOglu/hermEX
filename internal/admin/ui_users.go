package admin

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/serve"
)

// uiAuthorized authorizes a UI state-changing request: a valid session, a
// matching CSRF header (the htmx double-submit), and full system authority. A
// read-only system administrator is refused here, they may view pages but not
// change state. On failure it writes an error response and returns ok=false.
func (s *Server) uiAuthorized(w http.ResponseWriter, r *http.Request) (claims, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return claims{}, false
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return claims{}, false
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden: requires a full system administrator", http.StatusForbidden)
		return claims{}, false
	}
	return cl, true
}

type accountWebAuthnRow struct {
	ID               int64
	Name             string
	RPID             string
	MatchesCurrentRP bool
	Synced           bool
	Created          stamp
	LastUsed         stamp
}

// handleUIChangePassword renders the self-service account page (password,
// passkeys, and time zone) for any logged-in administrator. It needs no
// system-admin scope because it only ever affects the caller's own account.
func (s *Server) handleUIChangePassword(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	data := map[string]any{"Nav": "changepassword", "CSRF": csrfCookieValue(r), "Login": cl.Login}
	s.addStoredZone(data, cl.Login)
	s.addAccountWebAuthn(data, r, cl)
	s.render(w, r, "change_password.html", data)
}

// handleUIAccountWebAuthnPanel returns the refreshed self-service WebAuthn card
// fragment for the logged-in administrator.
func (s *Server) handleUIAccountWebAuthnPanel(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	data := map[string]any{"CSRF": csrfCookieValue(r), "Login": cl.Login}
	s.addAccountWebAuthn(data, r, cl)
	s.render(w, r, "account-webauthn-panel", data)
}

func formatSelfWebAuthnRows(creds []selfWebAuthnCredJSON, c clock) (rows []accountWebAuthnRow, matchCount, otherCount int) {
	rows = make([]accountWebAuthnRow, 0, len(creds))
	for _, cr := range creds {
		var used stamp
		if cr.LastUsedAt > 0 {
			used = c.unix(cr.LastUsedAt)
		}
		if cr.MatchesCurrentRP {
			matchCount++
		} else if cr.RPID != "" {
			otherCount++
		}
		rows = append(rows, accountWebAuthnRow{
			ID:               cr.ID,
			Name:             cr.Name,
			RPID:             cr.RPID,
			MatchesCurrentRP: cr.MatchesCurrentRP,
			Synced:           cr.BackupEligible || cr.BackupState,
			Created:          c.unix(cr.CreatedAt),
			LastUsed:         used,
		})
	}
	return rows, matchCount, otherCount
}

func (s *Server) addAccountWebAuthn(data map[string]any, r *http.Request, cl claims) {
	_, waAvailable := s.webauthnStore()
	data["WebAuthnAvailable"] = waAvailable
	st, err := s.buildSelfWebAuthnStatus(r, cl)
	if err != nil {
		data["WebAuthnError"] = s.notice("accountWebAuthn.unread", err)
		return
	}
	rows, matchCount, otherCount := formatSelfWebAuthnRows(st.Credentials, requestClock(r))
	data["CurrentRPID"] = st.CurrentRPID
	data["PasswordStepUpRequired"] = st.PasswordStepUpRequired
	data["TOTPEnabled"] = st.TOTPEnabled
	data["RecoveryRemaining"] = st.RecoveryRemaining
	data["WebAuthnCreds"] = rows
	data["HasOtherRPCredsOnly"] = matchCount == 0 && otherCount > 0
}

// addStoredZone adds the caller's stored time zone to the account page. A failed
// read hides the form, because saving the empty field would clear the stored zone.
func (s *Server) addStoredZone(data map[string]any, login string) {
	store, ok := s.prefsStore()
	if !ok {
		data["ZoneError"] = "account.zoneUnread"
		return
	}
	p, _, err := store.GetUserPrefs(login)
	if err != nil {
		data["ZoneError"] = s.notice("account.zoneUnread", err)
		return
	}
	data["Timezone"] = p.Timezone
}

// handleUIChangePasswordSubmit changes the logged-in admin's own password after
// re-authenticating with the current one, then swaps in a result message. The
// account is the session's, never the form's, so a caller can only ever change
// their own password; a wrong current password reports an error rather than
// touching the stored one.
func (s *Server) handleUIChangePasswordSubmit(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	result := func(okFlag bool, msg string) {
		s.render(w, r, "change-password-result", map[string]any{"OK": okFlag, "Message": msg})
	}
	old, newpw := r.FormValue("old"), r.FormValue("new")
	if old == "" || newpw == "" {
		result(false, "changePassword.required")
		return
	}
	// The current password is checked under the sign-in throttle, so a stolen
	// session cannot guess the operator's password here without limit.
	addr := serve.ClientAddr(r)
	if !s.limiter.Allowed(addr, cl.Login) {
		w.WriteHeader(http.StatusTooManyRequests)
		result(false, "login.tooMany")
		return
	}
	if _, authed := s.dir.Authenticate(cl.Login, old); !authed {
		s.limiter.Fail(addr, cl.Login)
		result(false, "changePassword.wrongCurrent")
		return
	}
	s.limiter.Succeed(addr, cl.Login)
	if _, err := s.dir.SetPassword(cl.Login, newpw); err != nil {
		if m, short := shortPasswordNotice(err); short {
			result(false, m)
			return
		}
		result(false, s.notice("changePassword.failed", err))
		return
	}
	// The old password must stop working everywhere, including on browsers already
	// signed in with it. This ends the caller's own session too, so their next page
	// returns them to the sign-in form.
	s.revokeAllSessions(cl.Login)
	result(true, "changePassword.changed")
}

// handleUIUsers renders the users management page (system administrators only).
func (s *Server) handleUIUsers(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	users, err := s.dir.ListUsers()
	data := map[string]any{
		"Nav":        "users",
		"CSRF":       csrfCookieValue(r),
		"Users":      users,
		"UsersError": s.listFailure("what.users", err),
	}
	s.addUserCreateForm(data)
	s.render(w, r, "users.html", data)
}

// createDefaultsUnread is the message that replaces the new-user fields when the
// effective create defaults could not be read. Those fields would carry no service
// and no quota, and a user created from them would skip the defaults.
const createDefaultsUnread = "users.createDefaultsUnread"

// addUserCreateForm adds what the create form offers: the domains, and the per-user
// defaults of the first one, which the domain selector re-fetches when the admin
// picks another. When either could not be read, CreateError replaces the form.
func (s *Server) addUserCreateForm(data map[string]any) {
	domains, err := s.dir.ListDomains()
	if err != nil {
		data["CreateError"] = s.notice("users.domainsUnread", err)
		return
	}
	var initDomain int64
	if len(domains) > 0 {
		initDomain = domains[0].ID
	}
	rd, err := s.dir.EffectiveUserDefaults(initDomain)
	if err != nil {
		data["CreateError"] = s.notice(createDefaultsUnread, err)
		return
	}
	data["Domains"] = domains
	data["Fields"] = userCreateFieldsOf(rd)
}

// userCreateFields is the new-user form's pre-fillable section: the language, the
// six service toggles, and the three quotas in MiB (the form field names match the
// account-edit and quota forms so the same parsing applies).
type userCreateFields struct {
	Lang      string
	POP3IMAP  bool
	SMTP      bool
	ChgPasswd bool
	Web       bool
	EAS       bool
	DAV       bool
	Sieve     bool
	JMAP      bool
	StorageMB uint32
	ReceiveMB uint32
	SendMB    uint32
	ArchiveEn bool
	ArchiveMB uint32
}

// userCreateFieldsOf projects resolved create-defaults onto the form model,
// converting the KiB quotas to MiB for display.
func userCreateFieldsOf(rd directory.ResolvedUserDefaults) userCreateFields {
	return userCreateFields{
		Lang: rd.Lang, POP3IMAP: rd.POP3IMAP, SMTP: rd.SMTP, ChgPasswd: rd.ChgPasswd,
		Web: rd.Web, EAS: rd.EAS, DAV: rd.DAV, Sieve: rd.Sieve, JMAP: rd.JMAP,
		// #nosec G115 -- a quota the operator set, reported in MB from the KB the directory stores; no realistic quota reaches four petabytes
		StorageMB: uint32(rd.StorageKB / 1024),
		// #nosec G115 -- a quota the operator set, reported in MB from the KB the directory stores; no realistic quota reaches four petabytes
		ReceiveMB: uint32(rd.ReceiveKB / 1024),
		// #nosec G115 -- a quota the operator set, reported in MB from the KB the directory stores; no realistic quota reaches four petabytes
		SendMB:    uint32(rd.SendKB / 1024),
		ArchiveEn: rd.ArchiveEnabled,
		// #nosec G115 -- a quota the operator set, reported in MB from the KB the directory stores; no realistic quota reaches four petabytes
		ArchiveMB: uint32(rd.ArchiveQuotaKB / 1024),
	}
}

// handleUICreateUserDefaults returns the new-user form's pre-fillable section for a
// domain, so the domain selector can re-fill it when changed (htmx GET). When the
// domain's defaults could not be read it returns a section that reports it and
// marks the form, so a create from it is refused rather than made without them.
func (s *Server) handleUICreateUserDefaults(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	var id int64
	if raw := strings.TrimSpace(r.URL.Query().Get("domain")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			s.render(w, r, "user-create-fields-failed", s.notice(createDefaultsUnread, err))
			return
		}
		id = parsed
	}
	rd, err := s.dir.EffectiveUserDefaults(id)
	if err != nil {
		s.render(w, r, "user-create-fields-failed", s.notice(createDefaultsUnread, err))
		return
	}
	s.render(w, r, "user-create-fields", userCreateFieldsOf(rd))
}

// handleUICreateUser creates a user from the management form and returns the
// refreshed users panel for htmx to swap in; a validation or directory error is
// reported in the panel rather than failing the request.
func (s *Server) handleUICreateUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	local := strings.TrimSpace(r.PostFormValue("local"))
	domainID, domainIDErr := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("domain")), 10, 64)
	var errMsg string
	switch {
	case local == "" || r.PostFormValue("password") == "":
		errMsg = "users.credentialsRequired"
	case r.PostFormValue("defaults_unread") != "":
		errMsg = "users.defaultsUnreadRetry"
	case domainIDErr != nil:
		errMsg = "users.selectDomain"
	default:
		errMsg = s.createUIDomainUser(r, local, domainID)
	}
	users, err := s.dir.ListUsers()
	s.render(w, r, "users-panel", map[string]any{
		"Users": users, "UsersError": s.listFailure("what.users", err), "Error": errMsg,
	})

}

func (s *Server) createUIDomainUser(r *http.Request, local string, domainID int64) string {
	dd, found, derr := s.dir.GetDomain(domainID)
	if derr != nil {
		return s.notice(domainUnread, derr)
	}
	if !found {
		return "users.selectDomain"
	}
	props, nameErr := directory.InitialContactProps(
		r.PostFormValue("displayname"), r.PostFormValue("givenname"), r.PostFormValue("surname"), dd.Title,
	)
	if nameErr != nil {
		return "users.nameRequired"
	}
	return s.createUserWithDefaults(r, local+"@"+dd.Name, props)
}

// createUserWithDefaults creates the user, then applies the profile properties,
// per-user settings (language, the six service toggles, and the quotas) from
// the form. It returns an error message, or "" on success. The quota is applied
// only when a limit is set, so an unlimited account does not need its store
// opened at creation.
func (s *Server) createUserWithDefaults(r *http.Request, email string, props map[uint32]string) string {
	// The quota is checked before the account exists, so a bad entry never leaves
	// an account created without the limit the operator meant to give it.
	q, valid := quotaFromForm(r)
	if !valid {
		return "userDetail.quotaInvalid"
	}
	if err := s.dir.CheckOrgStorageQuotaForNewUser(email, int64(q.StorageKB)); err != nil {
		return s.notice("users.quotaFailed", err)
	}
	maildir := s.paths.MaildirFor(email)
	if _, err := s.dir.CreateUser(email, r.PostFormValue("password"), maildir); err != nil {
		if m, short := shortPasswordNotice(err); short {
			return m
		}
		return s.notice("users.createFailed", err)
	}
	if ok, perr := s.dir.SetUserProperties(email, props); perr != nil || !ok {
		return s.notice("users.profileFailed", perr)
	}
	cb := func(name string) bool { return r.PostFormValue(name) != "" }
	if _, err := s.dir.UpdateUser(email, directory.UserUpdate{
		Lang:     r.PostFormValue("lang"),
		POP3IMAP: cb("pop3_imap"), SMTP: cb("smtp"), ChgPasswd: cb("chgpasswd"),
		Web: cb("web"), EAS: cb("eas"), DAV: cb("dav"),
		Sieve: cb("sieve"), JMAP: cb("jmap"),
	}); err != nil {
		return s.notice("users.settingsFailed", err)
	}
	if cb("archive_enabled") {
		if _, aErr := s.dir.EnableUserArchive(email, s.archiveMaildirFor(email), "", archiveQuotaKBFromForm(r)); aErr != nil {
			return s.notice("onlineArchive.saveFailed", aErr)
		}
	}
	s.SendWelcomeEmail(email, props[directory.PropDisplayName])
	return s.applyCreatedUserQuota(email, maildir, q)
}

func (s *Server) applyCreatedUserQuota(email, maildir string, q objectstore.QuotaLimits) string {
	if q.SendKB == 0 && q.ReceiveKB == 0 && q.StorageKB == 0 {
		return ""
	}
	if err := s.dir.SetUserAllocatedQuotaKB(email, int64(q.StorageKB)); err != nil {
		return s.notice("users.quotaFailed", err)
	}
	if err := s.store.SetQuota(maildir, q); err != nil {
		return s.notice("users.quotaFailed", err)
	}
	return ""
}

// handleUIUserDetail renders one user's detail/edit page (system administrators
// only). The user is named in the path.
func (s *Server) handleUIUserDetail(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	failed := readFailures{}
	data := map[string]any{
		"Nav": "users", "CSRF": csrfCookieValue(r), "User": u, "Email": u.Username, "ReadFailed": failed,
	}
	if servers, sErr := s.dir.ListServers(); sErr == nil {
		data["Servers"] = servers
		data["HasSelectedServer"] = serverListHasID(servers, u.Homeserver)
	}
	s.addUserAddressing(data, failed, u.Username)
	s.addUserExpiringGrants(data, u.Username)
	s.addUserMailboxSettings(data, failed, u.Maildir, requestLang(r), requestZone(r))
	s.addUserArchiveAndRetention(data, failed, u.Username)
	s.addUserOpenPGP(data, u.Maildir, u.Username)
	s.addUserWebAuthn(data, u.Username)
	s.addUserGrants(data, failed, u.Maildir)
	s.addUserLists(data, u, requestClock(r))
	s.render(w, r, "user_detail.html", data)
}

// addUserAddressing fills the user detail forms kept in the directory: the
// alternative login names, the aliases, the forward, the contact details and the
// address-book visibility, and the spam threshold. A form whose value could not be
// read is hidden, because saving it would replace the stored value with an empty one.
func (s *Server) addUserAddressing(data map[string]any, failed readFailures, username string) {
	altnames, err := s.dir.ListAltnames(username)
	if s.noteRead(failed, "altnames", "what.altnames", err) {
		data["Altnames"] = strings.Join(altnames, "\n")
	}
	aliases, err := s.dir.ListAliasesFor(username)
	if s.noteRead(failed, "aliases", "what.aliases", err) {
		data["Aliases"] = strings.Join(aliases, "\n")
	}
	forward, err := s.forwardViewOf(username)
	if s.noteRead(failed, "forward", "what.forward", err) {
		data["Forward"] = forward
	}
	props, err := s.dir.GetUserProperties(username)
	if s.noteRead(failed, "properties", "what.properties", err) {
		data["Contact"], data["Hide"] = contactValues(props), hideViewOf(props)
	}
	threshold, err := s.dir.GetUserSpamThreshold(username)
	if s.noteRead(failed, "spam", "what.spamThreshold", err) {
		data["SpamThreshold"] = threshold
	}
}

// addUserMailboxSettings fills the user detail forms kept in the mailbox store: the
// out-of-office reply, the quota, the meeting handling, the sent-copy rule and the
// device policy. A form whose value could not be read is hidden.
func (s *Server) addUserMailboxSettings(data map[string]any, failed readFailures, maildir, lang string, loc *time.Location) {
	oof, err := s.store.GetOOFSettings(maildir)
	if s.noteRead(failed, "oof", "what.oof", err) {
		data["OOF"] = oofViewOf(oof, loc)
	}
	limits, used, err := s.store.GetQuota(maildir)
	if s.noteRead(failed, "quota", "what.quota", err) {
		data["Quota"] = quotaViewOf(limits, used, lang)
	}
	meeting, err := s.store.GetMeetingConfig(maildir)
	if s.noteRead(failed, "meeting", "what.meeting", err) {
		data["Meeting"] = meeting
	}
	sentCopy, err := s.store.GetSentCopyConfig(maildir)
	if s.noteRead(failed, "sentcopy", "what.sentCopy", err) {
		data["SentCopy"] = sentCopy
	}
	policy, err := s.store.GetSyncPolicy(maildir)
	if s.noteRead(failed, "policy", "what.userPolicy", err) {
		data["SyncPolicy"] = policyView(policy)
	}
	photo, pErr := s.store.GetUserPhoto(maildir)
	if s.noteRead(failed, "userphoto", "what.userPhoto", pErr) {
		data["HasUserPhoto"] = len(photo) > 0
	}
}

// addUserGrants fills the user detail forms that give other people access to the
// mailbox. A form whose list could not be read is hidden, because saving it would
// revoke every grant it did not show.
func (s *Server) addUserGrants(data map[string]any, failed readFailures, maildir string) {
	for _, g := range []struct {
		key, section, what string
		read               func(string) ([]string, error)
	}{
		{"Delegates", "delegates", "what.delegates", s.store.GetDelegates},
		{"StoreOwners", "storeowners", "what.storeOwners", s.store.GetStoreOwners},
		{"SendAs", "sendas", "what.sendAs", s.store.GetSendAs},
		{"SendOnBehalf", "sendonbehalf", "what.sendOnBehalf", s.store.GetSendOnBehalf},
	} {
		list, err := g.read(maildir)
		if s.noteRead(failed, g.section, g.what, err) {
			data[g.key] = strings.Join(list, "\n")
			if g.key == "Delegates" {
				s.addDelegateAccess(data, failed, maildir, list)
			}
			if g.key == "StoreOwners" && len(list) > 0 {
				s.addStoreOwnerAutoMap(data, failed, maildir, list)
			}
		}
	}
}

// delegateAccessRow is one delegate with the folder access they hold.
type delegateAccessRow struct {
	Grantee       string
	Access        string
	ReceiveCopies bool
	ViewPrivate   bool
	AutoMap       bool
}

type storeOwnerAutoMapRow struct {
	Grantee string
	AutoMap bool
}

// addDelegateAccess fills the access level each listed delegate holds on the
// delegate folders. Being on the list grants send-on-behalf only; this level is
// what opens the folders, so the panel shows and sets it beside the list.
func (s *Server) addDelegateAccess(data map[string]any, failed readFailures, maildir string, list []string) {
	access, err := s.store.GetDelegateAccess(maildir, list)
	if !s.noteRead(failed, "delegateaccess", "what.delegateAccess", err) {
		return
	}
	ds, dsErr := s.store.GetDelegateSettings(maildir)
	if s.noteRead(failed, "delegatesettings", "what.delegateSettings", dsErr) {
		data["DeliverMeetingRequests"] = ds.DeliverMeetingRequests
	}
	rows := make([]delegateAccessRow, 0, len(list))
	for _, g := range list {
		fl := ds.Flags[strings.ToLower(strings.TrimSpace(g))]
		rows = append(rows, delegateAccessRow{
			Grantee:       g,
			Access:        string(access[g]),
			ReceiveCopies: fl.ReceiveCopiesOfMeetingMessages,
			ViewPrivate:   fl.ViewPrivateItems,
			AutoMap:       fl.AutoMapEnabled(),
		})
	}
	data["DelegateAccess"] = rows
}

func (s *Server) addStoreOwnerAutoMap(data map[string]any, failed readFailures, maildir string, list []string) {
	ds, dsErr := s.store.GetDelegateSettings(maildir)
	if !s.noteRead(failed, "delegatesettings", "what.delegateSettings", dsErr) {
		return
	}
	rows := make([]storeOwnerAutoMapRow, 0, len(list))
	for _, o := range list {
		fl := ds.Flags[strings.ToLower(strings.TrimSpace(o))]
		rows = append(rows, storeOwnerAutoMapRow{
			Grantee: o,
			AutoMap: fl.AutoMapEnabled(),
		})
	}
	data["StoreOwnerAutoMap"] = rows
}

// addUserLists fills the user detail lists: the mobile devices, the remote accounts,
// the folders and the admin roles. A list that could not be read is reported, not
// shown as empty.
func (s *Server) addUserLists(data map[string]any, u directory.UserDetail, c clock) {
	devs, err := s.store.ListDevices(u.Maildir)
	data["Devices"] = deviceViewsOf(devs, c)
	if err != nil {
		data["DevicesError"] = s.notice("userDetail.devicesUnread", err)
	}
	entries, err := s.dir.ListFetchmail(u.Username)
	data["Fetchmail"] = fetchmailViews(entries)
	if err != nil {
		data["FetchmailError"] = s.notice("userDetail.fetchmailUnread", err)
	}
	folders, err := s.store.ListFolders(u.Maildir)
	data["Folders"] = folders
	if err != nil {
		data["FoldersError"] = s.notice("userDetail.foldersUnread", err)
	}
	roles, err := s.dir.AdminRoles(u.ID)
	data["Roles"] = roles
	if err != nil {
		data["RolesError"] = s.notice("userRoles.rolesUnread", err)
	}
}

func (s *Server) addUserExpiringGrants(data map[string]any, username string) {
	st, ok := s.expiringGrantStore()
	if !ok {
		return
	}
	rows, err := st.ListExpiringGrants(directory.ExpiringGrantFilter{
		OwnerUsername: username, Status: directory.GrantStatusActive, Limit: 50,
	})
	if err != nil {
		return
	}
	data["ExpiringGrants"] = s.buildExpiringGrantUIRows(0, rows)
}

// handleUIUserContact saves the user's contact/detail fields from the form and
// returns the refreshed status panel; an empty field clears that property.
func (s *Server) handleUIUserContact(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	in := map[string]string{}
	for _, f := range contactFields {
		in[f.Field] = r.PostFormValue(f.Field)
	}
	found, err := s.dir.SetUserProperties(r.PathValue("email"), contactProps(in))
	data := map[string]any{}
	switch {
	case err != nil:
		data["Error"] = s.notice("userDetail.saveContactFailed", err)
	case !found:
		data["Error"] = "userDetail.noSuchUser"
	default:
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

// renderUserRoles re-renders the admin-roles panel for htmx after a grant or
// revoke, carrying an optional error message. A failed read of the roles is shown in
// the table, which must not read as a user holding none.
func (s *Server) renderUserRoles(w http.ResponseWriter, r *http.Request, email, csrf string, uid int64, errMsg string) {
	roles, err := s.dir.AdminRoles(uid)
	data := map[string]any{"Email": email, "CSRF": csrf, "Roles": roles, "Error": errMsg}
	if err != nil {
		data["RolesError"] = s.notice("userRoles.rolesUnread", err)
	}
	s.render(w, r, "user-roles", data)
}

// handleUIUserGrantRole grants the user an admin role from the detail form and
// returns the refreshed roles panel.
func (s *Server) handleUIUserGrantRole(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	uid, ok := s.resolveUser(w, r)
	if !ok {
		return
	}
	role := r.PostFormValue("role")
	scopeID := int64(formInt(r, "scopeID"))
	if role == directory.AdminSystem && scopeID == 0 {
		if queued, notice := s.maybeQueueApprovalUI(r, cl, approvalSpec{
			Action:      directory.ApprovalActionSystemAdminGrant,
			TargetType:  "user",
			TargetLabel: r.PathValue("email"),
			Payload: directory.ApprovalSysAdminPayload{
				Kind: "admin_role", UserID: uid, Username: r.PathValue("email"), Role: role, ScopeID: scopeID,
			},
		}); queued {
			s.renderUserRolesNotice(w, r, r.PathValue("email"), csrfCookieValue(r), uid, notice)
			return
		}
	}
	errMsg := ""
	if err := s.dir.GrantAdminRole(uid, role, scopeID); err != nil {
		errMsg = s.notice("userRoles.grantFailed", err)
	}
	s.renderUserRoles(w, r, r.PathValue("email"), csrfCookieValue(r), uid, errMsg)
}

func (s *Server) renderUserRolesNotice(w http.ResponseWriter, r *http.Request, email, csrf string, uid int64, notice panelNotice) {
	roles, err := s.dir.AdminRoles(uid)
	data := map[string]any{"Email": email, "CSRF": csrf, "Roles": roles, "Notice": notice}
	if err != nil {
		data["RolesError"] = s.notice("userRoles.rolesUnread", err)
	}
	s.render(w, r, "user-roles", data)
}

// handleUIUserRevokeRole removes one of the user's admin roles and returns the
// refreshed roles panel.
func (s *Server) handleUIUserRevokeRole(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	uid, ok := s.resolveUser(w, r)
	if !ok {
		return
	}
	scopeID := int64(formInt(r, "scopeID"))
	errMsg := ""
	if err := s.dir.RevokeAdminRole(uid, r.PostFormValue("role"), scopeID); err != nil {
		errMsg = s.notice("userRoles.revokeFailed", err)
	}
	s.renderUserRoles(w, r, r.PathValue("email"), csrfCookieValue(r), uid, errMsg)
}

// handleUIUserAliases replaces the user's e-mail aliases from the textarea
// (whitespace-separated) and returns the refreshed status panel; an address
// already in use is reported there.
func (s *Server) handleUIUserAliases(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	found, err := s.dir.SetAliasesFor(r.PathValue("email"), strings.Fields(r.PostFormValue("aliases")))
	data := map[string]any{}
	switch {
	case err != nil:
		data["Error"] = s.notice("userDetail.saveAliasesFailed", err)
	case !found:
		data["Error"] = "userDetail.noSuchUser"
	default:
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

// handleUIUserAltnames replaces the user's alternative login names from the
// textarea (whitespace-separated) and returns the refreshed status panel; a name
// already taken by another account is reported there.
func (s *Server) handleUIUserAltnames(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	found, err := s.dir.SetAltnames(r.PathValue("email"), strings.Fields(r.PostFormValue("altnames")))
	data := map[string]any{}
	switch {
	case err != nil:
		data["Error"] = s.notice("userDetail.saveAltnamesFailed", err)
	case !found:
		data["Error"] = "userDetail.noSuchUser"
	default:
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

// handleUIUserEdit saves the edited account fields and returns the refreshed
// status panel for htmx to swap in; a directory error is reported in the panel
// rather than failing the request.
func (s *Server) handleUIUserEdit(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	// A value that is not a number reads as -1, which the directory refuses: read as
	// 0 it would reactivate a suspended account or turn a room into a mailbox.
	found, err := s.dir.UpdateUser(r.PathValue("email"), directory.UserUpdate{
		Status:        formInt(r, "status"),
		Lang:          r.PostFormValue("lang"),
		Timezone:      r.PostFormValue("timezone"),
		DisplayType:   formInt(r, "displayType"),
		Homeserver:    formInt(r, "homeserver"),
		POP3IMAP:      r.PostFormValue("pop3_imap") != "",
		SMTP:          r.PostFormValue("smtp") != "",
		ChgPasswd:     r.PostFormValue("chgpasswd") != "",
		Web:           r.PostFormValue("web") != "",
		EAS:           r.PostFormValue("eas") != "",
		DAV:           r.PostFormValue("dav") != "",
		Sieve:         r.PostFormValue("sieve") != "",
		JMAP:          r.PostFormValue("jmap") != "",
		CustomMailTip: r.PostFormValue("custom_mail_tip"),
	})
	data := map[string]any{}
	switch {
	case err != nil:
		data["Error"] = s.notice("userDetail.saveFailed", err)
	case !found:
		data["Error"] = "userDetail.noSuchUser"
	default:
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

// handleUIUserDelete deletes the user and redirects the browser back to the user
// list via htmx. The mailbox files are removed only when the deleteFiles checkbox
// is set.
func (s *Server) handleUIUserDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	deleteFiles := r.PostFormValue("deleteFiles") != ""
	if _, err := s.dir.DeleteUser(r.PathValue("email"), deleteFiles); errors.Is(err, directory.ErrLitigationHoldActive) {
		s.fail(w, "litigation hold is active", err, http.StatusConflict)
		return
	} else if err != nil {
		s.fail(w, "could not delete user", err, http.StatusInternalServerError)
		return
	}
	w.Header().Set("HX-Redirect", "/admin/ui/users")
	w.WriteHeader(http.StatusOK)
}
