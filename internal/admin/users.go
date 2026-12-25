package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/serve"
)

// handleListUsers lists the users the caller may read: a system read admin (or
// a domain admin over all) sees everyone, a scoped domain admin only its own
// domains' users.
func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.dir.ListUsers()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if all, ids := s.scopedReadDomains(claimsOf(r).UserID); !all {
		var scoped []directory.UserInfo
		for _, u := range users {
			if ids[u.DomainID] {
				scoped = append(scoped, u)
			}
		}
		users = scoped
	}
	writeJSON(w, users)
}

// handleCreateUser provisions a user; its maildir is derived from the configured
// data root. The domain must already exist, and the caller must have write scope
// over it (a full system admin, or a domain admin of that domain).
func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email       string `json:"email"`
		Password    string `json:"password"`
		DisplayName string `json:"displayname"`
		GivenName   string `json:"givenname"`
		Surname     string `json:"surname"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Email == "" || req.Password == "" {
		http.Error(w, "an email and password are required", http.StatusBadRequest)
		return
	}
	if !s.canCreateInDomainOf(claimsOf(r).UserID, req.Email) {
		http.Error(w, "forbidden: requires an administrator of this user's domain", http.StatusForbidden)
		return
	}
	props, propErr := directory.InitialContactProps(req.DisplayName, req.GivenName, req.Surname, "")
	if propErr != nil {
		http.Error(w, propErr.Error(), http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateUser(req.Email, req.Password, s.paths.MaildirFor(req.Email))
	if writeShortPassword(w, err) {
		return
	}
	if err != nil {
		s.fail(w, "could not create user", err, orgQuotaHTTPStatus(err, http.StatusBadRequest))
		return
	}
	if ok, setErr := s.dir.SetUserProperties(req.Email, props); setErr != nil || !ok {
		s.fail(w, "created user, but could not save profile", setErr, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "user", Action: "user.create", TargetType: "user", Target: req.Email,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"user_id": id, "displayname": props[directory.PropDisplayName]}),
	})
	s.SendWelcomeEmail(req.Email, props[directory.PropDisplayName])
	writeJSONStatus(w, http.StatusCreated, map[string]any{
		"id":          id,
		"email":       req.Email,
		"displayname": props[directory.PropDisplayName],
	})
}

// canCreateInDomainOf reports whether the caller may create a user in the domain
// of the given address. A full system admin may (CreateUser then validates the
// domain exists); a domain admin must hold write scope over that specific domain.
func (s *Server) canCreateInDomainOf(userID int64, email string) bool {
	perms := s.adminPerms(userID)
	if hasPerm(perms, directory.PermSystemAdmin, "") {
		return true
	}
	at := strings.LastIndexByte(email, '@')
	if at <= 0 {
		return false
	}
	domain := strings.ToLower(strings.TrimSpace(email[at+1:]))
	domains, err := s.dir.ListDomains()
	if err != nil {
		return false
	}
	for _, d := range domains {
		if strings.EqualFold(d.Name, domain) {
			return domainWriteAllowed(perms, d.ID)
		}
	}
	return false
}

// handleSetPassword replaces a user's local password (system administrators
// only). The user is named in the path; the new password is the request body.
func (s *Server) handleSetPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Password == "" {
		http.Error(w, "a password is required", http.StatusBadRequest)
		return
	}
	found, err := s.dir.SetPassword(r.PathValue("email"), req.Password)
	if writeShortPassword(w, err) {
		return
	}
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	// An admin-set password is temporary: force the user to change it on next login.
	_, flagErr := s.dir.RequirePasswordChange(r.PathValue("email"), true)
	// A reset is often the response to a compromise, so it must also end every
	// session that account already holds, on the panel and in webmail alike. The
	// webmail half is the one that matters here: the account being reset is
	// usually an ordinary mailbox user who has no panel session at all. The new
	// password is already stored, so this runs even when the flag write failed.
	s.revokeAllSessions(r.PathValue("email"))
	if flagErr != nil {
		s.fail(w, "server error", flagErr, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "user", Action: "user.password", TargetType: "user", Target: r.PathValue("email"),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"force_change": true, "sessions_revoked": true}),
	})
	w.WriteHeader(http.StatusNoContent)
}

// handleChangeOwnPassword lets the logged-in administrator change their OWN
// password. Unlike handleSetPassword (an admin resetting another account, which
// needs reset authority), this needs no special scope but re-authenticates with
// the current password first. The account is taken from the session, never the
// request, so a caller can only ever change their own password. It mirrors the
// reference /passwd endpoint: old and new are both required, and a wrong current
// password is a 403 rather than a silent reset.
func (s *Server) handleChangeOwnPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.New == "" || req.Old == "" {
		http.Error(w, "the current and a new password are required", http.StatusBadRequest)
		return
	}
	login := claimsOf(r).Login
	// Checked under the sign-in throttle, so a stolen session cannot guess the
	// operator's password here without limit.
	addr := serve.ClientAddr(r)
	if !s.limiter.Allowed(addr, login) {
		http.Error(w, "too many failed attempts, try again later", http.StatusTooManyRequests)
		return
	}
	if _, ok := s.dir.Authenticate(login, req.Old); !ok {
		s.limiter.Fail(addr, login)
		http.Error(w, "incorrect current password", http.StatusForbidden)
		return
	}
	s.limiter.Succeed(addr, login)
	found, err := s.dir.SetPassword(login, req.New)
	if writeShortPassword(w, err) {
		return
	}
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	// The old password must stop working everywhere, including on browsers already
	// signed in with it, which is the whole point of changing it.
	s.revokeAllSessions(login)
	w.WriteHeader(http.StatusNoContent)
}

// handleGetUser returns a single user's administrative record (system
// administrators only). The user is named in the path.
func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	writeJSON(w, u)
}

// handleUpdateUser edits the editable subset of a user's record (system
// administrators only); identity fields (username, domain, maildir) are
// immutable. Unspecified fields keep their current value (a read-merge), so a
// partial update never zeroes the rest, the same guarantee handleUpdateDomain
// gives. It matters most for the protocol flags: without the merge, a body that
// simply did not mention SMTP or ActiveSync would turn that protocol off for the
// account, since an absent JSON bool decodes to false.
func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	cur, found, err := s.dir.GetUser(r.PathValue("email"))
	if err != nil {
		s.fail(w, "could not read user", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	var req struct {
		Status        *int    `json:"status"`
		Lang          *string `json:"lang"`
		Timezone      *string `json:"timezone"`
		DisplayType   *int    `json:"displayType"`
		Homeserver    *int    `json:"homeserver"`
		POP3IMAP      *bool   `json:"pop3_imap"`
		SMTP          *bool   `json:"smtp"`
		ChgPasswd     *bool   `json:"chgpasswd"`
		Web           *bool   `json:"web"`
		EAS           *bool   `json:"eas"`
		DAV           *bool   `json:"dav"`
		Sieve         *bool   `json:"sieve"`
		JMAP          *bool   `json:"jmap"`
		CustomMailTip *string `json:"custom_mail_tip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	upd := directory.UserUpdate{
		Status: cur.Status, Lang: cur.Lang, Timezone: cur.Timezone,
		DisplayType: cur.DisplayType, Homeserver: cur.Homeserver,
		POP3IMAP: cur.POP3IMAP, SMTP: cur.SMTP, ChgPasswd: cur.ChgPasswd,
		Web: cur.Web, EAS: cur.EAS, DAV: cur.DAV,
		Sieve: cur.Sieve, JMAP: cur.JMAP, CustomMailTip: cur.CustomMailTip,
	}
	setIf(&upd.Status, req.Status)
	setIf(&upd.Lang, req.Lang)
	setIf(&upd.Timezone, req.Timezone)
	setIf(&upd.DisplayType, req.DisplayType)
	setIf(&upd.Homeserver, req.Homeserver)
	setIf(&upd.POP3IMAP, req.POP3IMAP)
	setIf(&upd.SMTP, req.SMTP)
	setIf(&upd.ChgPasswd, req.ChgPasswd)
	setIf(&upd.Web, req.Web)
	setIf(&upd.EAS, req.EAS)
	setIf(&upd.DAV, req.DAV)
	setIf(&upd.Sieve, req.Sieve)
	setIf(&upd.JMAP, req.JMAP)
	setIf(&upd.CustomMailTip, req.CustomMailTip)

	found, err = s.dir.UpdateUser(r.PathValue("email"), upd)
	if err != nil {
		s.fail(w, "could not update user", err, orgQuotaHTTPStatus(err, http.StatusBadRequest))
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// setIf overwrites dst only when the request carried that field, the read-merge
// rule in one line: a nil pointer means the caller said nothing about it.
func setIf[T any](dst *T, v *T) {
	if v != nil {
		*dst = *v
	}
}

// handleDeleteUser removes a user (system administrators only). The maildir is
// removed from disk only when the deleteFiles query parameter is "true".
func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	deleteFiles := r.URL.Query().Get("deleteFiles") == "true"
	found, err := s.dir.DeleteUser(r.PathValue("email"), deleteFiles)
	if errors.Is(err, directory.ErrLitigationHoldActive) {
		http.Error(w, "litigation hold is active", http.StatusConflict)
		return
	}
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "user", Action: "user.delete", TargetType: "user", Target: r.PathValue("email"),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"delete_files": deleteFiles}),
	})
	w.WriteHeader(http.StatusNoContent)
}

// handleListAltnames returns a user's alternative login names (system
// administrators only).
func (s *Server) handleListAltnames(w http.ResponseWriter, r *http.Request) {
	names, err := s.dir.ListAltnames(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if names == nil {
		names = []string{}
	}
	writeJSON(w, names)
}

// handleSetAltnames replaces a user's alternative login names (system
// administrators only). A name already taken by another account is rejected.
func (s *Server) handleSetAltnames(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Altnames []string `json:"altnames"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if bad, ok := s.addressScopeError(s.adminPerms(claimsOf(r).UserID), req.Altnames); !ok {
		http.Error(w, scopeRefusal("alternative name", bad), http.StatusForbidden)
		return
	}
	found, err := s.dir.SetAltnames(r.PathValue("email"), req.Altnames)
	if err != nil {
		s.fail(w, "could not set alternative names", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleListUserAliases returns the e-mail aliases that deliver to a user (system
// administrators only).
func (s *Server) handleListUserAliases(w http.ResponseWriter, r *http.Request) {
	aliases, err := s.dir.ListAliasesFor(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if aliases == nil {
		aliases = []string{}
	}
	writeJSON(w, aliases)
}

// handleSetUserAliases replaces the e-mail aliases delivering to a user (system
// administrators only). An address already in use is rejected.
func (s *Server) handleSetUserAliases(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Aliases []string `json:"aliases"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if bad, ok := s.addressScopeError(s.adminPerms(claimsOf(r).UserID), req.Aliases); !ok {
		http.Error(w, scopeRefusal("alias", bad), http.StatusForbidden)
		return
	}
	found, err := s.dir.SetAliasesFor(r.PathValue("email"), req.Aliases)
	if err != nil {
		s.fail(w, "could not set aliases", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// contactFields maps the user contact/detail form field names to their MAPI
// property tags in user_properties. The handlers only ever read and write these
// known tags; a raw proptag is never accepted from the client.
var contactFields = []struct {
	Field string
	Tag   uint32
}{
	{"displayname", uint32(mapi.PrDisplayName)},
	{"phonetic_display_name", uint32(mapi.PrAddressBookPhoneticDisplayName)},
	{"nickname", uint32(mapi.PrNickname)},
	{"nameprefix", uint32(mapi.PrDisplayNamePrefix)},
	{"givenname", uint32(mapi.PrGivenName)},
	{"surname", uint32(mapi.PrSurname)},
	{"title", uint32(mapi.PrTitle)},
	{"company", uint32(mapi.PrCompanyName)},
	{"department", uint32(mapi.PrDepartmentName)},
	{"office", uint32(mapi.PrOfficeLocation)},
	{"office_phone", uint32(mapi.PrBusinessTelephoneNumber)},
	{"mobile_phone", uint32(mapi.PrMobileTelephoneNumber)},
	{"home_phone", uint32(mapi.PrHomeTelephoneNumber)},
	{"fax", uint32(mapi.PrBusinessFaxNumber)},
	{"pager", uint32(mapi.PrPagerTelephoneNumber)},
	{"comment", uint32(mapi.PrComment)},
}

// contactValues maps a stored proptag→value map to the named contact fields for
// rendering or JSON output.
func contactValues(props map[uint32]string) map[string]string {
	out := map[string]string{}
	for _, f := range contactFields {
		if v, ok := props[f.Tag]; ok {
			out[f.Field] = v
		}
	}
	return out
}

// contactProps maps a field-name→value map (from a JSON body or a form) to a
// proptag→value map, keeping only the known contact fields.
func contactProps(in map[string]string) map[uint32]string {
	out := map[uint32]string{}
	for _, f := range contactFields {
		if v, ok := in[f.Field]; ok {
			out[f.Tag] = v
		}
	}
	return out
}

// handleGetContact returns a user's contact/detail fields (system administrators
// only), keyed by field name.
func (s *Server) handleGetContact(w http.ResponseWriter, r *http.Request) {
	props, err := s.dir.GetUserProperties(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, contactValues(props))
}

// handleSetContact writes a user's contact/detail fields (system administrators
// only). Only the known contact fields are written; an empty value clears that
// property and unknown JSON keys are ignored.
func (s *Server) handleSetContact(w http.ResponseWriter, r *http.Request) {
	var req map[string]string
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	found, err := s.dir.SetUserProperties(r.PathValue("email"), contactProps(req))
	if err != nil {
		s.fail(w, "could not set contact", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
