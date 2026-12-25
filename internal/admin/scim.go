package admin

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/scim"
	"hermex/internal/serve"
)

const scimRandomPasswordBytes = 96

// SCIMStore is the optional directory capability backing SCIM 2.0 tokens and resource links.
type SCIMStore interface {
	CreateSCIMToken(in directory.SCIMTokenCreateInput) (string, directory.SCIMTokenInfo, error)
	ListSCIMTokens() ([]directory.SCIMTokenInfo, error)
	GetSCIMToken(id int64) (directory.SCIMTokenInfo, bool, error)
	SetSCIMTokenEnabled(id int64, enabled bool) (bool, error)
	DeleteSCIMToken(id int64) (bool, error)
	AuthenticateSCIMToken(rawToken string) (directory.SCIMTokenAuth, bool, error)
	EnsureSCIMUserLink(userID int64, externalID string) (directory.SCIMUserLink, error)
	TouchSCIMUserLink(userID int64, externalID string, updateExternal bool) (directory.SCIMUserLink, error)
	LookupSCIMUserBySCIMID(scimID string) (directory.UserDetail, directory.SCIMUserLink, bool, error)
	ListSCIMUserLinks() (map[int64]directory.SCIMUserLink, error)
	EnsureSCIMGroupLink(mlistID int64, externalID, displayName string) (directory.SCIMGroupLink, error)
	TouchSCIMGroupLink(mlistID int64, externalID, displayName string, updateExternal, updateDisplay bool) (directory.SCIMGroupLink, error)
	LookupSCIMGroupBySCIMID(scimID string) (directory.MListInfo, int64, directory.SCIMGroupLink, bool, error)
	ListSCIMGroupLinks() (map[int64]directory.SCIMGroupLink, error)
	GetUserByID(userID int64) (directory.UserDetail, bool, error)
	GetMListByID(mlistID int64) (directory.MListInfo, int64, bool, error)
}

func (s *Server) scimStore() (SCIMStore, bool) {
	st, ok := s.dir.(SCIMStore)
	return st, ok
}

func (s *Server) registerSCIMRoutes(mux *http.ServeMux) {
	scimHandler := scim.NewHandler(&scimBackend{srv: s}, "/scim/v2", serve.ClientAddr)
	mux.Handle("/scim/v2/", scimHandler)

	mux.Handle("GET /admin/scim/tokens", s.protect(http.HandlerFunc(s.handleListSCIMTokens)))
	mux.Handle("POST /admin/scim/tokens", s.protect(http.HandlerFunc(s.handleCreateSCIMToken)))
	mux.Handle("PUT /admin/scim/tokens/{id}", s.protect(http.HandlerFunc(s.handleUpdateSCIMToken)))
	mux.Handle("DELETE /admin/scim/tokens/{id}", s.protect(http.HandlerFunc(s.handleDeleteSCIMToken)))

	mux.HandleFunc("GET /admin/ui/scim", s.handleUISCIMPage)
	mux.HandleFunc("POST /admin/ui/scim/tokens", s.handleUICreateSCIMToken)
	mux.HandleFunc("POST /admin/ui/scim/tokens/{id}/toggle", s.handleUIToggleSCIMToken)
	mux.HandleFunc("POST /admin/ui/scim/tokens/{id}/delete", s.handleUIDeleteSCIMToken)
}

type scimBackend struct {
	srv *Server
}

func (b *scimBackend) store() (SCIMStore, *scim.Error) {
	st, ok := b.srv.scimStore()
	if !ok {
		return nil, scim.NewError(http.StatusNotImplemented, "", "SCIM storage unavailable")
	}
	return st, nil
}

func (b *scimBackend) Authenticate(_ context.Context, rawToken string) (scim.AuthContext, bool, error) {
	st, sErr := b.store()
	if sErr != nil {
		return scim.AuthContext{}, false, nil
	}
	auth, ok, err := st.AuthenticateSCIMToken(rawToken)
	if err != nil || !ok {
		return scim.AuthContext{}, ok, err
	}
	return scim.AuthContext{
		TokenID:           auth.TokenID,
		TokenName:         auth.TokenName,
		ScopeType:         auth.ScopeType,
		ScopeID:           auth.ScopeID,
		AllDomains:        auth.AllDomains,
		AllowedDomainIDs:  auth.AllowedDomainIDs,
		DefaultDomainID:   auth.DefaultDomainID,
		DefaultDomainName: auth.DefaultDomainName,
		DeleteMode:        auth.DeleteMode,
	}, true, nil
}

func authAllowsDomain(auth scim.AuthContext, domainID int64) bool {
	if auth.AllDomains {
		return true
	}
	return auth.AllowedDomainIDs[domainID]
}

func (b *scimBackend) domainIDForAddress(addr string) (int64, bool, error) {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at >= len(addr)-1 {
		return 0, false, nil
	}
	dom := strings.ToLower(strings.TrimSpace(addr[at+1:]))
	domains, err := b.srv.dir.ListDomains()
	if err != nil {
		return 0, false, err
	}
	for idx := range domains {
		if strings.EqualFold(domains[idx].Name, dom) {
			return domains[idx].ID, true, nil
		}
	}
	return 0, false, nil
}

func (b *scimBackend) recordSCIMAudit(auth scim.AuthContext, action, targetType, target string, domainID int64, details map[string]any) {
	ev := directory.AuditEvent{
		Source:      "scim",
		Category:    targetType,
		Action:      action,
		Outcome:     directory.AuditOutcomeSuccess,
		Actor:       "scim:" + auth.TokenName,
		ActorType:   directory.AuditActorSystem,
		RemoteIP:    auth.RemoteIP,
		DomainID:    domainID,
		TargetType:  targetType,
		Target:      target,
		DetailsJSON: encodeSanitizedDetails(details),
	}
	recID, err := b.srv.dir.RecordAuditEvent(ev)
	if err != nil || recID < 0 {
		b.srv.logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.Admin, Name: "scim_audit.fail",
			Fields: logging.Fields{"action": action, "target": target},
		})
	}
}

func (b *scimBackend) ListUsers(_ context.Context, auth scim.AuthContext, baseURL string) ([]scim.User, error) {
	st, sErr := b.store()
	if sErr != nil {
		return nil, sErr
	}
	users, err := b.srv.dir.ListUsers()
	if err != nil {
		return nil, err
	}
	links, err := st.ListSCIMUserLinks()
	if err != nil {
		return nil, err
	}
	return b.collectSCIMUsers(st, auth, users, links, baseURL)
}

func (b *scimBackend) collectSCIMUsers(st SCIMStore, auth scim.AuthContext, users []directory.UserInfo, links map[int64]directory.SCIMUserLink, baseURL string) ([]scim.User, error) {
	out := make([]scim.User, 0)
	for idx := range users {
		su, included, err := b.loadOneSCIMUser(st, auth, users[idx], links, baseURL)
		if err != nil {
			return nil, err
		}
		if included {
			out = append(out, su)
		}
	}
	return out, nil
}

func (b *scimBackend) loadOneSCIMUser(st SCIMStore, auth scim.AuthContext, u directory.UserInfo, links map[int64]directory.SCIMUserLink, baseURL string) (scim.User, bool, error) {
	if !authAllowsDomain(auth, u.DomainID) {
		return scim.User{}, false, nil
	}
	detail, ok, dErr := b.srv.dir.GetUser(u.Username)
	if dErr != nil || !ok || detail.DisplayType != 0 {
		return scim.User{}, false, nil
	}
	link, lErr := ensureUserLinkCached(st, links, detail.ID)
	if lErr != nil {
		return scim.User{}, false, lErr
	}
	su, bErr := b.buildSCIMUser(detail, link, baseURL)
	return su, bErr == nil, bErr
}

func ensureUserLinkCached(st SCIMStore, links map[int64]directory.SCIMUserLink, userID int64) (directory.SCIMUserLink, error) {
	if link, ok := links[userID]; ok {
		return link, nil
	}
	return st.EnsureSCIMUserLink(userID, "")
}

func (b *scimBackend) GetUser(_ context.Context, auth scim.AuthContext, id, baseURL string) (scim.User, uint64, error) {
	st, sErr := b.store()
	if sErr != nil {
		return scim.User{}, 0, sErr
	}
	detail, link, found, err := st.LookupSCIMUserBySCIMID(id)
	if err != nil {
		return scim.User{}, 0, err
	}
	if !found {
		return scim.User{}, 0, scim.NewError(http.StatusNotFound, "", "user not found")
	}
	if !authAllowsDomain(auth, detail.DomainID) {
		return scim.User{}, 0, scim.NewError(http.StatusForbidden, "", "user is outside token scope")
	}
	su, bErr := b.buildSCIMUser(detail, link, baseURL)
	return su, link.Version, bErr
}

func (b *scimBackend) buildSCIMUser(u directory.UserDetail, link directory.SCIMUserLink, baseURL string) (scim.User, error) {
	props, err := b.srv.dir.GetUserProperties(u.Username)
	if err != nil {
		return scim.User{}, err
	}
	aliases, err := b.srv.dir.ListAliasesFor(u.Username)
	if err != nil {
		return scim.User{}, err
	}
	su := scim.User{
		Schemas:      []string{scim.SchemaUser},
		ID:           link.SCIMID,
		ExternalID:   link.ExternalID,
		UserName:     u.Username,
		DisplayName:  props[uint32(mapi.PrDisplayName)],
		NickName:     props[uint32(mapi.PrNickname)],
		Title:        props[uint32(mapi.PrTitle)],
		PreferredLng: u.Lang,
		Timezone:     u.Timezone,
		Active:       u.Status != directory.UserStatusSuspended,
		Emails:       buildSCIMEmails(u.Username, aliases),
		PhoneNumbers: buildSCIMPhones(props),
		Meta: &scim.Meta{
			ResourceType: "User",
			Created:      time.Unix(link.CreatedAt, 0).UTC().Format(time.RFC3339),
			LastModified: time.Unix(link.UpdatedAt, 0).UTC().Format(time.RFC3339),
			Location:     strings.TrimRight(baseURL, "/") + "/Users/" + link.SCIMID,
			Version:      scim.WeakETag(link.Version),
		},
	}
	if nm := buildSCIMName(props); nm != nil {
		su.Name = nm
	}
	if ent := buildSCIMEnterprise(props); ent != nil {
		su.Schemas = append(su.Schemas, scim.SchemaEnterpriseUser)
		su.Enterprise = ent
	}
	return su, nil
}

func buildSCIMName(props map[uint32]string) *scim.Name {
	gn := props[uint32(mapi.PrGivenName)]
	fn := props[uint32(mapi.PrSurname)]
	px := props[uint32(mapi.PrDisplayNamePrefix)]
	disp := props[uint32(mapi.PrDisplayName)]
	if gn == "" && fn == "" && px == "" && disp == "" {
		return nil
	}
	return &scim.Name{GivenName: gn, FamilyName: fn, HonorificPrefix: px, Formatted: disp}
}

func buildSCIMEnterprise(props map[uint32]string) *scim.EnterpriseUser {
	org := props[uint32(mapi.PrCompanyName)]
	dept := props[uint32(mapi.PrDepartmentName)]
	if org == "" && dept == "" {
		return nil
	}
	return &scim.EnterpriseUser{Organization: org, Department: dept}
}

func buildSCIMEmails(primary string, aliases []string) []scim.MultiValued {
	out := []scim.MultiValued{{Value: primary, Type: "work", Primary: true}}
	for idx := range aliases {
		a := strings.ToLower(strings.TrimSpace(aliases[idx]))
		if a == "" || strings.EqualFold(a, primary) {
			continue
		}
		out = append(out, scim.MultiValued{Value: a, Type: "other", Primary: false})
	}
	return out
}

func buildSCIMPhones(props map[uint32]string) []scim.MultiValued {
	var out []scim.MultiValued
	if v := props[uint32(mapi.PrBusinessTelephoneNumber)]; v != "" {
		out = append(out, scim.MultiValued{Value: v, Type: "work"})
	}
	if v := props[uint32(mapi.PrMobileTelephoneNumber)]; v != "" {
		out = append(out, scim.MultiValued{Value: v, Type: "mobile"})
	}
	if v := props[uint32(mapi.PrHomeTelephoneNumber)]; v != "" {
		out = append(out, scim.MultiValued{Value: v, Type: "home"})
	}
	return out
}

func scimUserToProps(u scim.User, primary string) map[uint32]string {
	props := map[uint32]string{
		uint32(mapi.PrDisplayName):             resolveSCIMDisplayName(u, primary),
		uint32(mapi.PrNickname):                strings.TrimSpace(u.NickName),
		uint32(mapi.PrTitle):                   strings.TrimSpace(u.Title),
		uint32(mapi.PrGivenName):               "",
		uint32(mapi.PrSurname):                 "",
		uint32(mapi.PrDisplayNamePrefix):       "",
		uint32(mapi.PrCompanyName):             "",
		uint32(mapi.PrDepartmentName):          "",
		uint32(mapi.PrBusinessTelephoneNumber): "",
		uint32(mapi.PrMobileTelephoneNumber):   "",
		uint32(mapi.PrHomeTelephoneNumber):     "",
	}
	if u.Name != nil {
		props[uint32(mapi.PrGivenName)] = strings.TrimSpace(u.Name.GivenName)
		props[uint32(mapi.PrSurname)] = strings.TrimSpace(u.Name.FamilyName)
		props[uint32(mapi.PrDisplayNamePrefix)] = strings.TrimSpace(u.Name.HonorificPrefix)
	}
	if u.Enterprise != nil {
		props[uint32(mapi.PrCompanyName)] = strings.TrimSpace(u.Enterprise.Organization)
		props[uint32(mapi.PrDepartmentName)] = strings.TrimSpace(u.Enterprise.Department)
	}
	assignSCIMPhones(props, u.PhoneNumbers)
	return props
}

func assignSCIMPhones(props map[uint32]string, phones []scim.MultiValued) {
	for idx := range phones {
		val := strings.TrimSpace(phones[idx].Value)
		if val == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(phones[idx].Type)) {
		case "mobile":
			props[uint32(mapi.PrMobileTelephoneNumber)] = val
		case "home":
			props[uint32(mapi.PrHomeTelephoneNumber)] = val
		default:
			props[uint32(mapi.PrBusinessTelephoneNumber)] = val
		}
	}
}

func resolveSCIMDisplayName(u scim.User, primary string) string {
	if dn := strings.TrimSpace(u.DisplayName); dn != "" {
		return dn
	}
	if u.Name != nil {
		if f := strings.TrimSpace(u.Name.Formatted); f != "" {
			return f
		}
		joined := strings.TrimSpace(strings.TrimSpace(u.Name.GivenName) + " " + strings.TrimSpace(u.Name.FamilyName))
		if joined != "" {
			return joined
		}
	}
	local, _, found := strings.Cut(primary, "@")
	if found && local != "" {
		return local
	}
	return primary
}

func generateSCIMPassword() (string, error) {
	raw := make([]byte, scimRandomPasswordBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (b *scimBackend) CreateUser(_ context.Context, auth scim.AuthContext, in scim.User, baseURL string) (scim.User, uint64, error) {
	st, sErr := b.store()
	if sErr != nil {
		return scim.User{}, 0, sErr
	}
	email := strings.ToLower(strings.TrimSpace(in.UserName))
	domID, aliases, prepErr := b.prepareCreateUser(auth, email, in.Emails)
	if prepErr != nil {
		return scim.User{}, 0, prepErr
	}
	uid, maildir, cErr := b.insertSCIMDirectoryUser(email, in.Password)
	if cErr != nil {
		return scim.User{}, 0, cErr
	}
	if dErr := b.applySCIMNewUserState(email, maildir, domID, in, aliases); dErr != nil {
		return scim.User{}, 0, dErr
	}
	return b.finalizeSCIMCreateUser(st, auth, uid, email, domID, in, baseURL)
}

func (b *scimBackend) prepareCreateUser(auth scim.AuthContext, email string, emails []scim.MultiValued) (int64, []string, error) {
	domID, sErr := b.requireAddressInScope(auth, email, "userName")
	if sErr != nil {
		return 0, nil, sErr
	}
	aliases, aErr := b.extractSecondaryAliases(auth, email, emails)
	if aErr != nil {
		return 0, nil, aErr
	}
	_, exists, gErr := b.srv.dir.GetUser(email)
	if gErr != nil {
		return 0, nil, gErr
	}
	if exists {
		return 0, nil, scim.NewError(http.StatusConflict, "uniqueness", "user already exists")
	}
	if rd, rdErr := b.srv.dir.EffectiveUserDefaults(domID); rdErr == nil && rd.StorageKB > 0 {
		if qErr := b.srv.dir.CheckOrgStorageQuotaForNewUser(email, rd.StorageKB); qErr != nil {
			return 0, nil, mapDirUserErr(qErr)
		}
	}
	return domID, aliases, nil
}

func (b *scimBackend) insertSCIMDirectoryUser(email, givenPassword string) (int64, string, error) {
	pass, pErr := resolveInitialSCIMPassword(givenPassword)
	if pErr != nil {
		return 0, "", pErr
	}
	maildir := b.srv.paths.MaildirFor(email)
	uid, cErr := b.srv.dir.CreateUser(email, pass, maildir)
	if cErr != nil {
		return 0, "", mapDirUserErr(cErr)
	}
	return uid, maildir, nil
}

func (b *scimBackend) finalizeSCIMCreateUser(st SCIMStore, auth scim.AuthContext, uid int64, email string, domID int64, in scim.User, baseURL string) (scim.User, uint64, error) {
	link, lErr := st.EnsureSCIMUserLink(uid, in.ExternalID)
	if lErr != nil {
		return scim.User{}, 0, lErr
	}
	b.recordSCIMAudit(auth, "scim_user.create", "user", email, domID, map[string]any{"scim_id": link.SCIMID, "active": in.Active})
	b.srv.SendWelcomeEmail(email, in.DisplayName)
	detail, _, fErr := b.srv.dir.GetUser(email)
	if fErr != nil {
		return scim.User{}, 0, fErr
	}
	su, bErr := b.buildSCIMUser(detail, link, baseURL)
	return su, link.Version, bErr
}

func resolveInitialSCIMPassword(given string) (string, error) {
	if strings.TrimSpace(given) != "" {
		return given, nil
	}
	return generateSCIMPassword()
}

func mapDirUserErr(err error) error {
	if errors.Is(err, directory.ErrOrgQuotaExceeded) || errors.Is(err, directory.ErrOrgStorageExceeded) {
		return scim.NewError(http.StatusForbidden, "", err.Error())
	}
	if errors.Is(err, directory.ErrPasswordTooShort) {
		return scim.NewError(http.StatusBadRequest, "invalidValue", err.Error())
	}
	if errors.Is(err, directory.ErrLitigationHoldActive) {
		return scim.NewError(http.StatusConflict, "", "litigation hold is active")
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "already") || strings.Contains(low, "in use") || strings.Contains(low, "duplicate") {
		return scim.NewError(http.StatusConflict, "uniqueness", err.Error())
	}
	return scim.NewError(http.StatusBadRequest, "invalidValue", err.Error())
}

func (b *scimBackend) applySCIMNewUserState(email, maildir string, domID int64, in scim.User, aliases []string) error {
	rd, err := b.srv.dir.EffectiveUserDefaults(domID)
	if err != nil {
		return err
	}
	status := directory.UserStatusActive
	if !in.Active {
		status = directory.UserStatusSuspended
	}
	lang := rd.Lang
	if strings.TrimSpace(in.PreferredLng) != "" {
		lang = strings.TrimSpace(in.PreferredLng)
	}
	upd := directory.UserUpdate{
		Status: status, Lang: lang, Timezone: strings.TrimSpace(in.Timezone),
		POP3IMAP: rd.POP3IMAP, SMTP: rd.SMTP, ChgPasswd: rd.ChgPasswd,
		Web: rd.Web, EAS: rd.EAS, DAV: rd.DAV, Sieve: rd.Sieve, JMAP: rd.JMAP,
	}
	if _, err := b.srv.dir.UpdateUser(email, upd); err != nil {
		return mapDirUserErr(err)
	}
	if _, err := b.srv.dir.SetUserProperties(email, scimUserToProps(in, email)); err != nil {
		return mapDirUserErr(err)
	}
	if len(aliases) > 0 {
		if _, err := b.srv.dir.SetAliasesFor(email, aliases); err != nil {
			return mapDirUserErr(err)
		}
	}
	return b.applySCIMUserDefaultsStore(email, maildir, rd)
}

func (b *scimBackend) applySCIMUserDefaultsStore(email, maildir string, rd directory.ResolvedUserDefaults) error {
	if err := b.applySCIMQuotaDefaults(email, maildir, rd); err != nil {
		return err
	}
	if rd.ArchiveEnabled {
		var qPtr *int64
		if rd.ArchiveQuotaKB > 0 {
			qVal := rd.ArchiveQuotaKB
			qPtr = &qVal
		}
		if _, err := b.srv.dir.EnableUserArchive(email, b.srv.archiveMaildirFor(email), "", qPtr); err != nil {
			return err
		}
	}
	if rd.RetentionPolicyID > 0 {
		polID := rd.RetentionPolicyID
		if _, err := b.srv.dir.SetUserRetention(email, &polID, false, ""); err != nil {
			return err
		}
	}
	return nil
}

func (b *scimBackend) applySCIMQuotaDefaults(email, maildir string, rd directory.ResolvedUserDefaults) error {
	if rd.StorageKB == 0 && rd.ReceiveKB == 0 && rd.SendKB == 0 {
		return nil
	}
	if err := b.srv.dir.SetUserAllocatedQuotaKB(email, rd.StorageKB); err != nil {
		return mapDirUserErr(err)
	}
	// #nosec G115 -- ResolvedUserDefaults quotas are bounded KiB settings.
	q := objectstore.QuotaLimits{StorageKB: uint32(rd.StorageKB), ReceiveKB: uint32(rd.ReceiveKB), SendKB: uint32(rd.SendKB)}
	return b.srv.store.SetQuota(maildir, q)
}

func (b *scimBackend) UpdateUser(_ context.Context, auth scim.AuthContext, id string, in scim.User, baseURL string) (scim.User, uint64, error) {
	st, sErr := b.store()
	if sErr != nil {
		return scim.User{}, 0, sErr
	}
	cur, aliases, err := b.loadAndValidateUserUpdate(st, auth, id, in)
	if err != nil {
		return scim.User{}, 0, err
	}
	if uErr := b.applySCIMUserUpdateAndSecrets(cur, in, aliases); uErr != nil {
		return scim.User{}, 0, uErr
	}
	return b.finalizeSCIMUpdateUser(st, auth, cur, in, baseURL)
}

func (b *scimBackend) loadAndValidateUserUpdate(st SCIMStore, auth scim.AuthContext, id string, in scim.User) (directory.UserDetail, []string, error) {
	cur, _, found, err := st.LookupSCIMUserBySCIMID(id)
	if err != nil {
		return directory.UserDetail{}, nil, err
	}
	if !found {
		return directory.UserDetail{}, nil, scim.NewError(http.StatusNotFound, "", "user not found")
	}
	if !authAllowsDomain(auth, cur.DomainID) {
		return directory.UserDetail{}, nil, scim.NewError(http.StatusForbidden, "", "user is outside token scope")
	}
	if strings.TrimSpace(in.UserName) != "" && !strings.EqualFold(strings.TrimSpace(in.UserName), cur.Username) {
		return directory.UserDetail{}, nil, scim.NewError(http.StatusBadRequest, "mutability", "userName is immutable")
	}
	aliases, aErr := b.extractSecondaryAliases(auth, cur.Username, in.Emails)
	if aErr != nil {
		return directory.UserDetail{}, nil, aErr
	}
	return cur, aliases, nil
}

func (b *scimBackend) applySCIMUserUpdateAndSecrets(cur directory.UserDetail, in scim.User, aliases []string) error {
	if err := b.applySCIMUserUpdate(cur, in, aliases); err != nil {
		return err
	}
	if in.Password != "" {
		if _, pErr := b.srv.dir.SetPassword(cur.Username, in.Password); pErr != nil {
			return mapDirUserErr(pErr)
		}
		if _, fErr := b.srv.dir.RequirePasswordChange(cur.Username, false); fErr != nil {
			return fErr
		}
		b.srv.revokeAllSessions(cur.Username)
	}
	if !in.Active {
		b.srv.revokeAllSessions(cur.Username)
	}
	return nil
}

func (b *scimBackend) finalizeSCIMUpdateUser(st SCIMStore, auth scim.AuthContext, cur directory.UserDetail, in scim.User, baseURL string) (scim.User, uint64, error) {
	link, lErr := st.TouchSCIMUserLink(cur.ID, in.ExternalID, true)
	if lErr != nil {
		return scim.User{}, 0, lErr
	}
	action := "scim_user.update"
	if !in.Active && cur.Status != directory.UserStatusSuspended {
		action = "scim_user.suspend"
	}
	b.recordSCIMAudit(auth, action, "user", cur.Username, cur.DomainID, map[string]any{"scim_id": link.SCIMID, "active": in.Active})
	updated, _, fErr := b.srv.dir.GetUser(cur.Username)
	if fErr != nil {
		return scim.User{}, 0, fErr
	}
	su, bErr := b.buildSCIMUser(updated, link, baseURL)
	return su, link.Version, bErr
}

func (b *scimBackend) applySCIMUserUpdate(cur directory.UserDetail, in scim.User, aliases []string) error {
	upd := directory.UserUpdate{
		Status: cur.Status, Lang: cur.Lang, Timezone: cur.Timezone,
		DisplayType: cur.DisplayType, Homeserver: cur.Homeserver,
		POP3IMAP: cur.POP3IMAP, SMTP: cur.SMTP, ChgPasswd: cur.ChgPasswd,
		Web: cur.Web, EAS: cur.EAS, DAV: cur.DAV, Sieve: cur.Sieve, JMAP: cur.JMAP,
	}
	if !in.Active {
		upd.Status = directory.UserStatusSuspended
	} else if cur.Status == directory.UserStatusSuspended {
		upd.Status = directory.UserStatusActive
	}
	if strings.TrimSpace(in.PreferredLng) != "" {
		upd.Lang = strings.TrimSpace(in.PreferredLng)
	}
	if strings.TrimSpace(in.Timezone) != "" {
		upd.Timezone = strings.TrimSpace(in.Timezone)
	}
	if _, err := b.srv.dir.UpdateUser(cur.Username, upd); err != nil {
		return mapDirUserErr(err)
	}
	if _, err := b.srv.dir.SetUserProperties(cur.Username, scimUserToProps(in, cur.Username)); err != nil {
		return mapDirUserErr(err)
	}
	if in.Emails != nil {
		if _, err := b.srv.dir.SetAliasesFor(cur.Username, aliases); err != nil {
			return mapDirUserErr(err)
		}
	}
	return nil
}

func (b *scimBackend) DeleteUser(_ context.Context, auth scim.AuthContext, id string) error {
	st, sErr := b.store()
	if sErr != nil {
		return sErr
	}
	cur, _, found, err := st.LookupSCIMUserBySCIMID(id)
	if err != nil {
		return err
	}
	if !found {
		return scim.NewError(http.StatusNotFound, "", "user not found")
	}
	if !authAllowsDomain(auth, cur.DomainID) {
		return scim.NewError(http.StatusForbidden, "", "user is outside token scope")
	}
	if auth.DeleteMode == directory.SCIMDeleteModeHardDelete {
		if _, dErr := b.srv.dir.DeleteUser(cur.Username, false); dErr != nil {
			return mapDirUserErr(dErr)
		}
		b.srv.revokeAllSessions(cur.Username)
		b.recordSCIMAudit(auth, "scim_user.delete", "user", cur.Username, cur.DomainID, map[string]any{"scim_id": id, "mode": "hard_delete"})
		return nil
	}
	upd := directory.UserUpdate{
		Status: directory.UserStatusSuspended, Lang: cur.Lang, Timezone: cur.Timezone,
		DisplayType: cur.DisplayType, Homeserver: cur.Homeserver,
		POP3IMAP: cur.POP3IMAP, SMTP: cur.SMTP, ChgPasswd: cur.ChgPasswd,
		Web: cur.Web, EAS: cur.EAS, DAV: cur.DAV, Sieve: cur.Sieve, JMAP: cur.JMAP,
	}
	if _, uErr := b.srv.dir.UpdateUser(cur.Username, upd); uErr != nil {
		return mapDirUserErr(uErr)
	}
	b.srv.revokeAllSessions(cur.Username)
	if _, tErr := st.TouchSCIMUserLink(cur.ID, "", false); tErr != nil {
		return tErr
	}
	b.recordSCIMAudit(auth, "scim_user.suspend", "user", cur.Username, cur.DomainID, map[string]any{"scim_id": id, "mode": "suspend"})
	return nil
}

func (b *scimBackend) requireAddressInScope(auth scim.AuthContext, addr, field string) (int64, *scim.Error) {
	if err := directory.ValidateAddress(addr); err != nil {
		return 0, scim.NewError(http.StatusBadRequest, "invalidValue", field+" must be a valid email address")
	}
	domID, found, err := b.domainIDForAddress(addr)
	if err != nil {
		return 0, scim.NewError(http.StatusInternalServerError, "", "failed to resolve domain")
	}
	if !found {
		return 0, scim.NewError(http.StatusBadRequest, "invalidValue", "domain not found for "+field)
	}
	if !authAllowsDomain(auth, domID) {
		return 0, scim.NewError(http.StatusForbidden, "", field+" domain is outside token scope")
	}
	return domID, nil
}

func (b *scimBackend) extractSecondaryAliases(auth scim.AuthContext, primary string, emails []scim.MultiValued) ([]string, *scim.Error) {
	var out []string
	seen := map[string]bool{strings.ToLower(primary): true}
	for idx := range emails {
		val := strings.ToLower(strings.TrimSpace(emails[idx].Value))
		if val == "" || seen[val] {
			continue
		}
		if _, sErr := b.requireAddressInScope(auth, val, "emails"); sErr != nil {
			return nil, sErr
		}
		seen[val] = true
		out = append(out, val)
	}
	return out, nil
}

func (b *scimBackend) ListGroups(_ context.Context, auth scim.AuthContext, baseURL string) ([]scim.Group, error) {
	st, sErr := b.store()
	if sErr != nil {
		return nil, sErr
	}
	domains, err := b.srv.dir.ListDomains()
	if err != nil {
		return nil, err
	}
	links, err := st.ListSCIMGroupLinks()
	if err != nil {
		return nil, err
	}
	out := make([]scim.Group, 0)
	for idx := range domains {
		if !authAllowsDomain(auth, domains[idx].ID) {
			continue
		}
		part, pErr := b.listDomainSCIMGroups(st, domains[idx].ID, links, baseURL)
		if pErr != nil {
			return nil, pErr
		}
		out = append(out, part...)
	}
	return out, nil
}

func (b *scimBackend) listDomainSCIMGroups(st SCIMStore, domID int64, links map[int64]directory.SCIMGroupLink, baseURL string) ([]scim.Group, error) {
	lists, lErr := b.srv.dir.ListMListsInDomain(domID)
	if lErr != nil {
		return nil, lErr
	}
	out := make([]scim.Group, 0, len(lists))
	for j := range lists {
		if lists[j].ListType != 0 {
			continue
		}
		link, kErr := ensureGroupLinkCached(st, links, lists[j])
		if kErr != nil {
			return nil, kErr
		}
		g, gErr := b.buildSCIMGroup(st, lists[j], link, baseURL)
		if gErr != nil {
			return nil, gErr
		}
		out = append(out, g)
	}
	return out, nil
}

func ensureGroupLinkCached(st SCIMStore, links map[int64]directory.SCIMGroupLink, ml directory.MListInfo) (directory.SCIMGroupLink, error) {
	if link, ok := links[ml.ID]; ok {
		return link, nil
	}
	return st.EnsureSCIMGroupLink(ml.ID, "", ml.Listname)
}

func (b *scimBackend) GetGroup(_ context.Context, auth scim.AuthContext, id, baseURL string) (scim.Group, uint64, error) {
	st, sErr := b.store()
	if sErr != nil {
		return scim.Group{}, 0, sErr
	}
	ml, domID, link, found, err := st.LookupSCIMGroupBySCIMID(id)
	if err != nil {
		return scim.Group{}, 0, err
	}
	if !found {
		return scim.Group{}, 0, scim.NewError(http.StatusNotFound, "", "group not found")
	}
	if !authAllowsDomain(auth, domID) {
		return scim.Group{}, 0, scim.NewError(http.StatusForbidden, "", "group is outside token scope")
	}
	g, gErr := b.buildSCIMGroup(st, ml, link, baseURL)
	return g, link.Version, gErr
}

func (b *scimBackend) buildSCIMGroup(st SCIMStore, ml directory.MListInfo, link directory.SCIMGroupLink, baseURL string) (scim.Group, error) {
	addrs, err := b.srv.dir.ListMembers(ml.Listname)
	if err != nil {
		return scim.Group{}, err
	}
	members := make([]scim.Member, 0, len(addrs))
	for idx := range addrs {
		m := b.resolveMemberOutput(st, addrs[idx], baseURL)
		members = append(members, m)
	}
	disp := link.DisplayName
	if disp == "" {
		disp = ml.Listname
	}
	return scim.Group{
		Schemas:     []string{scim.SchemaGroup},
		ID:          link.SCIMID,
		ExternalID:  link.ExternalID,
		DisplayName: disp,
		Members:     members,
		Meta: &scim.Meta{
			ResourceType: "Group",
			Created:      time.Unix(link.CreatedAt, 0).UTC().Format(time.RFC3339),
			LastModified: time.Unix(link.UpdatedAt, 0).UTC().Format(time.RFC3339),
			Location:     strings.TrimRight(baseURL, "/") + "/Groups/" + link.SCIMID,
			Version:      scim.WeakETag(link.Version),
		},
	}, nil
}

func (b *scimBackend) resolveMemberOutput(st SCIMStore, addr, baseURL string) scim.Member {
	u, ok, err := b.srv.dir.GetUser(addr)
	if err == nil && ok {
		link, lErr := st.EnsureSCIMUserLink(u.ID, "")
		if lErr == nil {
			return scim.Member{
				Value:   link.SCIMID,
				Ref:     strings.TrimRight(baseURL, "/") + "/Users/" + link.SCIMID,
				Display: u.Username,
				Type:    "User",
			}
		}
	}
	return scim.Member{Value: addr, Display: addr}
}

func (b *scimBackend) resolveMemberInputs(st SCIMStore, auth scim.AuthContext, members []scim.Member) ([]string, *scim.Error) {
	out := make([]string, 0, len(members))
	seen := map[string]bool{}
	for idx := range members {
		val := strings.TrimSpace(members[idx].Value)
		if val == "" {
			continue
		}
		addr, sErr := b.resolveOneMemberInput(st, auth, val)
		if sErr != nil {
			return nil, sErr
		}
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	return out, nil
}

func (b *scimBackend) resolveOneMemberInput(st SCIMStore, auth scim.AuthContext, val string) (string, *scim.Error) {
	if strings.Contains(val, "@") {
		addr := strings.ToLower(val)
		if _, sErr := b.requireAddressInScope(auth, addr, "members"); sErr != nil {
			return "", sErr
		}
		return addr, nil
	}
	u, _, found, err := st.LookupSCIMUserBySCIMID(val)
	if err != nil {
		return "", scim.NewError(http.StatusInternalServerError, "", "failed to resolve group member")
	}
	if !found {
		return "", scim.NewError(http.StatusBadRequest, "invalidValue", "unknown group member id")
	}
	if !authAllowsDomain(auth, u.DomainID) {
		return "", scim.NewError(http.StatusForbidden, "", "group member is outside token scope")
	}
	return u.Username, nil
}

func (b *scimBackend) CreateGroup(_ context.Context, auth scim.AuthContext, in scim.Group, baseURL string) (scim.Group, uint64, error) {
	st, sErr := b.store()
	if sErr != nil {
		return scim.Group{}, 0, sErr
	}
	addr, domID, memberAddrs, pErr := b.prepareCreateGroup(st, auth, in)
	if pErr != nil {
		return scim.Group{}, 0, pErr
	}
	id, cErr := b.createSCIMGroupMList(addr, memberAddrs)
	if cErr != nil {
		return scim.Group{}, 0, cErr
	}
	return b.finalizeCreateGroup(st, auth, id, addr, domID, in, len(memberAddrs), baseURL)
}

func (b *scimBackend) prepareCreateGroup(st SCIMStore, auth scim.AuthContext, in scim.Group) (string, int64, []string, error) {
	addr, dErr := scim.DeriveGroupAddress(in.DisplayName, auth.DefaultDomainName)
	if dErr != nil {
		return "", 0, nil, dErr
	}
	domID, rErr := b.requireAddressInScope(auth, addr, "displayName")
	if rErr != nil {
		return "", 0, nil, rErr
	}
	memberAddrs, mErr := b.resolveMemberInputs(st, auth, in.Members)
	if mErr != nil {
		return "", 0, nil, mErr
	}
	return addr, domID, memberAddrs, nil
}

func (b *scimBackend) createSCIMGroupMList(addr string, memberAddrs []string) (int64, error) {
	id, cErr := b.srv.dir.CreateMList(addr, 0, 0)
	if cErr != nil {
		return 0, mapDirUserErr(cErr)
	}
	if len(memberAddrs) > 0 {
		if _, setErr := b.srv.dir.SetMembers(addr, memberAddrs); setErr != nil {
			return 0, scim.NewError(http.StatusBadRequest, "invalidValue", setErr.Error())
		}
	}
	return id, nil
}

func (b *scimBackend) finalizeCreateGroup(st SCIMStore, auth scim.AuthContext, id int64, addr string, domID int64, in scim.Group, memberCount int, baseURL string) (scim.Group, uint64, error) {
	link, lErr := st.EnsureSCIMGroupLink(id, in.ExternalID, strings.TrimSpace(in.DisplayName))
	if lErr != nil {
		return scim.Group{}, 0, lErr
	}
	ml, _, _, gErr := st.GetMListByID(id)
	if gErr != nil {
		return scim.Group{}, 0, gErr
	}
	b.recordSCIMAudit(auth, "scim_group.create", "mlist", addr, domID, map[string]any{"scim_id": link.SCIMID, "display_name": in.DisplayName, "members": memberCount})
	grp, bErr := b.buildSCIMGroup(st, ml, link, baseURL)
	return grp, link.Version, bErr
}

func (b *scimBackend) UpdateGroup(_ context.Context, auth scim.AuthContext, id string, in scim.Group, baseURL string) (scim.Group, uint64, error) {
	st, sErr := b.store()
	if sErr != nil {
		return scim.Group{}, 0, sErr
	}
	ml, domID, _, found, err := st.LookupSCIMGroupBySCIMID(id)
	if err != nil {
		return scim.Group{}, 0, err
	}
	if !found {
		return scim.Group{}, 0, scim.NewError(http.StatusNotFound, "", "group not found")
	}
	if !authAllowsDomain(auth, domID) {
		return scim.Group{}, 0, scim.NewError(http.StatusForbidden, "", "group is outside token scope")
	}
	if ml.LDAPMastered || ml.ListType != 0 {
		return scim.Group{}, 0, scim.NewError(http.StatusConflict, "", "group is not SCIM-editable")
	}
	memberAddrs, mErr := b.resolveMemberInputs(st, auth, in.Members)
	if mErr != nil {
		return scim.Group{}, 0, mErr
	}
	if _, setErr := b.srv.dir.SetMembers(ml.Listname, memberAddrs); setErr != nil {
		return scim.Group{}, 0, scim.NewError(http.StatusBadRequest, "invalidValue", setErr.Error())
	}
	link, lErr := st.TouchSCIMGroupLink(ml.ID, in.ExternalID, strings.TrimSpace(in.DisplayName), true, strings.TrimSpace(in.DisplayName) != "")
	if lErr != nil {
		return scim.Group{}, 0, lErr
	}
	b.recordSCIMAudit(auth, "scim_group.update", "mlist", ml.Listname, domID, map[string]any{"scim_id": link.SCIMID, "members": len(memberAddrs)})
	grp, bErr := b.buildSCIMGroup(st, ml, link, baseURL)
	return grp, link.Version, bErr
}

func (b *scimBackend) DeleteGroup(_ context.Context, auth scim.AuthContext, id string) error {
	st, sErr := b.store()
	if sErr != nil {
		return sErr
	}
	ml, domID, _, found, err := st.LookupSCIMGroupBySCIMID(id)
	if err != nil {
		return err
	}
	if !found {
		return scim.NewError(http.StatusNotFound, "", "group not found")
	}
	if !authAllowsDomain(auth, domID) {
		return scim.NewError(http.StatusForbidden, "", "group is outside token scope")
	}
	if ml.LDAPMastered || ml.ListType != 0 {
		return scim.NewError(http.StatusConflict, "", "group is not SCIM-editable")
	}
	if _, dErr := b.srv.dir.DeleteMList(ml.Listname); dErr != nil {
		return dErr
	}
	b.recordSCIMAudit(auth, "scim_group.delete", "mlist", ml.Listname, domID, map[string]any{"scim_id": id})
	return nil
}
