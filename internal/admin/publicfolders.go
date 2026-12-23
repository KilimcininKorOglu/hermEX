package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/publicfolder"
)

// anyoneGrantee is the literal token an administrator types to grant a public
// folder to every authenticated user in the domain. It maps to the store's
// "default" member, which a per-domain public store scopes to that domain (a
// caller only ever reaches their own domain's store), so "anyone" means
// "anyone in this domain" without a domain column on the permission row.
const anyoneGrantee = "anyone"

// pubGrantView is one member row of a public folder's permission table for display:
// the default member is relabelled "anyone", and the rights bitmask is named.
type pubGrantView struct {
	MemberID int64
	Name     string
	Level    string
}

// pubFolderView is one public folder with its grants, projected for the admin page.
type pubFolderView struct {
	ID         int64
	ParentID   *int64
	Name       string
	Grants     []pubGrantView
	Mail       *directory.PublicFolderMailConfig
	AliasesCSV string
	SendAsCSV  string
}

func (s *Server) publicFolderMailStore() (directory.PublicFolderMailStore, bool) {
	st, ok := s.dir.(directory.PublicFolderMailStore)
	return st, ok
}

func (s *Server) publicFolderMailMap(domain string) map[int64]directory.PublicFolderMailConfig {
	st, ok := s.publicFolderMailStore()
	if !ok {
		return nil
	}
	cfgs, err := st.ListPublicFolderMailConfigs(domain)
	if err != nil {
		return nil
	}
	out := make(map[int64]directory.PublicFolderMailConfig, len(cfgs))
	for i := range cfgs {
		out[cfgs[i].FolderID] = cfgs[i]
	}
	return out
}

func (s *Server) deletePublicFolderMailBestEffort(domain string, fid int64) {
	st, ok := s.publicFolderMailStore()
	if !ok {
		return
	}
	if _, err := st.DeletePublicFolderMailConfig(domain, fid); err != nil {
		return
	}
}

// publicFolderViews loads a domain's public folders and projects them for display,
// relabelling the default member as "anyone" and naming each rights level.
func (s *Server) publicFolderViews(domain string) ([]pubFolderView, error) {
	folders, err := s.pub.Folders(domain)
	if err != nil {
		return nil, err
	}
	mailByFID := s.publicFolderMailMap(domain)
	out := make([]pubFolderView, 0, len(folders))
	for _, f := range folders {
		grants := make([]pubGrantView, 0, len(f.Grants))
		for _, g := range f.Grants {
			name := g.Name
			if g.MemberID == mapi.MemberIDDefault {
				name = anyoneGrantee
			}
			grants = append(grants, pubGrantView{MemberID: g.MemberID, Name: name, Level: rightsLevelName(g.Rights)})
		}
		v := pubFolderView{ID: f.ID, ParentID: f.ParentID, Name: f.DisplayName, Grants: grants}
		if mc, ok := mailByFID[f.ID]; ok {
			cp := mc
			v.Mail = &cp
			v.AliasesCSV = strings.Join(mc.Aliases, ", ")
			v.SendAsCSV = strings.Join(mc.SendAsUsers, ", ")
		}
		out = append(out, v)
	}
	return out, nil
}

// renderPublicPanel renders the folder/grant panel for one domain (the htmx swap
// target), carrying an optional error. An empty domain renders the panel empty.
func (s *Server) renderPublicPanel(w http.ResponseWriter, r *http.Request, domain, csrf, errMsg string) {
	data := map[string]any{"Domain": domain, "CSRF": csrf, "Levels": folderRightsLevels}
	if domain != "" {
		folders, err := s.publicFolderViews(domain)
		if err != nil && errMsg == "" {
			errMsg = s.notice("publicFolders.unread", err)
		}
		data["Folders"] = folders
	}
	data["Error"] = errMsg
	s.render(w, r, "public-folders-panel", data)
}

// handleUIPublicFolders renders the public-folders management page: a domain picker
// and, when a domain is selected, that domain's folders and grants (system admins).
func (s *Server) handleUIPublicFolders(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		s.fail(w, "could not list domains", err, http.StatusInternalServerError)
		return
	}
	domain := r.FormValue("domain")
	data := map[string]any{
		"Nav": "publicfolders", "CSRF": csrfCookieValue(r),
		"Domains": domains, "Domain": domain, "Levels": folderRightsLevels,
	}
	if domain != "" {
		folders, ferr := s.publicFolderViews(domain)
		if ferr != nil {
			data["Error"] = s.notice("publicFolders.unread", ferr)
		}
		data["Folders"] = folders
	}
	s.render(w, r, "public_folders.html", data)
}

// handleUIPublicFoldersPanel renders just the folder/grant panel for the domain the
// picker selected (the htmx swap when the domain changes).
func (s *Server) handleUIPublicFoldersPanel(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	s.renderPublicPanel(w, r, r.FormValue("domain"), csrfCookieValue(r), "")
}

// handleUICreatePublicFolder provisions the domain's public store if absent and
// creates a folder from the panel form, then re-renders the panel.
func (s *Server) handleUICreatePublicFolder(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	domain := r.PostFormValue("domain")
	name := strings.TrimSpace(r.PostFormValue("name"))
	parentFID, parentOK := parseOptionalParentFID(r.PostFormValue("parent_fid"))
	errMsg := ""
	switch {
	case domain == "":
		errMsg = "publicFolders.selectDomainFirst"
	case name == "":
		errMsg = "publicFolders.enterName"
	case !parentOK:
		errMsg = "publicFolders.badParent"
	default:
		if _, err := s.pub.CreateSubfolder(domain, parentFID, name); err != nil {
			errMsg = s.notice("publicFolders.createFailed", err)
		}
	}
	s.renderPublicPanel(w, r, domain, csrfCookieValue(r), errMsg)
}

func parseOptionalParentFID(raw string) (*int64, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, true
	}
	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || v <= 0 {
		return nil, false
	}
	return &v, true
}

func (s *Server) handleUIRenamePublicFolder(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	domain := r.PostFormValue("domain")
	fid, fidErr := strconv.ParseInt(r.PostFormValue("fid"), 10, 64)
	name := strings.TrimSpace(r.PostFormValue("name"))
	errMsg := ""
	switch {
	case fidErr != nil:
		errMsg = s.notice("publicFolders.renameFailed", fidErr)
	case name == "":
		errMsg = "publicFolders.enterName"
	default:
		if err := s.pub.RenameFolder(domain, fid, name); err != nil {
			errMsg = s.notice("publicFolders.renameFailed", err)
		}
	}
	s.renderPublicPanel(w, r, domain, csrfCookieValue(r), errMsg)
}

// handleUIDeletePublicFolder deletes a public folder and re-renders the panel.
func (s *Server) handleUIDeletePublicFolder(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	domain := r.PostFormValue("domain")
	fid, fidErr := strconv.ParseInt(r.PostFormValue("fid"), 10, 64)
	errMsg := ""
	if fidErr != nil {
		errMsg = s.notice("publicFolders.deleteFailed", fidErr)
	} else if err := s.pub.DeleteFolder(domain, fid); err != nil {
		// The structural-folder refusal is the service's own rule, not a store
		// failure, so it keeps its message: it is the reason the operator needs.
		if errors.Is(err, publicfolder.ErrStructuralFolder) {
			errMsg = "publicFolders.structural"
		} else {
			errMsg = s.notice("publicFolders.deleteFailed", err)
		}
	} else {
		s.deletePublicFolderMailBestEffort(domain, fid)
	}
	s.renderPublicPanel(w, r, domain, csrfCookieValue(r), errMsg)
}

// handleUISetPublicGrant adds or updates a member's rights on a public folder from
// the panel's grant form, then re-renders the panel. The grantee is either the
// literal "anyone" (the org-wide default member) or a real user in the same domain.
func (s *Server) handleUISetPublicGrant(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	domain := r.PostFormValue("domain")
	fid, fidErr := strconv.ParseInt(r.PostFormValue("fid"), 10, 64)
	rights, rightsOK := formRights(r)
	change, errMsg := s.publicGrantChange(domain, r.PostFormValue("grantee"), rights)
	switch {
	case fidErr != nil:
		errMsg = s.notice("publicFolders.grantFailed", fidErr)
	case !rightsOK:
		errMsg = "folderPerms.rightsInvalid"
	case errMsg == "":
		if err := s.pub.Grant(domain, fid, change); err != nil {
			errMsg = s.notice("publicFolders.grantFailed", err)
		}
	}
	s.renderPublicPanel(w, r, domain, csrfCookieValue(r), errMsg)
}

// handleUIRemovePublicGrant drops a member from a public folder and re-renders the
// panel.
func (s *Server) handleUIRemovePublicGrant(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	domain := r.PostFormValue("domain")
	fid, fidErr := strconv.ParseInt(r.PostFormValue("fid"), 10, 64)
	memberID, memberOK := formMemberID(r)
	errMsg := ""
	change := objectstore.PermissionChange{Op: objectstore.PermRemove, MemberID: memberID}
	switch {
	case fidErr != nil:
		errMsg = s.notice("publicFolders.removeFailed", fidErr)
	case !memberOK:
		errMsg = "folderPerms.memberInvalid"
	default:
		if err := s.pub.Grant(domain, fid, change); err != nil {
			errMsg = s.notice("publicFolders.removeFailed", err)
		}
	}
	s.renderPublicPanel(w, r, domain, csrfCookieValue(r), errMsg)
}

// publicGrantChange validates a grantee and builds the permission change to add. The
// grantee is "anyone" (the default member) or a real user whose primary address is
// in the same domain, a cross-domain grantee would be inert, since a caller only
// reaches their own domain's store, so it is rejected as a clear error rather than
// stored silently dead. It returns a non-empty errMsg on rejection.
func (s *Server) publicGrantChange(domain, grantee string, rights uint32) (objectstore.PermissionChange, string) {
	grantee = strings.ToLower(strings.TrimSpace(grantee))
	if grantee == "" {
		return objectstore.PermissionChange{}, "publicFolders.enterGrantee"
	}
	if grantee == anyoneGrantee {
		return objectstore.PermissionChange{Op: objectstore.PermAdd, MemberID: mapi.MemberIDDefault, Rights: rights}, ""
	}
	member, ok, err := s.canonicalMember(grantee)
	memberDomain := directory.AddressDomain(member)
	switch {
	case err != nil:
		return objectstore.PermissionChange{}, s.notice("publicFolders.lookupFailed", err)
	case !ok:
		return objectstore.PermissionChange{}, "publicFolders.noSuchUser"
	case !strings.EqualFold(memberDomain, domain):
		return objectstore.PermissionChange{}, "publicFolders.otherDomain"
	}
	return objectstore.PermissionChange{Op: objectstore.PermAdd, Username: member, Rights: rights}, ""
}

// handleGetPublicFolders returns a domain's public folders with their grants as JSON
// (system administrators only). Read-only: it never provisions a store.
func (s *Server) handleGetPublicFolders(w http.ResponseWriter, r *http.Request) {
	domain := r.URL.Query().Get("domain")
	if domain == "" {
		http.Error(w, "domain required", http.StatusBadRequest)
		return
	}
	folders, err := s.pub.Folders(domain)
	if err != nil {
		s.fail(w, "could not read public folders", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, s.publicFoldersJSONWithMail(domain, folders))
}

// publicFolderJSON is one public folder with its grants for the JSON API.
type publicFolderJSON struct {
	ID       int64                             `json:"id"`
	ParentID *int64                            `json:"parent_id,omitempty"`
	Name     string                            `json:"name"`
	Grants   []folderMemberJSON                `json:"grants"`
	Mail     *directory.PublicFolderMailConfig `json:"mail,omitempty"`
}

func (s *Server) publicFoldersJSONWithMail(domain string, folders []publicfolder.FolderWithGrants) []publicFolderJSON {
	out := publicFoldersJSON(folders)
	mailByFID := s.publicFolderMailMap(domain)
	for i := range out {
		if mc, ok := mailByFID[out[i].ID]; ok {
			cp := mc
			out[i].Mail = &cp
		}
	}
	return out
}

// publicFoldersJSON projects the service folders to the JSON shape, naming each
// member's rights level and reporting the default member's wire id as stored.
func publicFoldersJSON(folders []publicfolder.FolderWithGrants) []publicFolderJSON {
	out := make([]publicFolderJSON, 0, len(folders))
	for _, f := range folders {
		grants := make([]folderMemberJSON, 0, len(f.Grants))
		for _, g := range f.Grants {
			grants = append(grants, folderMemberJSON{MemberID: g.MemberID, Name: g.Name, Rights: g.Rights, Level: rightsLevelName(g.Rights)})
		}
		out = append(out, publicFolderJSON{ID: f.ID, ParentID: f.ParentID, Name: f.DisplayName, Grants: grants})
	}
	return out
}

func (s *Server) handleCreatePublicFolderREST(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Domain   string `json:"domain"`
		ParentID *int64 `json:"parent_id,omitempty"`
		Name     string `json:"name"`
	}
	if !decodePublicJSON(w, r, &in) {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(in.Domain))
	name := strings.TrimSpace(in.Name)
	if domain == "" || name == "" {
		http.Error(w, "domain and name are required", http.StatusBadRequest)
		return
	}
	fid, err := s.pub.CreateSubfolder(domain, in.ParentID, name)
	if err != nil {
		writePublicRESTErr(w, err)
		return
	}
	writeJSONStatus(w, http.StatusCreated, map[string]any{
		"id": fid, "domain": domain, "parent_id": in.ParentID, "name": name,
	})
}

func (s *Server) handleRenamePublicFolderREST(w http.ResponseWriter, r *http.Request) {
	fid, ok := parsePathInt64(w, r, "fid", "folder id")
	if !ok {
		return
	}
	var in struct {
		Domain string `json:"domain"`
		Name   string `json:"name"`
	}
	if !decodePublicJSON(w, r, &in) {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(in.Domain))
	name := strings.TrimSpace(in.Name)
	if domain == "" || name == "" {
		http.Error(w, "domain and name are required", http.StatusBadRequest)
		return
	}
	if err := s.pub.RenameFolder(domain, fid, name); err != nil {
		writePublicRESTErr(w, err)
		return
	}
	writeJSON(w, map[string]any{"id": fid, "domain": domain, "name": name})
}

func (s *Server) handleDeletePublicFolderREST(w http.ResponseWriter, r *http.Request) {
	fid, ok := parsePathInt64(w, r, "fid", "folder id")
	if !ok {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if domain == "" {
		http.Error(w, "domain is required", http.StatusBadRequest)
		return
	}
	if err := s.pub.DeleteFolder(domain, fid); err != nil {
		writePublicRESTErr(w, err)
		return
	}
	s.deletePublicFolderMailBestEffort(domain, fid)
	writeJSON(w, map[string]bool{"deleted": true})
}

func (s *Server) handleGrantPublicFolderREST(w http.ResponseWriter, r *http.Request) {
	fid, ok := parsePathInt64(w, r, "fid", "folder id")
	if !ok {
		return
	}
	var in struct {
		Domain  string `json:"domain"`
		Grantee string `json:"grantee"`
		Rights  string `json:"rights"`
	}
	if !decodePublicJSON(w, r, &in) {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(in.Domain))
	rights, rOK := parseFolderRights(in.Rights)
	if domain == "" || !rOK {
		http.Error(w, "valid domain and rights are required", http.StatusBadRequest)
		return
	}
	change, msg := s.publicGrantChange(domain, in.Grantee, rights)
	if msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	if err := s.pub.Grant(domain, fid, change); err != nil {
		writePublicRESTErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"granted": true})
}

func (s *Server) handleRevokePublicFolderREST(w http.ResponseWriter, r *http.Request) {
	fid, ok := parsePathInt64(w, r, "fid", "folder id")
	if !ok {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	grantee := strings.ToLower(strings.TrimSpace(r.PathValue("grantee")))
	if domain == "" || grantee == "" {
		http.Error(w, "domain and grantee are required", http.StatusBadRequest)
		return
	}
	folders, err := s.pub.Folders(domain)
	if err != nil {
		writePublicRESTErr(w, err)
		return
	}
	memberID, found := resolvePublicMemberID(folders, fid, grantee)
	if !found {
		http.Error(w, "grantee not found", http.StatusNotFound)
		return
	}
	if err := s.pub.Grant(domain, fid, objectstore.PermissionChange{Op: objectstore.PermRemove, MemberID: memberID}); err != nil {
		writePublicRESTErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"revoked": true})
}

func decodePublicJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return false
	}
	return true
}

func writePublicRESTErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, publicfolder.ErrStructuralFolder), errors.Is(err, publicfolder.ErrBadDomain):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, objectstore.ErrNotProvisioned), errors.Is(err, objectstore.ErrNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, objectstore.ErrFolderExists):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
}

func (s *Server) handleGetPublicFolderMailREST(w http.ResponseWriter, r *http.Request) {
	fid, ok := parsePathInt64(w, r, "fid", "folder id")
	if !ok {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if domain == "" {
		http.Error(w, "domain is required", http.StatusBadRequest)
		return
	}
	st, hasStore := s.publicFolderMailStore()
	if !hasStore {
		http.Error(w, "mail-enabled public folders unavailable", http.StatusNotImplemented)
		return
	}
	cfg, found, err := st.GetPublicFolderMailConfig(domain, fid)
	if err != nil {
		s.fail(w, "could not read public folder mail config", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "mail config not found", http.StatusNotFound)
		return
	}
	writeJSON(w, cfg)
}

type publicFolderMailRESTIn struct {
	Domain           string   `json:"domain"`
	PrimaryEmail     string   `json:"primary_email"`
	DisplayName      string   `json:"display_name"`
	Aliases          []string `json:"aliases"`
	Enabled          *bool    `json:"enabled"`
	RequireAuth      *bool    `json:"require_auth"`
	HiddenFromGAL    *bool    `json:"hidden_from_gal"`
	CopySentToFolder *bool    `json:"copy_sent_to_folder"`
	SendAsUsers      []string `json:"send_as_users"`
}

func (s *Server) handleSetPublicFolderMailREST(w http.ResponseWriter, r *http.Request) {
	fid, ok := parsePathInt64(w, r, "fid", "folder id")
	if !ok {
		return
	}
	var in publicFolderMailRESTIn
	if !decodePublicJSON(w, r, &in) {
		return
	}
	st, hasStore := s.publicFolderMailStore()
	if !hasStore {
		http.Error(w, "mail-enabled public folders unavailable", http.StatusNotImplemented)
		return
	}
	domain := strings.ToLower(strings.TrimSpace(in.Domain))
	if !s.publicFolderExistsInDomain(domain, fid) {
		http.Error(w, "public folder not found", http.StatusNotFound)
		return
	}
	cfg := buildPFMailConfigFromREST(domain, fid, in)
	saved, err := st.SetPublicFolderMailConfig(cfg)
	if err != nil {
		s.fail(w, "invalid public folder mail config", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "directory", Action: "public_folder.mail_set", TargetType: "public_folder",
		Target: strconv.FormatInt(fid, 10), DetailsJSON: encodeSanitizedDetails(map[string]any{"domain": domain, "primary_email": saved.PrimaryEmail}),
	})
	writeJSON(w, saved)
}

func buildPFMailConfigFromREST(domain string, fid int64, in publicFolderMailRESTIn) directory.PublicFolderMailConfig {
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	requireAuth := true
	if in.RequireAuth != nil {
		requireAuth = *in.RequireAuth
	}
	hidden := false
	if in.HiddenFromGAL != nil {
		hidden = *in.HiddenFromGAL
	}
	copySent := false
	if in.CopySentToFolder != nil {
		copySent = *in.CopySentToFolder
	}
	return directory.PublicFolderMailConfig{
		DomainName:       domain,
		FolderID:         fid,
		PrimaryEmail:     in.PrimaryEmail,
		DisplayName:      in.DisplayName,
		Aliases:          in.Aliases,
		Enabled:          enabled,
		RequireAuth:      requireAuth,
		HiddenFromGAL:    hidden,
		CopySentToFolder: copySent,
		SendAsUsers:      in.SendAsUsers,
	}
}

func (s *Server) publicFolderExistsInDomain(domain string, fid int64) bool {
	if domain == "" || fid < int64(mapi.PublicFIDUnassignedStart) {
		return false
	}
	folders, err := s.pub.Folders(domain)
	if err != nil {
		return false
	}
	for i := range folders {
		if folders[i].ID == fid {
			return true
		}
	}
	return false
}

func (s *Server) handleDeletePublicFolderMailREST(w http.ResponseWriter, r *http.Request) {
	fid, ok := parsePathInt64(w, r, "fid", "folder id")
	if !ok {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if domain == "" {
		http.Error(w, "domain is required", http.StatusBadRequest)
		return
	}
	st, hasStore := s.publicFolderMailStore()
	if !hasStore {
		http.Error(w, "mail-enabled public folders unavailable", http.StatusNotImplemented)
		return
	}
	deleted, err := st.DeletePublicFolderMailConfig(domain, fid)
	if err != nil {
		s.fail(w, "could not delete public folder mail config", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "mail config not found", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]bool{"deleted": true})
}

func (s *Server) handleUISetPublicFolderMail(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.PostFormValue("domain")))
	fid, fidErr := strconv.ParseInt(r.PostFormValue("fid"), 10, 64)
	errMsg := ""
	st, hasStore := s.publicFolderMailStore()
	switch {
	case !hasStore:
		errMsg = "publicFolders.mailFailed"
	case fidErr != nil || !s.publicFolderExistsInDomain(domain, fid):
		errMsg = "publicFolders.mailFailed"
	default:
		cfg := directory.PublicFolderMailConfig{
			DomainName:       domain,
			FolderID:         fid,
			PrimaryEmail:     r.PostFormValue("primary_email"),
			DisplayName:      r.PostFormValue("display_name"),
			Aliases:          splitCSVList(r.PostFormValue("aliases")),
			Enabled:          r.PostFormValue("enabled") == "1",
			RequireAuth:      r.PostFormValue("require_auth") == "1",
			HiddenFromGAL:    r.PostFormValue("hidden_from_gal") == "1",
			CopySentToFolder: r.PostFormValue("copy_sent_to_folder") == "1",
			SendAsUsers:      splitCSVList(r.PostFormValue("send_as_users")),
		}
		if _, err := st.SetPublicFolderMailConfig(cfg); err != nil {
			errMsg = s.notice("publicFolders.mailFailed", err)
		}
	}
	s.renderPublicPanel(w, r, domain, csrfCookieValue(r), errMsg)
}

func (s *Server) handleUIDeletePublicFolderMail(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.PostFormValue("domain")))
	fid, fidErr := strconv.ParseInt(r.PostFormValue("fid"), 10, 64)
	errMsg := ""
	if st, hasStore := s.publicFolderMailStore(); !hasStore || fidErr != nil {
		errMsg = "publicFolders.mailFailed"
	} else if _, err := st.DeletePublicFolderMailConfig(domain, fid); err != nil {
		errMsg = s.notice("publicFolders.mailFailed", err)
	}
	s.renderPublicPanel(w, r, domain, csrfCookieValue(r), errMsg)
}
