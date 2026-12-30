package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

type brandingEditorTarget struct {
	Scope      string
	ID         int64
	Label      string
	DomainName string
	OrgID      int64
}

func parseBrandingEditorScope(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == directory.BrandingScopeDomain || s == directory.BrandingScopeOrg {
		return s, true
	}
	return "", false
}

func (s *Server) resolveBrandingEditorTarget(scope string, id int64) (brandingEditorTarget, bool, error) {
	if scope == directory.BrandingScopeDomain {
		dd, found, err := s.dir.GetDomain(id)
		if err != nil || !found {
			return brandingEditorTarget{}, found, err
		}
		return brandingEditorTarget{Scope: scope, ID: id, Label: dd.Name, DomainName: dd.Name}, true, nil
	}
	org, found, err := s.dir.GetOrg(id)
	if err != nil || !found {
		return brandingEditorTarget{}, found, err
	}
	return brandingEditorTarget{Scope: scope, ID: id, Label: org.Name, OrgID: org.ID}, true, nil
}

func (s *Server) loadBrandingEditorState(target brandingEditorTarget) (directory.BrandingThemeState, error) {
	if target.Scope == directory.BrandingScopeDomain {
		return s.dir.GetDomainBrandingState(target.DomainName)
	}
	return s.dir.GetOrgBrandingState(target.OrgID)
}

func (s *Server) saveBrandingEditorDraft(target brandingEditorTarget, b directory.DomainBranding) (bool, error) {
	if target.Scope == directory.BrandingScopeDomain {
		if err := s.dir.SetDomainBrandingDraft(target.DomainName, b); err != nil {
			return false, err
		}
		return true, nil
	}
	return s.dir.SetOrgBrandingDraft(target.OrgID, b)
}

func (s *Server) discardBrandingEditorDraft(target brandingEditorTarget) (bool, error) {
	if target.Scope == directory.BrandingScopeDomain {
		if err := s.dir.DiscardDomainBrandingDraft(target.DomainName); err != nil {
			return false, err
		}
		return true, nil
	}
	return s.dir.DiscardOrgBrandingDraft(target.OrgID)
}

func (s *Server) publishBrandingEditor(target brandingEditorTarget) (bool, error) {
	if target.Scope == directory.BrandingScopeDomain {
		if err := s.dir.PublishDomainBranding(target.DomainName); err != nil {
			return false, err
		}
		return true, nil
	}
	return s.dir.PublishOrgBranding(target.OrgID)
}

func (s *Server) rollbackBrandingEditor(target brandingEditorTarget) (bool, error) {
	if target.Scope == directory.BrandingScopeDomain {
		return s.dir.RollbackDomainBranding(target.DomainName)
	}
	return s.dir.RollbackOrgBranding(target.OrgID)
}

func (s *Server) brandingEditorTargetFromPath(w http.ResponseWriter, r *http.Request, userID int64) (brandingEditorTarget, bool) {
	scope, ok := parseBrandingEditorScope(r.PathValue("scope"))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if !ok || err != nil || id <= 0 {
		http.Error(w, "invalid branding target", http.StatusBadRequest)
		return brandingEditorTarget{}, false
	}
	if !s.canManageBrandingScope(userID, scope, id) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return brandingEditorTarget{}, false
	}
	target, found, err := s.resolveBrandingEditorTarget(scope, id)
	if err != nil {
		s.fail(w, "could not load branding target", err, http.StatusInternalServerError)
		return brandingEditorTarget{}, false
	}
	if !found {
		http.Error(w, "branding target not found", http.StatusNotFound)
		return brandingEditorTarget{}, false
	}
	return target, true
}

func (s *Server) filterVisibleEditorDomains(userID int64) []directory.DomainInfo {
	doms, err := s.dir.ListDomains()
	if err != nil {
		return []directory.DomainInfo{}
	}
	perms := s.adminPerms(userID)
	out := make([]directory.DomainInfo, 0, len(doms))
	for i := range doms {
		if domainWriteAllowed(perms, doms[i].ID) {
			out = append(out, doms[i])
		}
	}
	return out
}

func (s *Server) filterVisibleEditorOrgs(userID int64) []directory.OrgInfo {
	orgs, err := s.dir.ListOrgs()
	if err != nil {
		return []directory.OrgInfo{}
	}
	out := make([]directory.OrgInfo, 0, len(orgs))
	for i := range orgs {
		if s.hasOrgScope(userID, orgs[i].ID) {
			out = append(out, orgs[i])
		}
	}
	return out
}

func pickInitialEditorTarget(scope string, id int64, doms []directory.DomainInfo, orgs []directory.OrgInfo) (string, int64) {
	if scope != "" && id > 0 {
		return scope, id
	}
	if len(doms) > 0 {
		return directory.BrandingScopeDomain, doms[0].ID
	}
	if len(orgs) > 0 {
		return directory.BrandingScopeOrg, orgs[0].ID
	}
	return "", 0
}

func (s *Server) buildEditorThemeJSON(state directory.BrandingThemeState, fallback directory.DomainBranding) string {
	active := state.Published
	if state.HasDraft {
		active = directory.MergeBranding(state.Draft, state.Published)
	}
	active = directory.MergeBranding(active, fallback)
	raw, err := json.Marshal(active)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func (s *Server) editorFallbackBranding(target brandingEditorTarget) directory.DomainBranding {
	if target.Scope != directory.BrandingScopeDomain {
		return directory.DomainBranding{}
	}
	eff, ok, err := s.dir.GetEffectiveDomainBranding(target.DomainName)
	if err != nil || !ok {
		return directory.DomainBranding{}
	}
	return eff
}

func (s *Server) editorActiveBranding(state directory.BrandingThemeState) directory.DomainBranding {
	if state.HasDraft {
		return directory.MergeBranding(state.Draft, state.Published)
	}
	return state.Published
}

func (s *Server) editorAssetsOrEmpty(target brandingEditorTarget) []directory.BrandingAsset {
	assets, err := s.dir.ListBrandingAssets(target.Scope, target.ID)
	if err != nil {
		return []directory.BrandingAsset{}
	}
	return assets
}

func (s *Server) populateEditorState(data map[string]any, userID int64, scope string, id int64) {
	if scope == "" || id <= 0 {
		return
	}
	if !s.canManageBrandingScope(userID, scope, id) {
		data["Forbidden"] = true
		return
	}
	target, found, err := s.resolveBrandingEditorTarget(scope, id)
	if err != nil {
		data["LoadError"] = s.notice("whitelabel.loadFailed", err)
		return
	}
	if !found {
		data["NotFound"] = true
		return
	}
	state, err := s.loadBrandingEditorState(target)
	if err != nil {
		data["LoadError"] = s.notice("whitelabel.loadFailed", err)
		return
	}
	active := s.editorActiveBranding(state)
	effFallback := s.editorFallbackBranding(target)
	data["Target"] = target
	data["State"] = state
	data["FormBrand"] = active
	data["Assets"] = s.editorAssetsOrEmpty(target)
	data["EditorInitialJSON"] = s.buildEditorThemeJSON(state, effFallback)
	data["Contrast"] = directory.ComputeBrandingContrast(directory.MergeBranding(active, effFallback))
}

func (s *Server) handleUIBrandingEditor(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	doms := s.filterVisibleEditorDomains(cl.UserID)
	orgs := s.filterVisibleEditorOrgs(cl.UserID)
	if len(doms) == 0 && len(orgs) == 0 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	qScope, scopeOK := parseBrandingEditorScope(r.URL.Query().Get("scope"))
	if !scopeOK {
		qScope = ""
	}
	qID, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("id")), 10, 64)
	if err != nil || qID < 0 {
		qID = 0
	}
	scope, id := pickInitialEditorTarget(qScope, qID, doms, orgs)
	data := map[string]any{
		"Nav":          "themeEditor",
		"CSRF":         csrfCookieValue(r),
		"Domains":      doms,
		"Orgs":         orgs,
		"RadiusOpts":   []string{"none", "sm", "md", "lg", "xl"},
		"FontOpts":     []string{"system", "inter", "ibm-plex-sans", "source-sans", "georgia", "mono"},
		"ShadowOpts":   []string{"none", "flat", "soft", "elevated"},
		"ButtonOpts":   []string{"solid", "outline"},
		"AlignOpts":    []string{"left", "center", "right"},
		"LayoutOpts":   []string{"split", "centered"},
		"SizeOpts":     []string{"sm", "md", "lg"},
		"SidebarOpts":  []string{"logo-and-name", "logo-only", "name-only"},
		"SelectedKind": scope,
		"SelectedID":   id,
	}
	s.populateEditorState(data, cl.UserID, scope, id)
	s.render(w, r, "branding_editor.html", data)
}

func (s *Server) uiEditorActionRedirect(w http.ResponseWriter, target brandingEditorTarget) {
	w.Header().Set("HX-Redirect", "/admin/ui/branding/editor?scope="+target.Scope+"&id="+strconv.FormatInt(target.ID, 10))
	w.WriteHeader(http.StatusOK)
}

func (s *Server) uiEditorAuthorized(w http.ResponseWriter, r *http.Request) (brandingEditorTarget, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return brandingEditorTarget{}, false
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return brandingEditorTarget{}, false
	}
	return s.brandingEditorTargetFromPath(w, r, cl.UserID)
}

func (s *Server) handleUISaveBrandingDraft(w http.ResponseWriter, r *http.Request) {
	target, ok := s.uiEditorAuthorized(w, r)
	if !ok {
		return
	}
	b, fErr := brandingFromForm(r)
	if fErr != nil {
		s.render(w, r, "user-status", map[string]any{"Error": "domainDetail.brandingInvalid"})
		return
	}
	if err := b.Validate(); err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": "domainDetail.brandingInvalid"})
		return
	}
	if _, err := s.saveBrandingEditorDraft(target, b); err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": s.notice("domainDetail.brandingFailed", err)})
		return
	}
	s.uiEditorActionRedirect(w, target)
}

func (s *Server) handleUIPublishBranding(w http.ResponseWriter, r *http.Request) {
	target, ok := s.uiEditorAuthorized(w, r)
	if !ok {
		return
	}
	_, err := s.publishBrandingEditor(target)
	if errors.Is(err, directory.ErrNoBrandingDraft) {
		s.render(w, r, "user-status", map[string]any{"Error": "themeEditor.noDraft"})
		return
	}
	if err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": s.notice("themeEditor.publishFailed", err)})
		return
	}
	s.uiEditorActionRedirect(w, target)
}

func (s *Server) handleUIDiscardBrandingDraft(w http.ResponseWriter, r *http.Request) {
	target, ok := s.uiEditorAuthorized(w, r)
	if !ok {
		return
	}
	if _, err := s.discardBrandingEditorDraft(target); err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": s.notice("themeEditor.discardFailed", err)})
		return
	}
	s.uiEditorActionRedirect(w, target)
}

func (s *Server) handleUIRollbackBranding(w http.ResponseWriter, r *http.Request) {
	target, ok := s.uiEditorAuthorized(w, r)
	if !ok {
		return
	}
	rolled, err := s.rollbackBrandingEditor(target)
	if err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": s.notice("themeEditor.rollbackFailed", err)})
		return
	}
	if !rolled {
		s.render(w, r, "user-status", map[string]any{"Error": "themeEditor.noPrevious"})
		return
	}
	s.uiEditorActionRedirect(w, target)
}

// --- JSON API ---

func (s *Server) handleGetBrandingThemeAPI(w http.ResponseWriter, r *http.Request) {
	target, ok := s.brandingEditorTargetFromPath(w, r, claimsOf(r).UserID)
	if !ok {
		return
	}
	state, err := s.loadBrandingEditorState(target)
	if err != nil {
		s.fail(w, "could not load branding theme", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, state)
}

func (s *Server) handleSetBrandingDraftAPI(w http.ResponseWriter, r *http.Request) {
	target, ok := s.brandingEditorTargetFromPath(w, r, claimsOf(r).UserID)
	if !ok {
		return
	}
	var b directory.DomainBranding
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&b); err != nil {
		http.Error(w, "invalid branding payload", http.StatusBadRequest)
		return
	}
	if err := b.Validate(); err != nil {
		s.fail(w, "invalid branding", err, http.StatusBadRequest)
		return
	}
	if _, err := s.saveBrandingEditorDraft(target, b); err != nil {
		s.fail(w, "could not save branding draft", err, http.StatusInternalServerError)
		return
	}
	state, err := s.loadBrandingEditorState(target)
	if err != nil {
		s.fail(w, "could not reload branding theme", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, state)
}

func (s *Server) handlePublishBrandingAPI(w http.ResponseWriter, r *http.Request) {
	target, ok := s.brandingEditorTargetFromPath(w, r, claimsOf(r).UserID)
	if !ok {
		return
	}
	_, err := s.publishBrandingEditor(target)
	if errors.Is(err, directory.ErrNoBrandingDraft) {
		http.Error(w, "no branding draft to publish", http.StatusBadRequest)
		return
	}
	if err != nil {
		s.fail(w, "could not publish branding", err, http.StatusInternalServerError)
		return
	}
	state, err := s.loadBrandingEditorState(target)
	if err != nil {
		s.fail(w, "could not reload branding theme", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, state)
}

func (s *Server) handleDiscardBrandingDraftAPI(w http.ResponseWriter, r *http.Request) {
	target, ok := s.brandingEditorTargetFromPath(w, r, claimsOf(r).UserID)
	if !ok {
		return
	}
	if _, err := s.discardBrandingEditorDraft(target); err != nil {
		s.fail(w, "could not discard branding draft", err, http.StatusInternalServerError)
		return
	}
	state, err := s.loadBrandingEditorState(target)
	if err != nil {
		s.fail(w, "could not reload branding theme", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, state)
}

func (s *Server) handleRollbackBrandingAPI(w http.ResponseWriter, r *http.Request) {
	target, ok := s.brandingEditorTargetFromPath(w, r, claimsOf(r).UserID)
	if !ok {
		return
	}
	rolled, err := s.rollbackBrandingEditor(target)
	if err != nil {
		s.fail(w, "could not rollback branding", err, http.StatusInternalServerError)
		return
	}
	if !rolled {
		http.Error(w, "no previous branding snapshot", http.StatusBadRequest)
		return
	}
	state, err := s.loadBrandingEditorState(target)
	if err != nil {
		s.fail(w, "could not reload branding theme", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, state)
}
