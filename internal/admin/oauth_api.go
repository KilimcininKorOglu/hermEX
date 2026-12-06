package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"hermex/internal/directory"
)

type oauthProviderView struct {
	ID                    int64  `json:"id"`
	Name                  string `json:"name"`
	ProviderType          string `json:"provider_type"`
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	IntrospectionEndpoint string `json:"introspection_endpoint"`
	ClientID              string `json:"client_id"`
	ClientSecretSet       bool   `json:"client_secret_set"`
	Audience              string `json:"audience"`
	Scopes                string `json:"scopes"`
	UsernameClaim         string `json:"username_claim"`
	Enabled               bool   `json:"enabled"`
	CreatedAt             int64  `json:"created_at"`
	UpdatedAt             int64  `json:"updated_at"`
}

func viewOfOAuthProvider(p directory.OAuthProvider) oauthProviderView {
	return oauthProviderView{
		ID:                    p.ID,
		Name:                  p.Name,
		ProviderType:          p.ProviderType,
		Issuer:                p.Issuer,
		AuthorizationEndpoint: p.AuthorizationEndpoint,
		TokenEndpoint:         p.TokenEndpoint,
		JWKSURI:               p.JWKSURI,
		IntrospectionEndpoint: p.IntrospectionEndpoint,
		ClientID:              p.ClientID,
		ClientSecretSet:       p.ClientSecret != "",
		Audience:              p.Audience,
		Scopes:                p.Scopes,
		UsernameClaim:         p.UsernameClaim,
		Enabled:               p.Enabled,
		CreatedAt:             p.CreatedAt,
		UpdatedAt:             p.UpdatedAt,
	}
}

type oauthProviderInput struct {
	Name                  string `json:"name"`
	ProviderType          string `json:"provider_type"`
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	IntrospectionEndpoint string `json:"introspection_endpoint"`
	ClientID              string `json:"client_id"`
	ClientSecret          string `json:"client_secret"`
	Audience              string `json:"audience"`
	Scopes                string `json:"scopes"`
	UsernameClaim         string `json:"username_claim"`
	Enabled               *bool  `json:"enabled"`
}

func (in oauthProviderInput) toModel(id int64, defaultEnabled bool) directory.OAuthProvider {
	en := defaultEnabled
	if in.Enabled != nil {
		en = *in.Enabled
	}
	return directory.OAuthProvider{
		ID:                    id,
		Name:                  in.Name,
		ProviderType:          in.ProviderType,
		Issuer:                in.Issuer,
		AuthorizationEndpoint: in.AuthorizationEndpoint,
		TokenEndpoint:         in.TokenEndpoint,
		JWKSURI:               in.JWKSURI,
		IntrospectionEndpoint: in.IntrospectionEndpoint,
		ClientID:              in.ClientID,
		ClientSecret:          in.ClientSecret,
		Audience:              in.Audience,
		Scopes:                in.Scopes,
		UsernameClaim:         in.UsernameClaim,
		Enabled:               en,
	}
}

type oauthBindingView struct {
	ID           int64  `json:"id"`
	DomainID     int64  `json:"domain_id"`
	Domain       string `json:"domain"`
	ProviderID   int64  `json:"provider_id"`
	ProviderName string `json:"provider_name"`
	UseBuiltin   bool   `json:"use_builtin"`
	RequireOAuth bool   `json:"require_oauth"`
	Enabled      bool   `json:"enabled"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

func viewOfOAuthBinding(b directory.OAuthDomainBinding) oauthBindingView {
	return oauthBindingView{
		ID:           b.ID,
		DomainID:     b.DomainID,
		Domain:       b.Domain,
		ProviderID:   b.ProviderID,
		ProviderName: b.ProviderName,
		UseBuiltin:   b.UseBuiltin,
		RequireOAuth: b.RequireOAuth,
		Enabled:      b.Enabled,
		CreatedAt:    b.CreatedAt,
		UpdatedAt:    b.UpdatedAt,
	}
}

type oauthBindingInput struct {
	DomainID     int64 `json:"domain_id"`
	ProviderID   int64 `json:"provider_id"`
	UseBuiltin   *bool `json:"use_builtin"`
	RequireOAuth *bool `json:"require_oauth"`
	Enabled      *bool `json:"enabled"`
}

type oauthClientView struct {
	ID              int64  `json:"id"`
	ClientID        string `json:"client_id"`
	Name            string `json:"name"`
	ClientSecretSet bool   `json:"client_secret_set"`
	RedirectURIs    string `json:"redirect_uris"`
	Scopes          string `json:"scopes"`
	IsPublic        bool   `json:"is_public"`
	Enabled         bool   `json:"enabled"`
	CreatedAt       int64  `json:"created_at"`
	UpdatedAt       int64  `json:"updated_at"`
}

func viewOfOAuthClient(c directory.OAuthClient) oauthClientView {
	return oauthClientView{
		ID:              c.ID,
		ClientID:        c.ClientID,
		Name:            c.Name,
		ClientSecretSet: c.ClientSecret != "",
		RedirectURIs:    c.RedirectURIs,
		Scopes:          c.Scopes,
		IsPublic:        c.IsPublic,
		Enabled:         c.Enabled,
		CreatedAt:       c.CreatedAt,
		UpdatedAt:       c.UpdatedAt,
	}
}

type oauthClientInput struct {
	ClientID     string `json:"client_id"`
	Name         string `json:"name"`
	ClientSecret string `json:"client_secret"`
	RedirectURIs string `json:"redirect_uris"`
	Scopes       string `json:"scopes"`
	IsPublic     *bool  `json:"is_public"`
	Enabled      *bool  `json:"enabled"`
}

type oauthGrantView struct {
	ID         int64  `json:"id"`
	UserID     int64  `json:"user_id"`
	UserEmail  string `json:"user_email"`
	ClientID   string `json:"client_id"`
	ClientName string `json:"client_name"`
	Scopes     string `json:"scopes"`
	ExpiresAt  int64  `json:"expires_at"`
	LastUsedAt int64  `json:"last_used_at"`
	CreatedAt  int64  `json:"created_at"`
	Revoked    bool   `json:"revoked"`
}

func viewOfOAuthGrant(g directory.OAuthGrant) oauthGrantView {
	return oauthGrantView{
		ID:         g.ID,
		UserID:     g.UserID,
		UserEmail:  g.UserEmail,
		ClientID:   g.ClientID,
		ClientName: g.ClientName,
		Scopes:     g.Scopes,
		ExpiresAt:  g.ExpiresAt,
		LastUsedAt: g.LastUsedAt,
		CreatedAt:  g.CreatedAt,
		Revoked:    g.Revoked,
	}
}

func (s *Server) failOAuthProviderWrite(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, directory.ErrOAuthProviderName):
		s.fail(w, "an OAuth provider name is required and must be unique", err, http.StatusConflict)
	case errors.Is(err, directory.ErrOAuthProviderIssuer):
		s.fail(w, "invalid OAuth URL (https or loopback http required)", err, http.StatusBadRequest)
	default:
		s.fail(w, "could not save the OAuth provider", err, http.StatusBadRequest)
	}
}

func (s *Server) handleListOAuthProviders(w http.ResponseWriter, _ *http.Request) {
	list, err := s.dir.ListOAuthProviders()
	if err != nil {
		s.fail(w, "could not list OAuth providers", err, http.StatusInternalServerError)
		return
	}
	out := make([]oauthProviderView, len(list))
	for i := range list {
		out[i] = viewOfOAuthProvider(list[i])
	}
	writeJSON(w, out)
}

func (s *Server) loadOAuthProvider(w http.ResponseWriter, r *http.Request) (directory.OAuthProvider, bool) {
	id, ok := pathID(w, r, "provider")
	if !ok {
		return directory.OAuthProvider{}, false
	}
	p, found, err := s.dir.GetOAuthProvider(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return p, false
	}
	if !found {
		http.Error(w, "no such OAuth provider", http.StatusNotFound)
		return p, false
	}
	return p, true
}

func (s *Server) handleGetOAuthProvider(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadOAuthProvider(w, r)
	if !ok {
		return
	}
	writeJSON(w, viewOfOAuthProvider(p))
}

func (s *Server) handleCreateOAuthProvider(w http.ResponseWriter, r *http.Request) {
	var in oauthProviderInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateOAuthProvider(in.toModel(0, true))
	if err != nil {
		s.failOAuthProviderWrite(w, err)
		return
	}
	writeJSONStatus(w, http.StatusCreated, map[string]int64{"id": id})
}

func (s *Server) handleUpdateOAuthProvider(w http.ResponseWriter, r *http.Request) {
	stored, ok := s.loadOAuthProvider(w, r)
	if !ok {
		return
	}
	var in oauthProviderInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	p := mergeOAuthProviderUpdate(stored, in)
	if _, err := s.dir.UpdateOAuthProvider(p); err != nil {
		s.failOAuthProviderWrite(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func mergeOAuthProviderUpdate(stored directory.OAuthProvider, in oauthProviderInput) directory.OAuthProvider {
	p := in.toModel(stored.ID, stored.Enabled)
	if strings.TrimSpace(p.Name) == "" {
		p.Name = stored.Name
	}
	if strings.TrimSpace(p.ProviderType) == "" {
		p.ProviderType = stored.ProviderType
	}
	if strings.TrimSpace(p.Issuer) == "" {
		p.Issuer = stored.Issuer
	}
	if p.ClientSecret == "" {
		p.ClientSecret = stored.ClientSecret
	}
	return p
}

func (s *Server) handleDeleteOAuthProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "provider")
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteOAuthProvider(id)
	if err != nil {
		s.fail(w, "could not delete OAuth provider", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "no such OAuth provider", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) oauthBindingAllowed(userID, domainID int64, write bool) (bool, error) {
	perms := s.adminPerms(userID)
	if write && domainWriteAllowed(perms, domainID) {
		return true, nil
	}
	if !write && domainReadAllowed(perms, domainID) {
		return true, nil
	}
	return s.orgAdminOfDomain(userID, domainID)
}

func (s *Server) oauthBindingScope(w http.ResponseWriter, r *http.Request, write bool) (directory.OAuthDomainBinding, bool) {
	id, ok := pathID(w, r, "binding")
	if !ok {
		return directory.OAuthDomainBinding{}, false
	}
	b, found, err := s.dir.GetOAuthDomainBinding(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return b, false
	}
	if !found {
		http.Error(w, "no such OAuth binding", http.StatusNotFound)
		return b, false
	}
	allowed, err := s.oauthBindingAllowed(claimsOf(r).UserID, b.DomainID, write)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return b, false
	}
	if !allowed {
		http.Error(w, "forbidden: requires an administrator of this domain", http.StatusForbidden)
		return b, false
	}
	return b, true
}

func (s *Server) handleListOAuthBindings(w http.ResponseWriter, r *http.Request) {
	all, err := s.dir.ListOAuthDomainBindings(0)
	if err != nil {
		s.fail(w, "could not list OAuth bindings", err, http.StatusInternalServerError)
		return
	}
	uid := claimsOf(r).UserID
	out := make([]oauthBindingView, 0, len(all))
	for i := range all {
		allowed, aErr := s.oauthBindingAllowed(uid, all[i].DomainID, false)
		if aErr != nil {
			s.fail(w, "server error", aErr, http.StatusInternalServerError)
			return
		}
		if allowed {
			out = append(out, viewOfOAuthBinding(all[i]))
		}
	}
	writeJSON(w, out)
}

func (s *Server) handleGetOAuthBinding(w http.ResponseWriter, r *http.Request) {
	b, ok := s.oauthBindingScope(w, r, false)
	if !ok {
		return
	}
	writeJSON(w, viewOfOAuthBinding(b))
}

func (s *Server) handleCreateOAuthBinding(w http.ResponseWriter, r *http.Request) {
	var in oauthBindingInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	if in.DomainID <= 0 || in.ProviderID <= 0 {
		http.Error(w, "domain_id and provider_id are required", http.StatusBadRequest)
		return
	}
	if !domainWriteAllowed(s.adminPerms(claimsOf(r).UserID), in.DomainID) {
		http.Error(w, "forbidden: requires write permission for this domain", http.StatusForbidden)
		return
	}
	if !s.verifyOAuthBindingRefs(w, in.DomainID, in.ProviderID) {
		return
	}
	b := buildNewOAuthBinding(in)
	id, err := s.dir.BindOAuthDomain(b)
	if err != nil {
		s.failOAuthBindingWrite(w, err)
		return
	}
	writeJSONStatus(w, http.StatusCreated, map[string]int64{"id": id})
}

func (s *Server) verifyOAuthBindingRefs(w http.ResponseWriter, domainID, providerID int64) bool {
	if _, found, err := s.dir.GetDomain(domainID); err != nil || !found {
		http.Error(w, "no such domain", http.StatusNotFound)
		return false
	}
	if _, found, err := s.dir.GetOAuthProvider(providerID); err != nil || !found {
		http.Error(w, "no such OAuth provider", http.StatusNotFound)
		return false
	}
	return true
}

func buildNewOAuthBinding(in oauthBindingInput) directory.OAuthDomainBinding {
	useBuiltin := true
	if in.UseBuiltin != nil {
		useBuiltin = *in.UseBuiltin
	}
	reqOAuth := false
	if in.RequireOAuth != nil {
		reqOAuth = *in.RequireOAuth
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	return directory.OAuthDomainBinding{
		DomainID:     in.DomainID,
		ProviderID:   in.ProviderID,
		UseBuiltin:   useBuiltin,
		RequireOAuth: reqOAuth,
		Enabled:      enabled,
	}
}

func (s *Server) failOAuthBindingWrite(w http.ResponseWriter, err error) {
	if errors.Is(err, directory.ErrOAuthDomainBound) {
		s.fail(w, "the domain already has an OAuth binding", err, http.StatusConflict)
		return
	}
	s.fail(w, "could not save the OAuth binding", err, http.StatusBadRequest)
}

func (s *Server) handleUpdateOAuthBinding(w http.ResponseWriter, r *http.Request) {
	stored, ok := s.oauthBindingScope(w, r, true)
	if !ok {
		return
	}
	var in oauthBindingInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	updated := mergeOAuthBindingUpdate(stored, in)
	if _, found, err := s.dir.GetOAuthProvider(updated.ProviderID); err != nil || !found {
		http.Error(w, "no such OAuth provider", http.StatusNotFound)
		return
	}
	if _, err := s.dir.UpdateOAuthDomainBinding(updated); err != nil {
		s.failOAuthBindingWrite(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func mergeOAuthBindingUpdate(stored directory.OAuthDomainBinding, in oauthBindingInput) directory.OAuthDomainBinding {
	if in.ProviderID > 0 {
		stored.ProviderID = in.ProviderID
	}
	if in.UseBuiltin != nil {
		stored.UseBuiltin = *in.UseBuiltin
	}
	if in.RequireOAuth != nil {
		stored.RequireOAuth = *in.RequireOAuth
	}
	if in.Enabled != nil {
		stored.Enabled = *in.Enabled
	}
	return stored
}

func (s *Server) handleDeleteOAuthBinding(w http.ResponseWriter, r *http.Request) {
	stored, ok := s.oauthBindingScope(w, r, true)
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteOAuthDomainBinding(stored.ID)
	if err != nil {
		s.fail(w, "could not delete OAuth binding", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "no such OAuth binding", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) failOAuthClientWrite(w http.ResponseWriter, err error) {
	if errors.Is(err, directory.ErrOAuthClientID) {
		s.fail(w, "client_id and name are required and client_id must be unique", err, http.StatusConflict)
		return
	}
	s.fail(w, "could not save OAuth client", err, http.StatusBadRequest)
}

func (s *Server) handleListOAuthClients(w http.ResponseWriter, _ *http.Request) {
	list, err := s.dir.ListOAuthClients()
	if err != nil {
		s.fail(w, "could not list OAuth clients", err, http.StatusInternalServerError)
		return
	}
	out := make([]oauthClientView, len(list))
	for i := range list {
		out[i] = viewOfOAuthClient(list[i])
	}
	writeJSON(w, out)
}

func (s *Server) loadOAuthClient(w http.ResponseWriter, r *http.Request) (directory.OAuthClient, bool) {
	id, ok := pathID(w, r, "client")
	if !ok {
		return directory.OAuthClient{}, false
	}
	c, found, err := s.dir.GetOAuthClient(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return c, false
	}
	if !found {
		http.Error(w, "no such OAuth client", http.StatusNotFound)
		return c, false
	}
	return c, true
}

func (s *Server) handleGetOAuthClient(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadOAuthClient(w, r)
	if !ok {
		return
	}
	writeJSON(w, viewOfOAuthClient(c))
}

func (s *Server) handleCreateOAuthClient(w http.ResponseWriter, r *http.Request) {
	var in oauthClientInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	isPub := true
	if in.IsPublic != nil {
		isPub = *in.IsPublic
	}
	en := true
	if in.Enabled != nil {
		en = *in.Enabled
	}
	id, err := s.dir.CreateOAuthClient(directory.OAuthClient{
		ClientID:     in.ClientID,
		Name:         in.Name,
		ClientSecret: in.ClientSecret,
		RedirectURIs: in.RedirectURIs,
		Scopes:       in.Scopes,
		IsPublic:     isPub,
		Enabled:      en,
	})
	if err != nil {
		s.failOAuthClientWrite(w, err)
		return
	}
	writeJSONStatus(w, http.StatusCreated, map[string]int64{"id": id})
}

func (s *Server) handleUpdateOAuthClient(w http.ResponseWriter, r *http.Request) {
	stored, ok := s.loadOAuthClient(w, r)
	if !ok {
		return
	}
	var in oauthClientInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	updated := mergeOAuthClientUpdate(stored, in)
	if _, err := s.dir.UpdateOAuthClient(updated); err != nil {
		s.failOAuthClientWrite(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func mergeOAuthClientUpdate(stored directory.OAuthClient, in oauthClientInput) directory.OAuthClient {
	if strings.TrimSpace(in.ClientID) != "" {
		stored.ClientID = in.ClientID
	}
	if strings.TrimSpace(in.Name) != "" {
		stored.Name = in.Name
	}
	if in.ClientSecret != "" {
		stored.ClientSecret = in.ClientSecret
	} else if in.IsPublic == nil || !*in.IsPublic {
		stored.ClientSecret = ""
	}
	if in.RedirectURIs != "" {
		stored.RedirectURIs = in.RedirectURIs
	}
	if in.Scopes != "" {
		stored.Scopes = in.Scopes
	}
	if in.IsPublic != nil {
		stored.IsPublic = *in.IsPublic
	}
	if in.Enabled != nil {
		stored.Enabled = *in.Enabled
	}
	return stored
}

func (s *Server) handleDeleteOAuthClient(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "client")
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteOAuthClient(id)
	if err != nil {
		s.fail(w, "could not delete OAuth client", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "no such OAuth client", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListOAuthGrants(w http.ResponseWriter, r *http.Request) {
	email := r.PathValue("email")
	grants, err := s.dir.ListOAuthGrants(email)
	if err != nil {
		s.fail(w, "could not list OAuth grants", err, http.StatusInternalServerError)
		return
	}
	out := make([]oauthGrantView, len(grants))
	for i := range grants {
		out[i] = viewOfOAuthGrant(grants[i])
	}
	writeJSON(w, out)
}

func (s *Server) handleRevokeOAuthGrant(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "grant")
	if !ok {
		return
	}
	email := r.PathValue("email")
	revoked, err := s.dir.RevokeOAuthGrantByID(email, id)
	if err != nil {
		s.fail(w, "could not revoke OAuth grant", err, http.StatusInternalServerError)
		return
	}
	if !revoked {
		http.Error(w, "no such OAuth grant", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
