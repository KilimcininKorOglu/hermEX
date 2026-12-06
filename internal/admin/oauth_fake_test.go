package admin

import (
	"net/url"
	"slices"
	"strings"

	"hermex/internal/directory"
)

func (f *fakeDir) CreateOAuthProvider(p directory.OAuthProvider) (int64, error) {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return 0, directory.ErrOAuthProviderName
	}
	if !isValidFakeOAuthURL(p.Issuer) {
		return 0, directory.ErrOAuthProviderIssuer
	}
	if f.oauthProviders == nil {
		f.oauthProviders = map[int64]directory.OAuthProvider{}
	}
	for _, have := range f.oauthProviders {
		if strings.EqualFold(have.Name, p.Name) {
			return 0, directory.ErrOAuthProviderName
		}
	}
	p.ID = int64(len(f.oauthProviders) + 1)
	if p.ProviderType == "" {
		p.ProviderType = "oidc"
	}
	f.oauthProviders[p.ID] = p
	return p.ID, nil
}

func isValidFakeOAuthURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Scheme, "https") {
		return true
	}
	h := strings.ToLower(u.Hostname())
	return strings.EqualFold(u.Scheme, "http") && (h == "localhost" || h == "127.0.0.1" || h == "::1")
}

func (f *fakeDir) UpdateOAuthProvider(p directory.OAuthProvider) (bool, error) {
	stored, ok := f.oauthProviders[p.ID]
	if !ok {
		return false, nil
	}
	if strings.TrimSpace(p.Name) == "" {
		return false, directory.ErrOAuthProviderName
	}
	if !isValidFakeOAuthURL(p.Issuer) {
		return false, directory.ErrOAuthProviderIssuer
	}
	for _, have := range f.oauthProviders {
		if have.ID != p.ID && strings.EqualFold(have.Name, p.Name) {
			return false, directory.ErrOAuthProviderName
		}
	}
	if p.ClientSecret == "" {
		p.ClientSecret = stored.ClientSecret
	}
	f.oauthProviders[p.ID] = p
	return true, nil
}

func (f *fakeDir) GetOAuthProvider(id int64) (directory.OAuthProvider, bool, error) {
	if err := f.readErrs["GetOAuthProvider"]; err != nil {
		return directory.OAuthProvider{}, false, err
	}
	p, ok := f.oauthProviders[id]
	return p, ok, nil
}

func (f *fakeDir) ListOAuthProviders() ([]directory.OAuthProvider, error) {
	if err := f.readErrs["ListOAuthProviders"]; err != nil {
		return nil, err
	}
	out := make([]directory.OAuthProvider, 0, len(f.oauthProviders))
	for _, p := range f.oauthProviders {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b directory.OAuthProvider) int { return int(a.ID - b.ID) })
	return out, nil
}

func (f *fakeDir) DeleteOAuthProvider(id int64) (bool, error) {
	if _, ok := f.oauthProviders[id]; !ok {
		return false, nil
	}
	delete(f.oauthProviders, id)
	for bid, b := range f.oauthBindings {
		if b.ProviderID == id {
			delete(f.oauthBindings, bid)
		}
	}
	return true, nil
}

func (f *fakeDir) BindOAuthDomain(b directory.OAuthDomainBinding) (int64, error) {
	if f.oauthBindings == nil {
		f.oauthBindings = map[int64]directory.OAuthDomainBinding{}
	}
	for _, have := range f.oauthBindings {
		if have.DomainID == b.DomainID {
			return 0, directory.ErrOAuthDomainBound
		}
	}
	if p, ok := f.oauthProviders[b.ProviderID]; ok {
		b.ProviderName = p.Name
	}
	if b.Domain == "" {
		for _, d := range f.domains {
			if d.ID == b.DomainID {
				b.Domain = d.Name
				break
			}
		}
	}
	b.ID = int64(len(f.oauthBindings) + 1)
	f.oauthBindings[b.ID] = b
	return b.ID, nil
}

func (f *fakeDir) UpdateOAuthDomainBinding(b directory.OAuthDomainBinding) (bool, error) {
	if _, ok := f.oauthBindings[b.ID]; !ok {
		return false, nil
	}
	if p, ok := f.oauthProviders[b.ProviderID]; ok {
		b.ProviderName = p.Name
	}
	f.oauthBindings[b.ID] = b
	return true, nil
}

func (f *fakeDir) GetOAuthDomainBinding(id int64) (directory.OAuthDomainBinding, bool, error) {
	if err := f.readErrs["GetOAuthDomainBinding"]; err != nil {
		return directory.OAuthDomainBinding{}, false, err
	}
	b, ok := f.oauthBindings[id]
	return b, ok, nil
}

func (f *fakeDir) ListOAuthDomainBindings(domainID int64) ([]directory.OAuthDomainBinding, error) {
	if err := f.readErrs["ListOAuthDomainBindings"]; err != nil {
		return nil, err
	}
	out := make([]directory.OAuthDomainBinding, 0, len(f.oauthBindings))
	for _, b := range f.oauthBindings {
		if domainID > 0 && b.DomainID != domainID {
			continue
		}
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b directory.OAuthDomainBinding) int { return int(a.ID - b.ID) })
	return out, nil
}

func (f *fakeDir) DeleteOAuthDomainBinding(id int64) (bool, error) {
	if _, ok := f.oauthBindings[id]; !ok {
		return false, nil
	}
	delete(f.oauthBindings, id)
	return true, nil
}

func (f *fakeDir) CreateOAuthClient(c directory.OAuthClient) (int64, error) {
	c.ClientID = strings.TrimSpace(c.ClientID)
	c.Name = strings.TrimSpace(c.Name)
	if c.ClientID == "" || c.Name == "" {
		return 0, directory.ErrOAuthClientID
	}
	if f.oauthClients == nil {
		f.oauthClients = map[int64]directory.OAuthClient{}
	}
	for _, have := range f.oauthClients {
		if strings.EqualFold(have.ClientID, c.ClientID) {
			return 0, directory.ErrOAuthClientID
		}
	}
	c.ID = int64(len(f.oauthClients) + 1)
	f.oauthClients[c.ID] = c
	return c.ID, nil
}

func (f *fakeDir) UpdateOAuthClient(c directory.OAuthClient) (bool, error) {
	stored, ok := f.oauthClients[c.ID]
	if !ok {
		return false, nil
	}
	if strings.TrimSpace(c.ClientID) == "" || strings.TrimSpace(c.Name) == "" {
		return false, directory.ErrOAuthClientID
	}
	if c.ClientSecret == "" && !c.IsPublic {
		c.ClientSecret = stored.ClientSecret
	}
	f.oauthClients[c.ID] = c
	return true, nil
}

func (f *fakeDir) GetOAuthClient(id int64) (directory.OAuthClient, bool, error) {
	if err := f.readErrs["GetOAuthClient"]; err != nil {
		return directory.OAuthClient{}, false, err
	}
	c, ok := f.oauthClients[id]
	return c, ok, nil
}

func (f *fakeDir) ListOAuthClients() ([]directory.OAuthClient, error) {
	if err := f.readErrs["ListOAuthClients"]; err != nil {
		return nil, err
	}
	out := make([]directory.OAuthClient, 0, len(f.oauthClients))
	for _, c := range f.oauthClients {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b directory.OAuthClient) int { return int(a.ID - b.ID) })
	return out, nil
}

func (f *fakeDir) DeleteOAuthClient(id int64) (bool, error) {
	if _, ok := f.oauthClients[id]; !ok {
		return false, nil
	}
	delete(f.oauthClients, id)
	return true, nil
}

func (f *fakeDir) ListOAuthGrants(user string) ([]directory.OAuthGrant, error) {
	if err := f.readErrs["ListOAuthGrants"]; err != nil {
		return nil, err
	}
	var out []directory.OAuthGrant
	for i := range f.oauthGrants {
		if strings.EqualFold(f.oauthGrants[i].UserEmail, strings.TrimSpace(user)) && !f.oauthGrants[i].Revoked {
			out = append(out, f.oauthGrants[i])
		}
	}
	return out, nil
}

func (f *fakeDir) RevokeOAuthGrantByID(user string, id int64) (bool, error) {
	for i := range f.oauthGrants {
		if f.oauthGrants[i].ID == id && strings.EqualFold(f.oauthGrants[i].UserEmail, strings.TrimSpace(user)) && !f.oauthGrants[i].Revoked {
			f.oauthGrants[i].Revoked = true
			return true, nil
		}
	}
	return false, nil
}
