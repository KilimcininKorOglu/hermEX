package admin

import (
	"slices"
	"strings"

	"hermex/internal/directory"
)

func (f *fakeDir) initSSOMaps() {
	if f.ssoProviders == nil {
		f.ssoProviders = map[int64]directory.SSOProvider{}
	}
	if f.ssoBindings == nil {
		f.ssoBindings = map[int64]directory.SSODomainBinding{}
	}
	if f.ssoStates == nil {
		f.ssoStates = map[string]directory.SSOAuthState{}
	}
	if f.ssoReplays == nil {
		f.ssoReplays = map[string]int64{}
	}
	if f.ssoSessions == nil {
		f.ssoSessions = map[string]directory.SSOSession{}
	}
}

func isFakeSlugChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
}

func validFakeSSOSlug(s string) bool {
	if s == "" || len(s) > 64 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		if !isFakeSlugChar(s[i]) {
			return false
		}
	}
	return true
}

func validateFakeSSOURLs(p directory.SSOProvider) error {
	if p.ProviderType == "saml2" {
		if p.SAMLSSOURL != "" && !isValidFakeOAuthURL(p.SAMLSSOURL) {
			return directory.ErrSSOProviderConfig
		}
		return nil
	}
	if !isValidFakeOAuthURL(p.Issuer) {
		return directory.ErrSSOProviderConfig
	}
	return nil
}

func validateFakeSSOProvider(f *fakeDir, p *directory.SSOProvider) error {
	p.Slug = strings.ToLower(strings.TrimSpace(p.Slug))
	p.Name = strings.TrimSpace(p.Name)
	p.ProviderType = strings.ToLower(strings.TrimSpace(p.ProviderType))
	if p.ProviderType == "" {
		p.ProviderType = "oidc"
	}
	if !validFakeSSOSlug(p.Slug) {
		return directory.ErrSSOProviderSlug
	}
	for id, have := range f.ssoProviders {
		if id != p.ID && strings.EqualFold(have.Slug, p.Slug) {
			return directory.ErrSSOProviderSlug
		}
	}
	if p.Name == "" {
		return directory.ErrSSOProviderConfig
	}
	return validateFakeSSOURLs(*p)
}

func (f *fakeDir) CreateSSOProvider(p directory.SSOProvider) (int64, error) {
	f.initSSOMaps()
	if err := validateFakeSSOProvider(f, &p); err != nil {
		return 0, err
	}
	p.ID = int64(len(f.ssoProviders) + 1)
	f.ssoProviders[p.ID] = p
	return p.ID, nil
}

func (f *fakeDir) UpdateSSOProvider(p directory.SSOProvider) (bool, error) {
	f.initSSOMaps()
	stored, ok := f.ssoProviders[p.ID]
	if !ok {
		return false, nil
	}
	if err := validateFakeSSOProvider(f, &p); err != nil {
		return false, err
	}
	if p.ClientSecret == "" {
		p.ClientSecret = stored.ClientSecret
	}
	if p.SAMLSPCertPEM == "" {
		p.SAMLSPCertPEM = stored.SAMLSPCertPEM
	}
	if p.SAMLSPKeyPEM == "" {
		p.SAMLSPKeyPEM = stored.SAMLSPKeyPEM
	}
	f.ssoProviders[p.ID] = p
	return true, nil
}

func (f *fakeDir) GetSSOProvider(id int64) (directory.SSOProvider, bool, error) {
	if err := f.readErrs["GetSSOProvider"]; err != nil {
		return directory.SSOProvider{}, false, err
	}
	p, ok := f.ssoProviders[id]
	return p, ok, nil
}

func (f *fakeDir) GetSSOProviderBySlug(slug string) (directory.SSOProvider, bool, error) {
	for id, p := range f.ssoProviders {
		if id != 0 && strings.EqualFold(p.Slug, slug) {
			return p, true, nil
		}
	}
	return directory.SSOProvider{}, false, nil
}

func (f *fakeDir) ListSSOProviders() ([]directory.SSOProvider, error) {
	if err := f.readErrs["ListSSOProviders"]; err != nil {
		return nil, err
	}
	out := make([]directory.SSOProvider, 0, len(f.ssoProviders))
	for id, p := range f.ssoProviders {
		if id != 0 {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b directory.SSOProvider) int { return int(a.ID - b.ID) })
	return out, nil
}

func (f *fakeDir) ListEnabledSSOProviders(target string) ([]directory.SSOProvider, error) {
	all, err := f.ListSSOProviders()
	if err != nil {
		return nil, err
	}
	var out []directory.SSOProvider
	for i := range all {
		p := all[i]
		if !p.Enabled {
			continue
		}
		if target == directory.SSOTargetAdmin && !p.AdminEnabled {
			continue
		}
		if target == directory.SSOTargetWebmail && !p.WebmailEnabled {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeDir) DeleteSSOProvider(id int64) (bool, error) {
	if id == 0 {
		return false, nil
	}
	if prov, ok := f.ssoProviders[id]; !ok || prov.ID == 0 {
		return false, nil
	}
	delete(f.ssoProviders, id)
	for bid, b := range f.ssoBindings {
		if b.ProviderID == id {
			delete(f.ssoBindings, bid)
		}
	}
	return true, nil
}

func (f *fakeDir) fillFakeSSOBindingNames(b *directory.SSODomainBinding) {
	if p, ok := f.ssoProviders[b.ProviderID]; ok {
		b.ProviderSlug = p.Slug
		b.ProviderName = p.Name
		b.ProviderType = p.ProviderType
	}
	if b.Domain == "" {
		for i := range f.domains {
			if f.domains[i].ID == b.DomainID {
				b.Domain = f.domains[i].Name
				break
			}
		}
	}
}

func (f *fakeDir) BindSSODomain(b directory.SSODomainBinding) (int64, error) {
	f.initSSOMaps()
	for id, have := range f.ssoBindings {
		if id != 0 && have.DomainID == b.DomainID {
			return 0, directory.ErrSSODomainBound
		}
	}
	f.fillFakeSSOBindingNames(&b)
	b.ID = int64(len(f.ssoBindings) + 1)
	f.ssoBindings[b.ID] = b
	return b.ID, nil
}

func (f *fakeDir) UpdateSSODomainBinding(b directory.SSODomainBinding) (bool, error) {
	if old, ok := f.ssoBindings[b.ID]; !ok || old.ID == 0 {
		return false, nil
	}
	f.fillFakeSSOBindingNames(&b)
	f.ssoBindings[b.ID] = b
	return true, nil
}

func (f *fakeDir) GetSSODomainBinding(id int64) (directory.SSODomainBinding, bool, error) {
	if err := f.readErrs["GetSSODomainBinding"]; err != nil {
		return directory.SSODomainBinding{}, false, err
	}
	b, ok := f.ssoBindings[id]
	return b, ok, nil
}

func (f *fakeDir) ListSSODomainBindings(domainID int64) ([]directory.SSODomainBinding, error) {
	if err := f.readErrs["ListSSODomainBindings"]; err != nil {
		return nil, err
	}
	out := make([]directory.SSODomainBinding, 0, len(f.ssoBindings))
	for id, b := range f.ssoBindings {
		if id != 0 && (domainID <= 0 || b.DomainID == domainID) {
			out = append(out, b)
		}
	}
	slices.SortFunc(out, func(a, b directory.SSODomainBinding) int { return int(a.ID - b.ID) })
	return out, nil
}

func (f *fakeDir) DeleteSSODomainBinding(id int64) (bool, error) {
	if b, ok := f.ssoBindings[id]; !ok || b.ID == 0 {
		return false, nil
	}
	delete(f.ssoBindings, id)
	return true, nil
}

func fakeEmailDomain(email string) string {
	dom := strings.ToLower(strings.TrimSpace(email))
	if at := strings.LastIndexByte(dom, '@'); at >= 0 {
		return dom[at+1:]
	}
	return dom
}

func bindingEnforcesDomain(id int64, b directory.SSODomainBinding, dom string) bool {
	return id != 0 && b.Enabled && b.EnforceSSO && strings.EqualFold(b.Domain, dom)
}

func (f *fakeDir) isFakeDomainSSOEnforced(target, email string) bool {
	if email == "" || target != directory.SSOTargetWebmail {
		return false
	}
	dom := fakeEmailDomain(email)
	for id, b := range f.ssoBindings {
		if !bindingEnforcesDomain(id, b, dom) {
			continue
		}
		if p, ok := f.ssoProviders[b.ProviderID]; ok && p.Enabled && p.WebmailEnabled {
			return true
		}
	}
	return false
}

func (f *fakeDir) IsPasswordLoginDisabledForPortal(target, email string) (bool, error) {
	if f.isFakeDomainSSOEnforced(target, email) {
		return true, nil
	}
	provs, err := f.ListEnabledSSOProviders(target)
	if err != nil {
		return false, err
	}
	for i := range provs {
		if provs[i].DisablePasswordLogin {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) ResolveActiveUserForSSO(address string) (directory.SSOUserResolution, bool, error) {
	lower := strings.ToLower(strings.TrimSpace(address))
	if f.ssoUsers != nil {
		if u, ok := f.ssoUsers[lower]; ok {
			return u, true, nil
		}
	}
	for i := range f.users {
		if strings.EqualFold(f.users[i].Username, lower) && f.users[i].Status == 0 {
			return directory.SSOUserResolution{UserID: f.uid, Email: f.users[i].Username, Maildir: "/mbox"}, true, nil
		}
	}
	return directory.SSOUserResolution{}, false, nil
}

func (f *fakeDir) CreateSSOAuthState(st directory.SSOAuthState) error {
	f.initSSOMaps()
	f.ssoStates[st.StateHash] = st
	return nil
}

func (f *fakeDir) ConsumeSSOAuthState(stateHash string, providerID int64, target string, now int64) (directory.SSOAuthState, bool, error) {
	st, ok := f.ssoStates[stateHash]
	if !ok {
		return directory.SSOAuthState{}, false, nil
	}
	delete(f.ssoStates, stateHash)
	if st.ProviderID != providerID || st.Target != target || st.ExpiresAt < now {
		return directory.SSOAuthState{}, false, nil
	}
	return st, true, nil
}

func (f *fakeDir) RecordSAMLAssertionReplay(replayKey string, expiresAt int64) (bool, error) {
	f.initSSOMaps()
	if oldExp, dup := f.ssoReplays[replayKey]; dup && oldExp >= 0 {
		return false, nil
	}
	f.ssoReplays[replayKey] = expiresAt
	return true, nil
}

func (f *fakeDir) SaveSSOSession(sess directory.SSOSession) error {
	f.initSSOMaps()
	f.ssoSessions[sess.SessionJTI] = sess
	return nil
}

func (f *fakeDir) GetSSOSession(sessionJTI string) (directory.SSOSession, bool, error) {
	s, ok := f.ssoSessions[sessionJTI]
	return s, ok, nil
}

func (f *fakeDir) DeleteSSOSession(sessionJTI string) error {
	delete(f.ssoSessions, sessionJTI)
	return nil
}

func (f *fakeDir) TerminateSAMLSSOSessions(providerID int64, nameID, sessionIndex string) (int64, error) {
	var count int64
	for jti, sess := range f.ssoSessions {
		if sess.ProviderID == providerID && sess.SAMLNameID == nameID && (sessionIndex == "" || sess.SAMLSessionIndex == sessionIndex) {
			delete(f.ssoSessions, jti)
			count++
		}
	}
	return count, nil
}
