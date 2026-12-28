package admin

import (
	"maps"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/dkimsign"
	"hermex/internal/logging"
)

// dkimSelector is the DKIM selector hermEX publishes under
// {selector}._domainkey.{domain} when the operator names none. One selector per domain:
// regenerating with the same selector reuses the name (the operator republishes the
// record value), and naming a new one moves the record.
const dkimSelector = "hermex"

// DefaultDKIMSelector is dkimSelector for the provisioning command line, so a key
// it generates publishes under the same name the panel would choose.
const DefaultDKIMSelector = dkimSelector

// dkimData returns a domain's DKIM panel fields: whether a key exists, its selector and
// enabled state, the TXT value to publish, the record name, and the record rendered in
// the default output mode. The private key is never included. A failed read sets
// DKIMError instead, because the panel would otherwise say the domain has no key and
// offer to generate one, which replaces a published key and breaks signing.
type dkimOutputEntry struct {
	Selector   string
	KeyType    string
	RecordName string
	Output     string
}

type dkimModeInput struct {
	SigningMode string `json:"signing_mode"`
}

func (s *Server) dkimData(domain string) map[string]any {
	data := map[string]any{
		"DKIMHasKey":      false,
		"DKIMSigningMode": directory.DKIMSigningModeSingle,
	}
	keys, err := s.dir.ListDKIMKeys(domain)
	if err != nil {
		data["DKIMError"] = s.notice("dkim.unread", err)
		return data
	}
	if mode, mErr := s.dir.GetDKIMSigningMode(domain); mErr == nil && mode != "" {
		data["DKIMSigningMode"] = mode
	}
	if len(keys) > 0 {
		populateDKIMKeyData(data, domain, keys, dkimOutputRecord)
	}
	s.fillDomainDKIMRotationData(data, domain)
	return data
}

func populateDKIMKeyData(data map[string]any, domain string, keys []directory.DKIMKeyInfo, mode string) {
	data["DKIMHasKey"] = true
	data["DKIMKeys"] = keys
	activeKeys := activeDKIMKeys(keys)
	primary := pickPrimaryDKIMKey(keys, activeKeys)
	recordName := primary.Selector + "._domainkey." + domain
	data["DKIMActiveKeys"] = activeKeys
	data["DKIMSelector"] = primary.Selector
	data["DKIMEnabled"] = anyDKIMEnabled(activeKeys, primary)
	data["DKIMPublicTXT"] = primary.PublicTXT
	data["DKIMRecordName"] = recordName
	data["DKIMOutputMode"] = mode
	data["DKIMOutput"] = dkimOutput(mode, recordName, primary.PublicTXT)
	data["DKIMActiveOutputs"] = buildDKIMOutputs(domain, activeKeys, primary, mode)
	data["DKIMPendingKeys"] = filterDKIMByStatus(keys, directory.DKIMStatusPendingDNS)
}

func activeDKIMKeys(keys []directory.DKIMKeyInfo) []directory.DKIMKeyInfo {
	out := make([]directory.DKIMKeyInfo, 0, 2)
	for i := range keys {
		if keys[i].Active && keys[i].Status != directory.DKIMStatusRetired {
			out = append(out, keys[i])
		}
	}
	return out
}

func pickPrimaryDKIMKey(keys, activeKeys []directory.DKIMKeyInfo) directory.DKIMKeyInfo {
	if len(activeKeys) > 0 {
		return activeKeys[0]
	}
	return keys[0]
}

func anyDKIMEnabled(activeKeys []directory.DKIMKeyInfo, primary directory.DKIMKeyInfo) bool {
	if len(activeKeys) == 0 {
		return primary.Enabled
	}
	for i := range activeKeys {
		if activeKeys[i].Enabled {
			return true
		}
	}
	return false
}

func buildDKIMOutputs(domain string, activeKeys []directory.DKIMKeyInfo, primary directory.DKIMKeyInfo, mode string) []dkimOutputEntry {
	src := activeKeys
	if len(src) == 0 {
		src = []directory.DKIMKeyInfo{primary}
	}
	out := make([]dkimOutputEntry, 0, len(src))
	for i := range src {
		recName := src[i].Selector + "._domainkey." + domain
		kt := src[i].KeyType
		if kt == "" {
			kt = dkimsign.KeyRSA
		}
		out = append(out, dkimOutputEntry{
			Selector:   src[i].Selector,
			KeyType:    kt,
			RecordName: recName,
			Output:     dkimOutput(mode, recName, src[i].PublicTXT),
		})
	}
	return out
}

func filterDKIMByStatus(keys []directory.DKIMKeyInfo, status string) []directory.DKIMKeyInfo {
	var out []directory.DKIMKeyInfo
	for i := range keys {
		if keys[i].Status == status {
			out = append(out, keys[i])
		}
	}
	return out
}

func (s *Server) fillDomainDKIMRotationData(data map[string]any, domain string) {
	eff, err := s.dir.EffectiveDKIMRotationPolicy(domain)
	if err != nil {
		data["DKIMRotationReadError"] = s.notice("dkim.rotationUnread", err)
		return
	}
	data["DKIMRotation"] = eff
	ovr, _, oErr := s.dir.GetDKIMRotationPolicy(domain)
	if oErr == nil {
		data["DKIMRotationOverride"] = ovr
		data["DKIMRotationOverrideEnabled"] = triBoolString(ovr.Enabled)
		data["DKIMRotationOverrideAutoPub"] = triBoolString(ovr.AutoPublishDNS)
		if ovr.DNSProviderID != nil {
			data["DKIMRotationOverrideProviderID"] = *ovr.DNSProviderID
		} else {
			data["DKIMRotationOverrideProviderID"] = int64(0)
		}
	}
	data["DKIMDNSProviders"] = s.dkimEligibleDNSProviders()
}

func triBoolString(v *bool) string {
	if v == nil {
		return ""
	}
	if *v {
		return "true"
	}
	return "false"
}

func (s *Server) dkimEligibleDNSProviders() []directory.ACMEDNSProvider {
	all, err := s.dir.ListACMEDNSProviders()
	if err != nil {
		return nil
	}
	var out []directory.ACMEDNSProvider
	for i := range all {
		p := all[i]
		if !p.Enabled || p.Provider == directory.ACMEDNSProviderAcmeDNS {
			continue
		}
		out = append(out, redactACMEDNSProvider(p))
	}
	return out
}

// dkimSelectorOf returns the selector a domain's stored key publishes under, falling back
// to the default when the domain has no key yet. The DNS health check reads it, so it
// looks up the record the domain's own key actually uses. A failed read is returned, not
// replaced by the default, because the check would then report a published record under
// another selector as missing.
func (s *Server) dkimSelectorOf(domain string) (string, error) {
	info, found, err := s.dir.GetDKIMKeyInfo(domain)
	if err != nil {
		return "", err
	}
	if !found || info.Selector == "" {
		return dkimSelector, nil
	}
	return info.Selector, nil
}

// dkimSelectorFrom reads the operator's selector from the generate form, falling back to
// the default when the field is empty. ok is false when the value is not a valid selector,
// in which case nothing is stored: a malformed selector would publish the key under a name
// no receiver can look up.
func dkimSelectorFrom(r *http.Request) (string, bool) {
	raw := strings.TrimSpace(r.FormValue("selector"))
	if raw == "" {
		return dkimSelector, true
	}
	return normalizeSelector(raw)
}

// normalizeSelector lower-cases a selector and checks it against the RFC 6376 grammar:
// dot-separated labels, each starting and ending with a letter or digit and holding only
// letters, digits and hyphens in between.
func normalizeSelector(raw string) (string, bool) {
	sel := strings.ToLower(raw)
	if len(sel) > 63 {
		return "", false
	}
	for label := range strings.SplitSeq(sel, ".") {
		if !validSelectorLabel(label) {
			return "", false
		}
	}
	return sel, true
}

// validSelectorLabel reports whether one dot-separated selector label is well formed: it
// starts and ends with a letter or digit, and holds only letters, digits and hyphens.
func validSelectorLabel(label string) bool {
	if label == "" || len(label) > 63 {
		return false
	}
	if !alphanumeric(label[0]) || !alphanumeric(label[len(label)-1]) {
		return false
	}
	for i := 1; i < len(label)-1; i++ {
		if !alphanumeric(label[i]) && label[i] != '-' {
			return false
		}
	}
	return true
}

// alphanumeric reports whether a byte is a lower-case letter or a digit.
func alphanumeric(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// dkimKeyTypeFrom reads the requested key algorithm from the generate form. ok is false
// for anything hermEX cannot generate, so the operator sees a refusal rather than a key of
// an algorithm they did not choose.
func dkimKeyTypeFrom(r *http.Request) (string, bool) {
	switch keyType := r.FormValue("keytype"); keyType {
	case "", dkimsign.KeyRSA:
		return dkimsign.KeyRSA, true
	case dkimsign.KeyEd25519:
		return dkimsign.KeyEd25519, true
	default:
		return "", false
	}
}

// dkimPanel re-renders the DKIM panel fragment for a domain with a notice.
func (s *Server) dkimPanel(w http.ResponseWriter, r *http.Request, dd directory.DomainDetail, notice panelNotice) {
	data := map[string]any{"Domain": dd, "CSRF": csrfCookieValue(r), "DKIMNotice": notice}
	maps.Copy(data, s.dkimData(dd.Name))
	s.render(w, r, "dkim-panel", data)
}

// dkimDomain resolves the {domainID} path value to a domain, writing an error response
// and returning ok=false when it cannot. A failed read is a server error and is
// recorded; only a domain that does not exist is answered as not found.
func (s *Server) dkimDomain(w http.ResponseWriter, r *http.Request) (directory.DomainDetail, bool) {
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return directory.DomainDetail{}, false
	}
	dd, found, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "could not read the domain", err, http.StatusInternalServerError)
		return directory.DomainDetail{}, false
	}
	if !found {
		http.Error(w, "no such domain", http.StatusNotFound)
		return directory.DomainDetail{}, false
	}
	return dd, true
}

func (s *Server) dkimDomainWrite(w http.ResponseWriter, r *http.Request) (directory.DomainDetail, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return directory.DomainDetail{}, false
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return directory.DomainDetail{}, false
	}
	dd, ok := s.dkimDomain(w, r)
	if !ok {
		return directory.DomainDetail{}, false
	}
	if !domainWriteAllowed(s.adminPerms(cl.UserID), dd.ID) {
		http.Error(w, "forbidden: requires write access to this domain", http.StatusForbidden)
		return directory.DomainDetail{}, false
	}
	return dd, true
}

// handleUIDKIMGenerate mints a fresh signing key for the domain, stored DISABLED, and
// shows the DNS record to publish. Generating never starts signing, the operator
// publishes the record, then enables it as a separate step.
func (s *Server) handleUIDKIMGenerate(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainWrite(w, r)
	if !ok {
		return
	}
	selector, ok := dkimSelectorFrom(r)
	if !ok {
		s.dkimPanel(w, r, dd, errorNotice("dkim.badSelector"))
		return
	}
	keyType, ok := dkimKeyTypeFrom(r)
	if !ok {
		s.dkimPanel(w, r, dd, errorNotice("dkim.badKeyType"))
		return
	}
	privPEM, dnsTXT, err := dkimsign.GenerateKey(keyType)
	if err != nil {
		s.dkimPanel(w, r, dd, s.failNotice("dkim.generateFailed", err))
		return
	}
	if err := s.dir.SetDKIMKey(dd.Name, selector, privPEM, dnsTXT); err != nil {
		s.dkimPanel(w, r, dd, s.failNotice("dkim.saveFailed", err))
		return
	}
	s.dkimPanel(w, r, dd, okNotice("dkim.generated"))
}

// handleUIDKIMOutput re-renders the published record in the operator's chosen output mode.
// It reads the stored key metadata and writes nothing, so it is gated as a read-only page
// rather than a mutation and carries no CSRF token; the private key never enters the
// response.
func (s *Server) handleUIDKIMOutput(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	dd, ok := s.dkimDomain(w, r)
	if !ok {
		return
	}
	if !domainReadAllowed(s.adminPerms(cl.UserID), dd.ID) {
		http.Error(w, "forbidden: requires read access to this domain", http.StatusForbidden)
		return
	}
	data := s.dkimData(dd.Name)
	mode := r.URL.Query().Get("mode")
	if keysRaw, ok := data["DKIMKeys"].([]directory.DKIMKeyInfo); ok && len(keysRaw) > 0 {
		populateDKIMKeyData(data, dd.Name, keysRaw, mode)
	}
	s.render(w, r, "dkim-output", data)
}

func (s *Server) handleGetDomainDKIMMode(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainAPIRead(w, r)
	if !ok {
		return
	}
	mode, err := s.dir.GetDKIMSigningMode(dd.Name)
	if err != nil {
		s.fail(w, "could not read DKIM signing mode", err, http.StatusInternalServerError)
		return
	}
	keys, kErr := s.dir.ListDKIMKeys(dd.Name)
	if kErr != nil {
		s.fail(w, "could not list DKIM keys", kErr, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"domain":       dd.Name,
		"signing_mode": mode,
		"active_keys":  activeDKIMKeys(keys),
	})
}

func (s *Server) handleSetDomainDKIMMode(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainAPIWrite(w, r)
	if !ok {
		return
	}
	var in dkimModeInput
	if !readJSON(w, r, &in) {
		return
	}
	mode := strings.ToLower(strings.TrimSpace(in.SigningMode))
	if err := s.dir.SetDKIMSigningMode(dd.Name, mode); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	keys, kErr := s.dir.ListDKIMKeys(dd.Name)
	if kErr != nil {
		s.fail(w, "could not list DKIM keys", kErr, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "domain_dkim.signing_mode.update", logging.Fields{"domain": dd.Name, "signing_mode": mode})
	writeJSON(w, map[string]any{
		"domain":       dd.Name,
		"signing_mode": mode,
		"active_keys":  activeDKIMKeys(keys),
	})
}

func (s *Server) handleUIDKIMSigningMode(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainWrite(w, r)
	if !ok {
		return
	}
	mode := strings.ToLower(strings.TrimSpace(r.FormValue("signing_mode")))
	if mode != directory.DKIMSigningModeSingle && mode != directory.DKIMSigningModeDual {
		s.dkimPanel(w, r, dd, errorNotice("dkim.badSigningMode"))
		return
	}
	if err := s.dir.SetDKIMSigningMode(dd.Name, mode); err != nil {
		s.dkimPanel(w, r, dd, s.failNotice("dkim.modeSaveFailed", err))
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "domain_dkim.signing_mode.update", logging.Fields{"domain": dd.Name, "signing_mode": mode})
	s.dkimPanel(w, r, dd, okNotice("dkim.modeSaved"))
}

// handleUIDKIMActivate designates a selector as the active signing key for the domain.
func (s *Server) handleUIDKIMActivate(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainWrite(w, r)
	if !ok {
		return
	}
	selector := r.PathValue("selector")
	if err := s.dir.SetActiveDKIMKey(dd.Name, selector); err != nil {
		s.dkimPanel(w, r, dd, s.failNotice("dkim.activateFailed", err))
		return
	}
	s.dkimPanel(w, r, dd, okNotice("dkim.activated"))
}

// handleUIDKIMDeleteSelector removes a specific selector key for the domain.
func (s *Server) handleUIDKIMDeleteSelector(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainWrite(w, r)
	if !ok {
		return
	}
	selector := r.PathValue("selector")
	if err := s.dir.DeleteDKIMKeySelector(dd.Name, selector); err != nil {
		s.dkimPanel(w, r, dd, s.failNotice("dkim.deleteFailed", err))
		return
	}
	s.dkimPanel(w, r, dd, okNotice("dkim.deleted"))
}

// handleUIDKIMEnable turns outbound signing on or off for the domain. Enabling is a
// deliberate step taken only after the DNS record is published.
func (s *Server) handleUIDKIMEnable(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainWrite(w, r)
	if !ok {
		return
	}
	enabled := r.FormValue("enabled") == "1"
	if err := s.dir.SetDKIMEnabled(dd.Name, enabled); err != nil {
		s.dkimPanel(w, r, dd, s.failNotice("dkim.changeFailed", err))
		return
	}
	done := "dkim.signingDisabled"
	if enabled {
		done = "dkim.signingEnabled"
	}
	s.dkimPanel(w, r, dd, okNotice(done))
}

// handleUIDKIMDelete removes the domain's signing key, stopping signing.
func (s *Server) handleUIDKIMDelete(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainWrite(w, r)
	if !ok {
		return
	}
	if err := s.dir.DeleteDKIMKey(dd.Name); err != nil {
		s.dkimPanel(w, r, dd, s.failNotice("dkim.deleteFailed", err))
		return
	}
	s.dkimPanel(w, r, dd, okNotice("dkim.deleted"))
}
