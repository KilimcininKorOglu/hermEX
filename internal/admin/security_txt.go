package admin

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	pgplib "hermex/internal/openpgp"
	"hermex/internal/securitytxt"
)

type securityTxtSetReq struct {
	DomainID             int64                  `json:"domain_id"`
	Enabled              bool                   `json:"enabled"`
	SignMode             string                 `json:"sign_mode"`
	Contacts             []string               `json:"contacts"`
	Expires              string                 `json:"expires"`
	AutoCanonical        *bool                  `json:"auto_canonical"`
	CanonicalURLs        []string               `json:"canonical_urls"`
	PublishEncryptionURL *bool                  `json:"publish_encryption_url"`
	EncryptionURLs       []string               `json:"encryption_urls"`
	AcknowledgmentsURLs  []string               `json:"acknowledgments_urls"`
	HiringURLs           []string               `json:"hiring_urls"`
	PolicyURLs           []string               `json:"policy_urls"`
	PreferredLanguages   string                 `json:"preferred_languages"`
	Comments             []string               `json:"comments"`
	ExtFields            []securitytxt.ExtField `json:"ext_fields"`
	PresignedBody        string                 `json:"presigned_body"`
	PublicKeyArmor       string                 `json:"public_key_armor"`
}

type securityTxtGenKeyReq struct {
	DomainID   int64  `json:"domain_id"`
	Algorithm  string `json:"algorithm"`
	ExpiryDays int    `json:"expiry_days"`
}

type securityTxtImportKeyReq struct {
	DomainID        int64  `json:"domain_id"`
	PrivateKeyArmor string `json:"private_key_armor"`
	Passphrase      string `json:"passphrase"`
	PublicKeyArmor  string `json:"public_key_armor"`
}

type securityTxtOverrideRow struct {
	directory.SecurityTxtPolicy
	DomainName string
}

func (s *Server) registerSecurityTxtRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/security-txt", s.protect(http.HandlerFunc(s.handleGetSecurityTxt)))
	mux.Handle("GET /admin/security-txt/overrides", s.protect(http.HandlerFunc(s.handleListSecurityTxtOverrides)))
	mux.Handle("PUT /admin/security-txt", s.protect(http.HandlerFunc(s.handleSetSecurityTxt)))
	mux.Handle("DELETE /admin/security-txt", s.protect(http.HandlerFunc(s.handleDeleteSecurityTxt)))
	mux.Handle("POST /admin/security-txt/key/generate", s.protect(http.HandlerFunc(s.handleGenerateSecurityTxtKey)))
	mux.Handle("POST /admin/security-txt/key/import", s.protect(http.HandlerFunc(s.handleImportSecurityTxtKey)))
	mux.Handle("DELETE /admin/security-txt/key", s.protect(http.HandlerFunc(s.handleDeleteSecurityTxtKey)))
	mux.Handle("GET /admin/security-txt/preview", s.protect(http.HandlerFunc(s.handlePreviewSecurityTxt)))

	mux.HandleFunc("GET /admin/ui/security-center/security-txt/panel", s.handleUISecurityTxtPanel)
	mux.HandleFunc("POST /admin/ui/security-center/security-txt", s.handleUISaveSecurityTxt)
	mux.HandleFunc("POST /admin/ui/security-center/security-txt/delete", s.handleUIDeleteSecurityTxtOverride)
	mux.HandleFunc("POST /admin/ui/security-center/security-txt/key/generate", s.handleUIGenerateSecurityTxtKey)
	mux.HandleFunc("POST /admin/ui/security-center/security-txt/key/import", s.handleUIImportSecurityTxtKey)
	mux.HandleFunc("POST /admin/ui/security-center/security-txt/key/delete", s.handleUIDeleteSecurityTxtKey)
}

func (s *Server) allowSecTxtAccess(userID, domainID int64, write bool) bool {
	perms := s.adminPerms(userID)
	if domainID == 0 {
		if write {
			return s.isSystemAdmin(userID)
		}
		return s.isSystemReadAdmin(userID)
	}
	if write {
		return domainWriteAllowed(perms, domainID)
	}
	return domainReadAllowed(perms, domainID)
}

func parseSecTxtDomainID(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id < 0 {
		return 0, errors.New("invalid domain_id")
	}
	return id, nil
}

func (s *Server) handleGetSecurityTxt(w http.ResponseWriter, r *http.Request) {
	domID, err := parseSecTxtDomainID(r.URL.Query().Get("domain_id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !s.allowSecTxtAccess(claimsOf(r).UserID, domID, false) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	pol, found, err := s.dir.GetSecurityTxtPolicy(domID)
	if err != nil {
		s.fail(w, "could not read security.txt policy", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"policy": pol, "configured": found})
}

func (s *Server) handleListSecurityTxtOverrides(w http.ResponseWriter, r *http.Request) {
	rows, err := s.dir.ListSecurityTxtOverrides()
	if err != nil {
		s.fail(w, "could not list security.txt overrides", err, http.StatusInternalServerError)
		return
	}
	all, ids := s.scopedReadDomains(claimsOf(r).UserID)
	out := []directory.SecurityTxtPolicy{}
	for _, p := range rows {
		if all || ids[p.DomainID] {
			out = append(out, p)
		}
	}
	writeJSON(w, map[string]any{"overrides": out})
}

func (s *Server) handleSetSecurityTxt(w http.ResponseWriter, r *http.Request) {
	var req securityTxtSetReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if req.DomainID < 0 {
		http.Error(w, "invalid domain_id", http.StatusBadRequest)
		return
	}
	if !s.allowSecTxtAccess(claimsOf(r).UserID, req.DomainID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	pol, err := reqToSecurityTxtPolicy(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetSecurityTxtPolicy(pol); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	saved, _, err := s.dir.GetSecurityTxtPolicy(req.DomainID)
	if err != nil {
		s.fail(w, "could not reload security.txt policy", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "security_txt_updated", logging.Fields{
		"domain_id": req.DomainID, "enabled": saved.Enabled, "sign_mode": saved.SignMode,
	})
	writeJSON(w, map[string]any{"policy": saved})
}

func reqToSecurityTxtPolicy(req securityTxtSetReq) (directory.SecurityTxtPolicy, error) {
	pol := directory.DefaultSecurityTxtPolicy(req.DomainID)
	pol.Enabled = req.Enabled
	pol.SignMode = req.SignMode
	pol.Contacts = req.Contacts
	pol.CanonicalURLs = req.CanonicalURLs
	pol.EncryptionURLs = req.EncryptionURLs
	pol.AcknowledgmentsURLs = req.AcknowledgmentsURLs
	pol.HiringURLs = req.HiringURLs
	pol.PolicyURLs = req.PolicyURLs
	pol.PreferredLanguages = req.PreferredLanguages
	pol.Comments = req.Comments
	pol.ExtFields = req.ExtFields
	pol.PresignedBody = req.PresignedBody
	pol.PGPPublicKey = strings.TrimSpace(req.PublicKeyArmor)
	if req.AutoCanonical != nil {
		pol.AutoCanonical = *req.AutoCanonical
	}
	if req.PublishEncryptionURL != nil {
		pol.PublishEncryptionURL = *req.PublishEncryptionURL
	}
	if rawExp := strings.TrimSpace(req.Expires); rawExp != "" {
		t, err := parseSecTxtExpires(rawExp)
		if err != nil {
			return pol, err
		}
		pol.ExpiresAt = t.UnixMilli()
	}
	return pol, nil
}

func parseSecTxtExpires(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if strings.HasSuffix(s, "z") {
		s = s[:len(s)-1] + "Z"
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, errors.New("expires must be an RFC 3339 UTC timestamp")
	}
	return t.UTC(), nil
}

func (s *Server) handleDeleteSecurityTxt(w http.ResponseWriter, r *http.Request) {
	domID, err := parseSecTxtDomainID(r.URL.Query().Get("domain_id"))
	if err != nil || domID <= 0 {
		http.Error(w, "domain_id must be greater than 0", http.StatusBadRequest)
		return
	}
	if !s.allowSecTxtAccess(claimsOf(r).UserID, domID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	deleted, err := s.dir.DeleteSecurityTxtPolicy(domID)
	if err != nil {
		s.fail(w, "could not delete security.txt override", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "override not found", http.StatusNotFound)
		return
	}
	s.auditAction(r, "security_txt_override_deleted", logging.Fields{"domain_id": domID})
	writeJSON(w, map[string]any{"deleted": true, "domain_id": domID})
}

func (s *Server) handleGenerateSecurityTxtKey(w http.ResponseWriter, r *http.Request) {
	var req securityTxtGenKeyReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if req.DomainID < 0 {
		http.Error(w, "invalid domain_id", http.StatusBadRequest)
		return
	}
	if !s.allowSecTxtAccess(claimsOf(r).UserID, req.DomainID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	pol, err := s.generateAndStoreSecTxtKey(req.DomainID, req.Algorithm, req.ExpiryDays)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditAction(r, "security_txt_key_generated", logging.Fields{
		"domain_id": req.DomainID, "fingerprint": pol.PGPFingerprint, "algorithm": pol.PGPAlgorithm,
	})
	writeJSON(w, map[string]any{"policy": pol})
}

func (s *Server) generateAndStoreSecTxtKey(domainID int64, algo string, expiryDays int) (directory.SecurityTxtPolicy, error) {
	if expiryDays == 0 {
		expiryDays = securitytxt.DefaultKeyExpiry
	}
	if expiryDays < 0 || expiryDays > 3650 {
		return directory.SecurityTxtPolicy{}, errors.New("expiry_days must be between 0 and 3650")
	}
	host := s.securityTxtHostForDomain(domainID)
	passBytes := make([]byte, 32)
	if n, err := rand.Read(passBytes); err != nil || n != len(passBytes) {
		return directory.SecurityTxtPolicy{}, errors.New("entropy failure")
	}
	passphrase := hex.EncodeToString(passBytes)
	pub, priv, _, info, err := pgplib.GenerateKey("Security Team", "security@"+host, algo, passphrase, expiryDays)
	if err != nil {
		return directory.SecurityTxtPolicy{}, err
	}
	var expMs int64
	if info.ExpiresAt != nil {
		expMs = info.ExpiresAt.UnixMilli()
	}
	if err := s.dir.SetSecurityTxtKey(domainID, pub, priv, passphrase, info.Fingerprint, info.KeyID, info.Algorithm, expMs); err != nil {
		return directory.SecurityTxtPolicy{}, err
	}
	saved, _, err := s.dir.GetSecurityTxtPolicy(domainID)
	return saved, err
}

func (s *Server) securityTxtHostForDomain(domainID int64) string {
	if domainID > 0 {
		if dd, ok, err := s.dir.GetDomain(domainID); err == nil && ok && dd.Name != "" {
			return strings.ToLower(dd.Name)
		}
	}
	return "security.local"
}

func (s *Server) handleImportSecurityTxtKey(w http.ResponseWriter, r *http.Request) {
	var req securityTxtImportKeyReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if req.DomainID < 0 {
		http.Error(w, "invalid domain_id", http.StatusBadRequest)
		return
	}
	if !s.allowSecTxtAccess(claimsOf(r).UserID, req.DomainID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	pol, err := s.importAndStoreSecTxtKey(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditAction(r, "security_txt_key_imported", logging.Fields{
		"domain_id": req.DomainID, "fingerprint": pol.PGPFingerprint, "algorithm": pol.PGPAlgorithm,
	})
	writeJSON(w, map[string]any{"policy": pol})
}

func (s *Server) importAndStoreSecTxtKey(req securityTxtImportKeyReq) (directory.SecurityTxtPolicy, error) {
	ent, info, err := pgplib.ParsePrivateKey(req.PrivateKeyArmor, req.Passphrase)
	if err != nil {
		return directory.SecurityTxtPolicy{}, errors.New("invalid passphrase-protected OpenPGP private key")
	}
	pubArmor, err := pgplib.ExportPublicArmor(ent)
	if err != nil {
		return directory.SecurityTxtPolicy{}, err
	}
	if supplied := strings.TrimSpace(req.PublicKeyArmor); supplied != "" {
		_, pubInfo, pErr := pgplib.ParsePublicKey(supplied)
		if pErr != nil || pubInfo.Fingerprint != info.Fingerprint {
			return directory.SecurityTxtPolicy{}, errors.New("public key does not match private key")
		}
		pubArmor = supplied
	}
	var expMs int64
	if info.ExpiresAt != nil {
		expMs = info.ExpiresAt.UnixMilli()
	}
	if err := s.dir.SetSecurityTxtKey(req.DomainID, pubArmor, req.PrivateKeyArmor, req.Passphrase, info.Fingerprint, info.KeyID, info.Algorithm, expMs); err != nil {
		return directory.SecurityTxtPolicy{}, err
	}
	saved, _, err := s.dir.GetSecurityTxtPolicy(req.DomainID)
	return saved, err
}

func (s *Server) handleDeleteSecurityTxtKey(w http.ResponseWriter, r *http.Request) {
	domID, err := parseSecTxtDomainID(r.URL.Query().Get("domain_id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !s.allowSecTxtAccess(claimsOf(r).UserID, domID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if _, err := s.dir.DeleteSecurityTxtKey(domID); err != nil {
		s.fail(w, "could not delete security.txt signing key", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "security_txt_key_deleted", logging.Fields{"domain_id": domID})
	writeJSON(w, map[string]any{"deleted": true, "domain_id": domID})
}

func (s *Server) handlePreviewSecurityTxt(w http.ResponseWriter, r *http.Request) {
	domID, err := parseSecTxtDomainID(r.URL.Query().Get("domain_id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !s.allowSecTxtAccess(claimsOf(r).UserID, domID, false) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	pol, _, err := s.dir.GetSecurityTxtPolicy(domID)
	if err != nil {
		s.fail(w, "could not read security.txt policy", err, http.StatusInternalServerError)
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		host = s.securityTxtHostForDomain(domID)
	}
	out, rErr := s.renderSecTxtPreview(pol, host)
	if rErr != nil {
		http.Error(w, rErr.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Security-Txt-Mode", pol.SignMode)
	if n, wErr := w.Write(out); wErr != nil || n < 0 {
		s.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Admin, Name: "security_txt.preview_write", Err: wErr.Error()})
	}
}

func (s *Server) renderSecTxtPreview(pol directory.SecurityTxtPolicy, host string) ([]byte, error) {
	doc := pol.ToDocument()
	if doc.SignMode == securitytxt.SignModePresigned {
		return []byte(doc.PresignedBody), nil
	}
	if doc.SignMode == securitytxt.SignModeManaged && pol.HasSigningKey {
		secrets, found, err := s.dir.GetSecurityTxtSigningSecrets(pol.DomainID)
		if err != nil {
			return nil, err
		}
		if found && doc.ExpiresAt > 0 {
			return securitytxt.RenderAndSignWithArmor(doc, host, secrets.PrivateKeyArmor, secrets.Passphrase, time.Now().UTC())
		}
	}
	body, err := securitytxt.RenderBody(doc, host)
	return []byte(body), err
}

func (s *Server) handleUISecurityTxtPanel(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	cl, ok := s.uiClaims(r)
	if !ok {
		return
	}
	domID, err := parseSecTxtDomainID(r.URL.Query().Get("domain_id"))
	if err != nil {
		domID = 0
	}
	s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, domID, panelNotice{}))
}

func (s *Server) handleUISaveSecurityTxt(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, 0, errorNotice("secTxt.saveFailed")))
		return
	}
	domID, err := parseSecTxtDomainID(r.PostFormValue("domain_id"))
	if err != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, 0, errorNotice("secTxt.saveFailed")))
		return
	}
	pol, pErr := parseSecTxtForm(r, domID)
	if pErr != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, domID, s.failNotice("secTxt.saveFailed", pErr)))
		return
	}
	if sErr := s.dir.SetSecurityTxtPolicy(pol); sErr != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, domID, s.failNotice("secTxt.saveFailed", sErr)))
		return
	}
	s.auditAction(r, "security_txt_updated", logging.Fields{"domain_id": domID, "enabled": pol.Enabled, "sign_mode": pol.SignMode})
	s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, domID, okNotice("secTxt.saved")))
}

func parseSecTxtForm(r *http.Request, domID int64) (directory.SecurityTxtPolicy, error) {
	pol := directory.DefaultSecurityTxtPolicy(domID)
	pol.Enabled = formCheck(r, "enabled")
	pol.SignMode = strings.TrimSpace(r.PostFormValue("sign_mode"))
	pol.Contacts = splitLinesTrim(r.PostFormValue("contacts"))
	pol.AutoCanonical = formCheck(r, "auto_canonical")
	pol.CanonicalURLs = splitLinesTrim(r.PostFormValue("canonical_urls"))
	pol.PublishEncryptionURL = formCheck(r, "publish_encryption_url")
	pol.EncryptionURLs = splitLinesTrim(r.PostFormValue("encryption_urls"))
	pol.PolicyURLs = splitLinesTrim(r.PostFormValue("policy_urls"))
	pol.AcknowledgmentsURLs = splitLinesTrim(r.PostFormValue("acknowledgments_urls"))
	pol.HiringURLs = splitLinesTrim(r.PostFormValue("hiring_urls"))
	pol.PreferredLanguages = strings.TrimSpace(r.PostFormValue("preferred_languages"))
	pol.Comments = splitLinesTrim(r.PostFormValue("comments"))
	pol.ExtFields = parseExtFieldLines(r.PostFormValue("ext_fields"))
	pol.PresignedBody = r.PostFormValue("presigned_body")
	pol.PGPPublicKey = strings.TrimSpace(r.PostFormValue("public_key_armor"))
	if rawExp := strings.TrimSpace(r.PostFormValue("expires")); rawExp != "" {
		t, err := parseSecTxtExpires(rawExp)
		if err != nil {
			return pol, err
		}
		pol.ExpiresAt = t.UnixMilli()
	}
	return pol, nil
}

func (s *Server) handleUIDeleteSecurityTxtOverride(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, 0, errorNotice("secTxt.saveFailed")))
		return
	}
	domID, err := parseSecTxtDomainID(r.PostFormValue("domain_id"))
	if err != nil || domID <= 0 {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, 0, errorNotice("secTxt.saveFailed")))
		return
	}
	if _, dErr := s.dir.DeleteSecurityTxtPolicy(domID); dErr != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, 0, s.failNotice("secTxt.saveFailed", dErr)))
		return
	}
	s.auditAction(r, "security_txt_override_deleted", logging.Fields{"domain_id": domID})
	s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, 0, okNotice("secTxt.overrideDeleted")))
}

func (s *Server) handleUIGenerateSecurityTxtKey(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, 0, errorNotice("secTxt.keyFailed")))
		return
	}
	domID, err := parseSecTxtDomainID(r.PostFormValue("domain_id"))
	if err != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, 0, errorNotice("secTxt.keyFailed")))
		return
	}
	algo := strings.TrimSpace(r.PostFormValue("algorithm"))
	if _, gErr := s.generateAndStoreSecTxtKey(domID, algo, securitytxt.DefaultKeyExpiry); gErr != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, domID, s.failNotice("secTxt.keyFailed", gErr)))
		return
	}
	s.auditAction(r, "security_txt_key_generated", logging.Fields{"domain_id": domID, "algorithm": algo})
	s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, domID, okNotice("secTxt.keyGenerated")))
}

func (s *Server) handleUIImportSecurityTxtKey(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, 0, errorNotice("secTxt.keyFailed")))
		return
	}
	domID, err := parseSecTxtDomainID(r.PostFormValue("domain_id"))
	if err != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, 0, errorNotice("secTxt.keyFailed")))
		return
	}
	req := securityTxtImportKeyReq{
		DomainID:        domID,
		PrivateKeyArmor: r.PostFormValue("private_key_armor"),
		Passphrase:      r.PostFormValue("passphrase"),
		PublicKeyArmor:  r.PostFormValue("public_key_armor"),
	}
	if _, iErr := s.importAndStoreSecTxtKey(req); iErr != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, domID, s.failNotice("secTxt.keyFailed", iErr)))
		return
	}
	s.auditAction(r, "security_txt_key_imported", logging.Fields{"domain_id": domID})
	s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, domID, okNotice("secTxt.keyImported")))
}

func (s *Server) handleUIDeleteSecurityTxtKey(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, 0, errorNotice("secTxt.keyFailed")))
		return
	}
	domID, err := parseSecTxtDomainID(r.PostFormValue("domain_id"))
	if err != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, 0, errorNotice("secTxt.keyFailed")))
		return
	}
	if _, dErr := s.dir.DeleteSecurityTxtKey(domID); dErr != nil {
		s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, domID, s.failNotice("secTxt.keyFailed", dErr)))
		return
	}
	s.auditAction(r, "security_txt_key_deleted", logging.Fields{"domain_id": domID})
	s.render(w, r, "security-txt-panel", s.securityTxtPanelData(r, cl, domID, okNotice("secTxt.keyDeleted")))
}

func (s *Server) securityTxtPanelData(r *http.Request, cl claims, domainID int64, notice panelNotice) map[string]any {
	pol, configured, err := s.dir.GetSecurityTxtPolicy(domainID)
	if err != nil {
		pol = directory.DefaultSecurityTxtPolicy(domainID)
	}
	domains, dErr := s.dir.ListDomains()
	if dErr != nil {
		domains = []directory.DomainInfo{}
	}
	domainNames := map[int64]string{}
	for _, d := range domains {
		domainNames[d.ID] = d.Name
	}
	overrides := s.loadSecTxtOverrideRows(domainNames)
	expiresVal := formatSecTxtExpiresInput(pol.ExpiresAt)
	preview, prevErr := s.renderSecTxtPreview(pol, s.securityTxtHostForDomain(domainID))
	if prevErr != nil {
		preview = []byte(prevErr.Error())
	}
	return map[string]any{
		"CSRF":                csrfCookieValue(r),
		"IsSysAdmin":          s.isSystemAdmin(cl.UserID),
		"SecTxtNotice":        notice,
		"SecTxtDomainID":      domainID,
		"SecTxtConfigured":    configured,
		"SecTxtPolicy":        pol,
		"SecTxtExpires":       expiresVal,
		"SecTxtContacts":      strings.Join(pol.Contacts, "\n"),
		"SecTxtCanonical":     strings.Join(pol.CanonicalURLs, "\n"),
		"SecTxtEncryption":    strings.Join(pol.EncryptionURLs, "\n"),
		"SecTxtPolicyURLs":    strings.Join(pol.PolicyURLs, "\n"),
		"SecTxtAcks":          strings.Join(pol.AcknowledgmentsURLs, "\n"),
		"SecTxtHiring":        strings.Join(pol.HiringURLs, "\n"),
		"SecTxtComments":      strings.Join(pol.Comments, "\n"),
		"SecTxtExtFields":     formatExtFieldLines(pol.ExtFields),
		"SecTxtPreview":       string(preview),
		"SecTxtDomains":       domains,
		"SecTxtOverrides":     overrides,
		"SecTxtPublicKeyPath": securitytxt.PublicKeyPath,
	}
}

func (s *Server) loadSecTxtOverrideRows(domainNames map[int64]string) []securityTxtOverrideRow {
	rows, err := s.dir.ListSecurityTxtOverrides()
	if err != nil {
		return []securityTxtOverrideRow{}
	}
	out := make([]securityTxtOverrideRow, 0, len(rows))
	for _, p := range rows {
		name := domainNames[p.DomainID]
		if name == "" {
			name = fmt.Sprintf("#%d", p.DomainID)
		}
		out = append(out, securityTxtOverrideRow{SecurityTxtPolicy: p, DomainName: name})
	}
	return out
}

func formatSecTxtExpiresInput(ms int64) string {
	if ms <= 0 {
		return time.Now().UTC().Add(securitytxt.DefaultExpDays * 24 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

func splitLinesTrim(raw string) []string {
	out := []string{}
	for line := range strings.SplitSeq(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func parseExtFieldLines(raw string) []securitytxt.ExtField {
	out := []securitytxt.ExtField{}
	for line := range strings.SplitSeq(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		k, v, ok := strings.Cut(t, ":")
		if !ok {
			out = append(out, securitytxt.ExtField{Name: t})
			continue
		}
		out = append(out, securitytxt.ExtField{Name: strings.TrimSpace(k), Value: strings.TrimSpace(v)})
	}
	return out
}

func formatExtFieldLines(items []securitytxt.ExtField) string {
	lines := make([]string, 0, len(items))
	for _, f := range items {
		lines = append(lines, f.Name+": "+f.Value)
	}
	return strings.Join(lines, "\n")
}
