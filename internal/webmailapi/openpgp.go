package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/mail"
	"sort"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"

	"hermex/internal/logging"
	"hermex/internal/objectstore"
	pgplib "hermex/internal/openpgp"
)

type openpgpKeyResponse struct {
	pgplib.KeyInfo
	Mode             string `json:"mode"`
	HasVault         bool   `json:"hasVault"`
	HasRevocation    bool   `json:"hasRevocation"`
	PublicKey        string `json:"publicKey"`
	WKDURL           string `json:"wkdUrl,omitempty"`
	AutocryptEnabled bool   `json:"autocryptEnabled"`
	PreferEncrypt    string `json:"preferEncrypt"`
}

func buildOpenPGPKeyResponse(id objectstore.OpenPGPIdentity, info pgplib.KeyInfo, wkdURL string) openpgpKeyResponse {
	return openpgpKeyResponse{
		KeyInfo:          info,
		Mode:             id.Mode,
		HasVault:         len(id.Vault) > 0,
		HasRevocation:    id.Revocation != "",
		PublicKey:        id.PublicKey,
		WKDURL:           wkdURL,
		AutocryptEnabled: id.IsAutocryptEnabled(),
		PreferEncrypt:    id.EffectivePreferEncrypt(),
	}
}

func (s *Server) wkdURLForAddress(address string) string {
	local, dom, ok := strings.Cut(strings.ToLower(strings.TrimSpace(address)), "@")
	if !ok || local == "" || dom == "" {
		return ""
	}
	lister, hasLister := s.accounts.(wkdDomainLister)
	if !hasLister {
		return ""
	}
	domains, err := lister.ListDomains()
	if err != nil {
		return ""
	}
	for _, d := range domains {
		if d.Status == 0 && d.WKDEnabled && strings.EqualFold(d.Name, dom) {
			return "https://openpgpkey." + d.Name + "/.well-known/openpgpkey/" + d.Name + "/hu/" + pgplib.WKDHash(local) + "?l=" + local
		}
	}
	return ""
}

// handleGetOpenPGPKey returns metadata for the caller's OpenPGP identity or
// {hasKeys: false}. Private keys and vaults are never included here.
func (s *Server) handleGetOpenPGPKey(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	id, found, err := st.GetOpenPGPIdentity()
	if err != nil || !found || id.PublicKey == "" {
		writeJSON(w, http.StatusOK, map[string]any{"hasKeys": false})
		return
	}
	ent, info, err := pgplib.ParsePublicKey(id.PublicKey)
	if err != nil || ent == nil {
		writeJSON(w, http.StatusOK, map[string]any{"hasKeys": false})
		return
	}
	writeJSON(w, http.StatusOK, buildOpenPGPKeyResponse(id, info, s.wkdURLForAddress(c.Email)))
}

type openpgpUploadReq struct {
	Mode             string          `json:"mode"`
	PublicKey        string          `json:"publicKey"`
	PrivateKey       string          `json:"privateKey"`
	Passphrase       string          `json:"passphrase"`
	Vault            json.RawMessage `json:"vault"`
	Revocation       string          `json:"revocation"`
	Key              string          `json:"key"`
	AutocryptEnabled *bool           `json:"autocryptEnabled"`
	PreferEncrypt    string          `json:"preferEncrypt"`
}

// handleUploadOpenPGPKey publishes either a browser-mode OpenPGP public key +
// sealed vault or imports a passphrase-protected private key for server mode.
func (s *Server) handleUploadOpenPGPKey(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	var req openpgpUploadReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if req.Key != "" || (req.Mode != "server" && req.PrivateKey != "") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "do not send plaintext private keys in browser mode"})
		return
	}
	if req.Mode == "server" || req.PrivateKey != "" {
		s.storeServerOpenPGPIdentity(w, st, c.Email, req)
		return
	}
	s.storeBrowserOpenPGPIdentity(w, st, c.Email, req)
}

func (s *Server) storeBrowserOpenPGPIdentity(w http.ResponseWriter, st *objectstore.Store, email string, req openpgpUploadReq) {
	ent, info, err := pgplib.ParsePublicKey(req.PublicKey)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid public key"})
		return
	}
	pubArmor, err := pgplib.ExportPublicArmor(ent)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not export public key"})
		return
	}
	var sealed []byte
	if len(req.Vault) > 0 && string(req.Vault) != "null" {
		sealed, err = validOpenPGPVault(req.Vault)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid OpenPGP key vault"})
			return
		}
	}
	revArmor, revOK := normalizeOptionalRevocation(req.Revocation)
	if !revOK {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid revocation certificate"})
		return
	}
	pref, prefOK := normalizePreferEncrypt(req.PreferEncrypt)
	if !prefOK {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid preferEncrypt"})
		return
	}
	id := objectstore.OpenPGPIdentity{Mode: "browser", PublicKey: pubArmor, Vault: sealed, Revocation: revArmor, AutocryptEnabled: req.AutocryptEnabled, PreferEncrypt: pref}
	if err := st.SetOpenPGPIdentity(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store OpenPGP identity"})
		return
	}
	writeJSON(w, http.StatusOK, buildOpenPGPKeyResponse(id, info, s.wkdURLForAddress(email)))
}

func (s *Server) storeServerOpenPGPIdentity(w http.ResponseWriter, st *objectstore.Store, email string, req openpgpUploadReq) {
	ent, info, err := pgplib.ParsePrivateKey(req.PrivateKey, req.Passphrase)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "wrong passphrase or unreadable private key"})
		return
	}
	pubArmor, err := pgplib.ExportPublicArmor(ent)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not export public key"})
		return
	}
	storePass, err := openpgpStorePassword(st, s.secret)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not derive storage key"})
		return
	}
	rePriv, err := pgplib.ReEncryptPrivateKey(ent, storePass)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not encrypt OpenPGP private key"})
		return
	}
	revArmor, revOK := normalizeOptionalRevocation(req.Revocation)
	if !revOK {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid revocation certificate"})
		return
	}
	pref, prefOK := normalizePreferEncrypt(req.PreferEncrypt)
	if !prefOK {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid preferEncrypt"})
		return
	}
	id := objectstore.OpenPGPIdentity{Mode: "server", PublicKey: pubArmor, PrivateKey: rePriv, Revocation: revArmor, AutocryptEnabled: req.AutocryptEnabled, PreferEncrypt: pref}
	if err := st.SetOpenPGPIdentity(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store OpenPGP identity"})
		return
	}
	writeJSON(w, http.StatusOK, buildOpenPGPKeyResponse(id, info, s.wkdURLForAddress(email)))
}

func normalizeOptionalRevocation(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", true
	}
	if err := pgplib.ValidateRevocationArmor(trimmed); err != nil {
		return "", false
	}
	return trimmed, true
}

// handleGenerateOpenPGPKey creates a server-mode Curve25519 or RSA-4096 OpenPGP
// keypair encrypted at rest with the mailbox's derived storage key.
func (s *Server) handleGenerateOpenPGPKey(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	var req struct {
		Name       string `json:"name"`
		Algorithm  string `json:"algorithm"`
		ExpiryDays int    `json:"expiryDays"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	storePass, err := openpgpStorePassword(st, s.secret)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not derive storage key"})
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = strings.Split(c.Email, "@")[0]
	}
	pubArmor, privArmor, revArmor, info, err := pgplib.GenerateKey(name, c.Email, req.Algorithm, storePass, req.ExpiryDays)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not generate OpenPGP key"})
		return
	}
	id := objectstore.OpenPGPIdentity{Mode: "server", PublicKey: pubArmor, PrivateKey: privArmor, Revocation: revArmor}
	if err := st.SetOpenPGPIdentity(id); err != nil {
		logError("openpgp-generate", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store generated key"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"key":                   buildOpenPGPKeyResponse(id, info, s.wkdURLForAddress(c.Email)),
		"revocationCertificate": revArmor,
	})
}

// handleGetOpenPGPRevocation returns the caller's stored revocation certificate.
func (s *Server) handleGetOpenPGPRevocation(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	w.Header().Set("Cache-Control", "no-store")
	id, found, err := st.GetOpenPGPIdentity()
	if err != nil {
		logError("openpgp-revocation", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "mailbox unavailable"})
		return
	}
	if !found || id.Revocation == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no revocation certificate"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"revocation": id.Revocation})
}

// handleDeleteOpenPGPKey removes the caller's OpenPGP identity.
func (s *Server) handleDeleteOpenPGPKey(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	if err := st.ClearOpenPGPIdentity(); err != nil {
		logError("openpgp-delete", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not remove OpenPGP key"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

// handleRecipientOpenPGP resolves an encryption public key for an address from
// the caller's personal keyring first, then from published local accounts.
func (s *Server) handleRecipientOpenPGP(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	address := strings.TrimSpace(r.URL.Query().Get("address"))
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid email address is required"})
		return
	}
	pub, found := s.resolveRecipientOpenPGPKey(st, parsed.Address)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no OpenPGP public key for recipient"})
		return
	}
	ent, info, err := pgplib.ParsePublicKey(pub)
	if err != nil || ent == nil || info.Revoked {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no usable OpenPGP public key for recipient"})
		return
	}
	if c.Email == "" {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": pub, "info": info})
}

type keyringEntryJSON struct {
	Address   string         `json:"address"`
	PublicKey string         `json:"publicKey"`
	Info      pgplib.KeyInfo `json:"info"`
}

// handleListOpenPGPKeyring returns all recipient public keys stored in the
// caller's personal mailbox keyring.
func (s *Server) handleListOpenPGPKeyring(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	rawMap, err := st.ListOpenPGPKeys()
	if err != nil {
		logError("openpgp-keyring-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read keyring"})
		return
	}
	entries := projectKeyringEntries(rawMap)
	writeJSON(w, http.StatusOK, map[string]any{"keys": entries})
}

func projectKeyringEntries(rawMap map[string]string) []keyringEntryJSON {
	addrs := make([]string, 0, len(rawMap))
	for addr := range rawMap {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)
	out := make([]keyringEntryJSON, 0, len(addrs))
	for _, addr := range addrs {
		pub := rawMap[addr]
		ent, info, err := pgplib.ParsePublicKey(pub)
		if err != nil || ent == nil {
			continue
		}
		out = append(out, keyringEntryJSON{Address: addr, PublicKey: pub, Info: info})
	}
	return out
}

// handlePutOpenPGPKeyring validates and saves a recipient public key to the
// caller's personal keyring.
func (s *Server) handlePutOpenPGPKeyring(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	var req struct {
		Address   string `json:"address"`
		PublicKey string `json:"publicKey"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	addr, ent, info, errMsg := parseKeyringInput(req.Address, req.PublicKey)
	if errMsg != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": errMsg})
		return
	}
	normArmor, err := pgplib.ExportPublicArmor(ent)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not export public key"})
		return
	}
	if err := st.SetOpenPGPKey(addr, normArmor); err != nil {
		logError("openpgp-keyring-put", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save key"})
		return
	}
	writeJSON(w, http.StatusOK, keyringEntryJSON{Address: addr, PublicKey: normArmor, Info: info})
}

func parseKeyringInput(rawAddr, rawPub string) (string, *openpgp.Entity, pgplib.KeyInfo, string) {
	parsed, err := mail.ParseAddress(strings.TrimSpace(rawAddr))
	if err != nil || parsed == nil {
		return "", nil, pgplib.KeyInfo{}, "valid email address is required"
	}
	ent, info, err := pgplib.ParsePublicKey(rawPub)
	if err != nil {
		return "", nil, pgplib.KeyInfo{}, "invalid public key"
	}
	return strings.ToLower(strings.TrimSpace(parsed.Address)), ent, info, ""
}

// handleDeleteOpenPGPKeyring removes a recipient key from the caller's keyring.
func (s *Server) handleDeleteOpenPGPKeyring(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	address := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("address")))
	if address == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "address is required"})
		return
	}
	if err := st.DeleteOpenPGPKey(address); err != nil {
		logError("openpgp-keyring-delete", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not remove key"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}
