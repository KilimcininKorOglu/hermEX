package webmailapi

import (
	"bytes"
	"net/http"
	"net/mail"
	"sort"
	"strings"
	"time"

	"hermex/internal/logging"
	"hermex/internal/objectstore"
	pgplib "hermex/internal/openpgp"
)

type autocryptPeerResponse struct {
	Addr               string `json:"addr"`
	PreferEncrypt      string `json:"preferEncrypt"`
	AutocryptTimestamp int64  `json:"autocryptTimestamp,omitempty"`
	LastSeen           int64  `json:"lastSeen,omitempty"`
	GossipTimestamp    int64  `json:"gossipTimestamp,omitempty"`
	HasDirectKey       bool   `json:"hasDirectKey"`
	HasGossipKey       bool   `json:"hasGossipKey"`
	Fingerprint        string `json:"fingerprint,omitempty"`
}

func (s *Server) autocryptPeerKey(st *objectstore.Store, address string) (string, bool) {
	if st == nil {
		return "", false
	}
	peer, ok, err := st.GetAutocryptPeer(address)
	if err != nil || !ok {
		return "", false
	}
	if peer.PublicKey != "" {
		return peer.PublicKey, true
	}
	if peer.GossipKey != "" {
		return peer.GossipKey, true
	}
	return "", false
}

func (s *Server) injectAutocryptGossipHeaders(st *objectstore.Store, inner []byte, gossipRecipients []string) []byte {
	if len(gossipRecipients) < 2 {
		return inner
	}
	seen := map[string]bool{}
	out := inner
	for _, rawAddr := range gossipRecipients {
		addr := strings.ToLower(strings.TrimSpace(rawAddr))
		if addr == "" || seen[addr] {
			continue
		}
		seen[addr] = true
		armored, ok := s.resolveRecipientOpenPGPKey(st, addr)
		if !ok {
			continue
		}
		ent, info, err := pgplib.ParsePublicKey(armored)
		if err != nil || ent == nil || info.Revoked {
			continue
		}
		hdrVal, err := pgplib.BuildAutocryptGossipHeader(addr, ent)
		if err != nil {
			continue
		}
		out = pgplib.InjectHeader(out, "Autocrypt-Gossip", hdrVal)
	}
	return out
}

func (s *Server) ingestDecryptedAutocryptGossip(st *objectstore.Store, outerRaw, innerRaw []byte, received time.Time) {
	if st == nil || len(outerRaw) == 0 || len(innerRaw) == 0 {
		return
	}
	gossips := pgplib.ExtractValidAutocryptGossip(outerRaw, innerRaw)
	if len(gossips) == 0 {
		return
	}
	effDate := gossipEffectiveDate(outerRaw, received)
	ts := effDate.UTC().Unix()
	for _, g := range gossips {
		saveAutocryptGossipPeer(st, g, ts)
	}
}

func gossipEffectiveDate(outerRaw []byte, received time.Time) time.Time {
	now := received.UTC()
	msg, err := mail.ReadMessage(bytes.NewReader(outerRaw))
	if err != nil {
		return now
	}
	parsed, err := mail.ParseDate(strings.TrimSpace(msg.Header.Get("Date")))
	if err != nil || parsed.After(now) {
		return now
	}
	return parsed.UTC()
}

func saveAutocryptGossipPeer(st *objectstore.Store, g pgplib.AutocryptHeader, ts int64) {
	cur, exists, err := st.GetAutocryptPeer(g.Addr)
	if err != nil || (exists && cur.GossipTimestamp > ts) {
		return
	}
	cur.Addr = g.Addr
	cur.GossipTimestamp = ts
	cur.GossipKey = g.Armor
	if err := st.SetAutocryptPeer(cur); err != nil {
		logError("autocrypt-gossip-save", err, logging.Fields{"addr": g.Addr})
	}
}

func (s *Server) handleUpdateAutocryptSettings(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	var req struct {
		AutocryptEnabled *bool   `json:"autocryptEnabled"`
		PreferEncrypt    *string `json:"preferEncrypt"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	id, found, err := st.GetOpenPGPIdentity()
	if err != nil || !found || id.PublicKey == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no OpenPGP identity configured"})
		return
	}
	if !applyAutocryptPatch(&id, req.AutocryptEnabled, req.PreferEncrypt) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid preferEncrypt"})
		return
	}
	s.saveAndRespondAutocryptIdentity(w, st, c.Email, id)
}

func applyAutocryptPatch(id *objectstore.OpenPGPIdentity, enabled *bool, prefer *string) bool {
	if enabled != nil {
		v := *enabled
		id.AutocryptEnabled = &v
	}
	if prefer == nil {
		return true
	}
	pref, valid := normalizePreferEncrypt(*prefer)
	if !valid {
		return false
	}
	id.PreferEncrypt = pref
	return true
}

func (s *Server) saveAndRespondAutocryptIdentity(w http.ResponseWriter, st *objectstore.Store, email string, id objectstore.OpenPGPIdentity) {
	if err := st.SetOpenPGPIdentity(id); err != nil {
		logError("autocrypt-settings-save", err, logging.Fields{"user": email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save Autocrypt settings"})
		return
	}
	ent, info, err := pgplib.ParsePublicKey(id.PublicKey)
	if err != nil || ent == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored OpenPGP key unreadable"})
		return
	}
	writeJSON(w, http.StatusOK, buildOpenPGPKeyResponse(id, info, s.wkdURLForAddress(email)))
}

func normalizePreferEncrypt(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", pgplib.AutocryptPreferNone:
		return pgplib.AutocryptPreferNone, true
	case pgplib.AutocryptPreferMutual:
		return pgplib.AutocryptPreferMutual, true
	default:
		return "", false
	}
}

func (s *Server) handleListAutocryptPeers(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	peers, err := st.ListAutocryptPeers()
	if err != nil {
		logError("autocrypt-peers-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read Autocrypt peers"})
		return
	}
	addrs := make([]string, 0, len(peers))
	for a := range peers {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)
	out := make([]autocryptPeerResponse, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, projectAutocryptPeer(peers[a]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"peers": out})
}

func projectAutocryptPeer(p objectstore.AutocryptPeerState) autocryptPeerResponse {
	res := autocryptPeerResponse{
		Addr:               p.Addr,
		PreferEncrypt:      p.PreferEncrypt,
		AutocryptTimestamp: p.AutocryptTimestamp,
		LastSeen:           p.LastSeen,
		GossipTimestamp:    p.GossipTimestamp,
		HasDirectKey:       p.PublicKey != "",
		HasGossipKey:       p.GossipKey != "",
	}
	if res.PreferEncrypt == "" {
		res.PreferEncrypt = pgplib.AutocryptPreferNone
	}
	armor := p.PublicKey
	if armor == "" {
		armor = p.GossipKey
	}
	if armor != "" {
		if ent, info, err := pgplib.ParsePublicKey(armor); err == nil && ent != nil {
			res.Fingerprint = info.Fingerprint
		}
	}
	return res
}

func (s *Server) handleDeleteAutocryptPeer(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	addr := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("address")))
	if addr == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "address is required"})
		return
	}
	if err := st.DeleteAutocryptPeer(addr); err != nil {
		logError("autocrypt-peer-delete", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not remove Autocrypt peer"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

func (s *Server) handleRecommendAutocrypt(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	var req struct {
		Recipients       []string `json:"recipients"`
		ExplicitEncrypt  bool     `json:"explicitEncrypt"`
		ReplyToEncrypted bool     `json:"replyToEncrypted"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	senderPrefer := pgplib.AutocryptPreferNone
	if id, found, err := st.GetOpenPGPIdentity(); err == nil && found {
		senderPrefer = id.EffectivePreferEncrypt()
	}
	peerInfos := s.buildAutocryptPeerInfos(st, req.Recipients)
	rec := pgplib.RecommendAutocrypt(senderPrefer, peerInfos, req.ExplicitEncrypt, req.ReplyToEncrypted, time.Now().UTC())
	if c.Email == "" {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"recommendation": rec,
		"preferEncrypt":  senderPrefer,
		"recipients":     projectAutocryptRecList(peerInfos),
	})
}

func (s *Server) buildAutocryptPeerInfos(st *objectstore.Store, rawRecipients []string) []pgplib.AutocryptPeerInfo {
	seen := map[string]bool{}
	var out []pgplib.AutocryptPeerInfo
	for _, raw := range rawRecipients {
		addr := parseCanonicalRecipientAddr(raw)
		if addr == "" || seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, s.autocryptPeerInfoFor(st, addr))
	}
	return out
}

func parseCanonicalRecipientAddr(raw string) string {
	parsed, err := mail.ParseAddress(strings.TrimSpace(raw))
	if err != nil || parsed == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(parsed.Address))
}

func (s *Server) autocryptPeerInfoFor(st *objectstore.Store, addr string) pgplib.AutocryptPeerInfo {
	info := pgplib.AutocryptPeerInfo{Addr: addr, PreferEncrypt: pgplib.AutocryptPreferNone}
	if p, ok, perr := st.GetAutocryptPeer(addr); perr == nil && ok {
		info.PreferEncrypt = p.PreferEncrypt
		info.AutocryptTimestamp = p.AutocryptTimestamp
		info.LastSeen = p.LastSeen
		info.GossipTimestamp = p.GossipTimestamp
		info.HasDirectKey = p.PublicKey != ""
		info.HasGossipKey = p.GossipKey != ""
	}
	if !info.HasDirectKey && !info.HasGossipKey {
		if _, ok := s.fallbackKeyWithoutAutocrypt(st, addr); ok {
			info.HasFallbackKey = true
		}
	}
	return info
}

func (s *Server) fallbackKeyWithoutAutocrypt(st *objectstore.Store, addr string) (string, bool) {
	if pub, ok := callerKeyringKey(st, addr); ok {
		return pub, true
	}
	return s.publishedOpenPGPKey(addr)
}

func projectAutocryptRecList(infos []pgplib.AutocryptPeerInfo) []map[string]any {
	out := make([]map[string]any, 0, len(infos))
	for _, info := range infos {
		out = append(out, map[string]any{
			"addr":           info.Addr,
			"preferEncrypt":  info.PreferEncrypt,
			"hasDirectKey":   info.HasDirectKey,
			"hasGossipKey":   info.HasGossipKey,
			"hasFallbackKey": info.HasFallbackKey,
		})
	}
	return out
}

func (s *Server) handleIngestAutocryptGossip(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	var req struct {
		OuterHeaders string   `json:"outerHeaders"`
		InnerHeaders string   `json:"innerHeaders"`
		To           []string `json:"to"`
		Cc           []string `json:"cc"`
		ReplyTo      []string `json:"replyTo"`
		Date         string   `json:"date"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	outer := buildSyntheticGossipOuter(req.OuterHeaders, req.To, req.Cc, req.ReplyTo, req.Date)
	inner := []byte(strings.ReplaceAll(req.InnerHeaders, "\n", "\r\n") + "\r\n\r\n")
	if !bytes.Contains(bytes.ToLower(inner), []byte("autocrypt-gossip:")) {
		writeJSON(w, http.StatusOK, map[string]any{"updated": 0})
		return
	}
	before := len(pgplib.ExtractValidAutocryptGossip(outer, inner))
	s.ingestDecryptedAutocryptGossip(st, outer, inner, time.Now().UTC())
	if c.Email == "" {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": before})
}

func buildSyntheticGossipOuter(rawOuter string, to, cc, replyTo []string, date string) []byte {
	if strings.TrimSpace(rawOuter) != "" {
		return []byte(strings.ReplaceAll(rawOuter, "\n", "\r\n") + "\r\n\r\n")
	}
	var lines []string
	if len(to) > 0 {
		lines = append(lines, "To: "+strings.Join(to, ", "))
	}
	if len(cc) > 0 {
		lines = append(lines, "Cc: "+strings.Join(cc, ", "))
	}
	if len(replyTo) > 0 {
		lines = append(lines, "Reply-To: "+strings.Join(replyTo, ", "))
	}
	if strings.TrimSpace(date) != "" {
		lines = append(lines, "Date: "+strings.TrimSpace(date))
	}
	return []byte(strings.Join(lines, "\r\n") + "\r\n\r\n")
}
