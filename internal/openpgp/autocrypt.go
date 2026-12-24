package openpgp

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/mail"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
)

const (
	// MaxAutocryptHeaderBytes is the Autocrypt Level 1.1 upper bound on a header
	// including the field name prefix and folding whitespace.
	MaxAutocryptHeaderBytes = 10 * 1024

	// AutocryptPreferMutual and AutocryptPreferNone are the Level 1.1 values.
	AutocryptPreferMutual = "mutual"
	AutocryptPreferNone   = "nopreference"

	autocryptDiscourageWindow = 35 * 24 * time.Hour
)

// ErrAutocryptTooLarge indicates a generated Autocrypt header exceeds 10 KiB.
var ErrAutocryptTooLarge = errors.New("openpgp: autocrypt header exceeds 10 KiB")

// AutocryptHeader represents a validated Autocrypt or Autocrypt-Gossip header.
type AutocryptHeader struct {
	Addr          string
	PreferEncrypt string
	KeyData       []byte
	Armor         string
	Info          KeyInfo
}

// AutocryptPeerInfo summarizes stored peer state for recommendation calculations.
type AutocryptPeerInfo struct {
	Addr               string
	PreferEncrypt      string
	AutocryptTimestamp int64
	LastSeen           int64
	GossipTimestamp    int64
	HasDirectKey       bool
	HasGossipKey       bool
	HasFallbackKey     bool
}

// BuildAutocryptHeader formats a folded RFC 5322 Autocrypt header value (without
// the leading "Autocrypt: " prefix) and validates the 10 KiB wire limit.
func BuildAutocryptHeader(addr, preferEncrypt string, ent *openpgp.Entity) (string, error) {
	return buildAutocryptValue("Autocrypt", addr, preferEncrypt, ent, true)
}

// BuildAutocryptGossipHeader formats an Autocrypt-Gossip header value without
// prefer-encrypt per Autocrypt Level 1.1 Key Gossip rules.
func BuildAutocryptGossipHeader(addr string, ent *openpgp.Entity) (string, error) {
	return buildAutocryptValue("Autocrypt-Gossip", addr, "", ent, false)
}

func buildAutocryptValue(headerName, addr, preferEncrypt string, ent *openpgp.Entity, allowPrefer bool) (string, error) {
	cleanAddr := canonicalEmail(addr)
	if cleanAddr == "" || ent == nil || hasPrivateMaterial(ent) {
		return "", ErrInvalidKey
	}
	info := InspectEntity(ent)
	if info.Revoked {
		return "", ErrInvalidKey
	}
	bin, err := ExportPublicBinary(ent)
	if err != nil {
		return "", err
	}
	prefix := "addr=" + cleanAddr + ";"
	if allowPrefer && strings.EqualFold(strings.TrimSpace(preferEncrypt), AutocryptPreferMutual) {
		prefix += " prefer-encrypt=mutual;"
	}
	encoded := base64.StdEncoding.EncodeToString(bin)
	folded := foldBase64Chunks(encoded, 76)
	val := prefix + " keydata=\r\n " + folded
	if len(headerName)+2+len(val) > MaxAutocryptHeaderBytes {
		return "", ErrAutocryptTooLarge
	}
	return val, nil
}

func foldBase64Chunks(s string, width int) string {
	if len(s) <= width {
		return s
	}
	parts := make([]string, 0, (len(s)+width-1)/width)
	for i := 0; i < len(s); i += width {
		end := min(i+width, len(s))
		parts = append(parts, s[i:end])
	}
	return strings.Join(parts, "\r\n ")
}

// ParseAutocryptHeader validates one raw Autocrypt or Autocrypt-Gossip header
// value (excluding the field name prefix) against Autocrypt Level 1.1 syntax.
func ParseAutocryptHeader(headerName, rawVal string) (AutocryptHeader, bool) {
	if len(headerName)+2+len(rawVal) > MaxAutocryptHeaderBytes {
		return AutocryptHeader{}, false
	}
	addr, prefer, keyB64, ok := parseAutocryptAttrs(rawVal)
	if !ok {
		return AutocryptHeader{}, false
	}
	bin, err := base64.StdEncoding.DecodeString(stripWS(keyB64))
	if err != nil || len(bin) == 0 {
		return AutocryptHeader{}, false
	}
	ent, info, ok := parseAutocryptBinaryKey(bin, addr)
	if !ok || ent == nil {
		return AutocryptHeader{}, false
	}
	arm, err := ExportPublicArmor(ent)
	if err != nil {
		return AutocryptHeader{}, false
	}
	return AutocryptHeader{
		Addr:          addr,
		PreferEncrypt: prefer,
		KeyData:       bin,
		Armor:         arm,
		Info:          info,
	}, true
}

func parseAutocryptAttrs(rawVal string) (addr, prefer, keyB64 string, ok bool) {
	prefer = AutocryptPreferNone
	parts := strings.Split(rawVal, ";")
	seen := map[string]bool{}
	for idx, rawPart := range parts {
		part := strings.TrimSpace(rawPart)
		if part == "" {
			continue
		}
		name, val, hasEq := strings.Cut(part, "=")
		if !hasEq {
			return "", "", "", false
		}
		key := strings.ToLower(strings.TrimSpace(name))
		if seen[key] {
			return "", "", "", false
		}
		seen[key] = true
		if !applyAutocryptAttr(key, strings.TrimSpace(val), idx == len(parts)-1, &addr, &prefer, &keyB64) {
			return "", "", "", false
		}
	}
	if addr == "" || keyB64 == "" {
		return "", "", "", false
	}
	return addr, prefer, keyB64, true
}

func applyAutocryptAttr(key, val string, isLast bool, addr, prefer, keyB64 *string) bool {
	switch {
	case key == "addr":
		clean := canonicalEmail(val)
		if clean == "" {
			return false
		}
		*addr = clean
		return true
	case key == "prefer-encrypt":
		if strings.EqualFold(val, AutocryptPreferMutual) {
			*prefer = AutocryptPreferMutual
		} else {
			*prefer = AutocryptPreferNone
		}
		return true
	case key == "keydata":
		if !isLast {
			return false
		}
		*keyB64 = val
		return true
	case strings.HasPrefix(key, "_"):
		return true
	default:
		return false
	}
}

func parseAutocryptBinaryKey(bin []byte, addr string) (*openpgp.Entity, KeyInfo, bool) {
	entities, err := openpgp.ReadKeyRing(bytes.NewReader(bin))
	if err != nil || len(entities) != 1 {
		return nil, KeyInfo{}, false
	}
	ent := entities[0]
	if hasPrivateMaterial(ent) {
		return nil, KeyInfo{}, false
	}
	info := InspectEntity(ent)
	if info.Revoked || !entityMatchesAddr(info, addr) {
		return nil, KeyInfo{}, false
	}
	return ent, info, true
}

func entityMatchesAddr(info KeyInfo, addr string) bool {
	for _, em := range info.Emails {
		if strings.EqualFold(em, addr) {
			return true
		}
	}
	return false
}

// ExtractValidAutocrypt inspects top-level headers of an RFC 5322 message per
// Autocrypt Level 1.1: skips multipart/report and multi-address From messages,
// checks every Autocrypt header, and discards all if more than one is valid.
func ExtractValidAutocrypt(raw []byte, received time.Time) (fromAddr string, effectiveDate time.Time, hdr AutocryptHeader, hasHeader bool, skip bool) {
	head := headerSection(canonicalizeCRLF(raw))
	if isMultipartReport(head) {
		return "", time.Time{}, AutocryptHeader{}, false, true
	}
	froms := parseAddressListHeader(headerValue(head, "From"))
	if len(froms) != 1 {
		return "", time.Time{}, AutocryptHeader{}, false, true
	}
	fromAddr = froms[0]
	effectiveDate = parseEffectiveDate(headerValue(head, "Date"), received)
	values := allHeaderValues(head, "Autocrypt")
	var valid []AutocryptHeader
	for _, v := range values {
		h, ok := ParseAutocryptHeader("Autocrypt", v)
		if ok && strings.EqualFold(h.Addr, fromAddr) {
			valid = append(valid, h)
		}
	}
	if len(valid) != 1 {
		return fromAddr, effectiveDate, AutocryptHeader{}, false, false
	}
	return fromAddr, effectiveDate, valid[0], true, false
}

// ExtractValidAutocryptGossip extracts valid Autocrypt-Gossip headers from a
// decrypted payload whose addr matches one of the outer To, Cc, or Reply-To addresses.
func ExtractValidAutocryptGossip(outerRaw, innerRaw []byte) []AutocryptHeader {
	allowed := allowedGossipAddrs(canonicalizeCRLF(outerRaw))
	if len(allowed) == 0 {
		return nil
	}
	innerHead := headerSection(canonicalizeCRLF(innerRaw))
	var out []AutocryptHeader
	for _, v := range allHeaderValues(innerHead, "Autocrypt-Gossip") {
		h, ok := ParseAutocryptHeader("Autocrypt-Gossip", v)
		if ok && allowed[h.Addr] {
			out = append(out, h)
		}
	}
	return out
}

func allowedGossipAddrs(norm []byte) map[string]bool {
	head := headerSection(norm)
	out := map[string]bool{}
	for _, name := range []string{"To", "Cc", "Reply-To"} {
		for _, addr := range parseAddressListHeader(headerValue(head, name)) {
			out[addr] = true
		}
	}
	return out
}

// InjectHeader inserts a header line at the top of an RFC 5322 message header
// block without modifying the message body.
func InjectHeader(raw []byte, name, value string) []byte {
	line := name + ": " + value + "\r\n"
	out := make([]byte, 0, len(line)+len(raw))
	out = append(out, line...)
	return append(out, raw...)
}

// HasHeader reports whether raw carries a top-level header with name.
func HasHeader(raw []byte, name string) bool {
	head := headerSection(canonicalizeCRLF(raw))
	return len(allHeaderValues(head, name)) > 0
}

// RecommendAutocrypt computes the Autocrypt Level 1.1 compose recommendation:
// "disable", "discourage", "available", or "encrypt".
func RecommendAutocrypt(senderPrefer string, peers []AutocryptPeerInfo, explicitEncrypt, replyToEncrypted bool, now time.Time) string {
	if len(peers) == 0 {
		return "disable"
	}
	allHaveKey, allMutual, anyDiscourage := summarizeAutocryptPeers(senderPrefer, peers, now)
	if !allHaveKey {
		return "disable"
	}
	if explicitEncrypt || replyToEncrypted || allMutual {
		return "encrypt"
	}
	if anyDiscourage {
		return "discourage"
	}
	return "available"
}

func summarizeAutocryptPeers(senderPrefer string, peers []AutocryptPeerInfo, now time.Time) (allHaveKey, allMutual, anyDiscourage bool) {
	allHaveKey = true
	allMutual = strings.EqualFold(strings.TrimSpace(senderPrefer), AutocryptPreferMutual)
	for _, p := range peers {
		if !peerHasUsableKey(p) {
			return false, false, false
		}
		if !strings.EqualFold(p.PreferEncrypt, AutocryptPreferMutual) {
			allMutual = false
		}
		if isPeerDiscouraged(p, now) {
			anyDiscourage = true
		}
	}
	return allHaveKey, allMutual, anyDiscourage
}

func peerHasUsableKey(p AutocryptPeerInfo) bool {
	return p.HasDirectKey || p.HasGossipKey || p.HasFallbackKey
}

func isPeerDiscouraged(p AutocryptPeerInfo, now time.Time) bool {
	if p.HasFallbackKey || !p.HasDirectKey {
		return !p.HasDirectKey && p.HasGossipKey && p.GossipTimestamp == 0
	}
	if p.AutocryptTimestamp <= 0 || p.LastSeen <= p.AutocryptTimestamp {
		return false
	}
	diff := time.Unix(p.LastSeen, 0).Sub(time.Unix(p.AutocryptTimestamp, 0))
	if diff <= autocryptDiscourageWindow {
		return false
	}
	return !now.IsZero()
}

func headerSection(norm []byte) []byte {
	if head, _, ok := bytes.Cut(norm, []byte("\r\n\r\n")); ok {
		return head
	}
	return norm
}

func allHeaderValues(headerBlock []byte, name string) []string {
	lines := strings.Split(string(headerBlock), "\r\n")
	want := strings.ToLower(name)
	var out []string
	for i := 0; i < len(lines); i++ {
		colon := strings.IndexByte(lines[i], ':')
		if colon < 0 || strings.ToLower(strings.TrimSpace(lines[i][:colon])) != want {
			continue
		}
		val := []string{lines[i][colon+1:]}
		for i+1 < len(lines) && len(lines[i+1]) > 0 && (lines[i+1][0] == ' ' || lines[i+1][0] == '\t') {
			i++
			val = append(val, lines[i])
		}
		out = append(out, strings.TrimSpace(strings.Join(val, "\r\n")))
	}
	return out
}

func isMultipartReport(head []byte) bool {
	ct := strings.ToLower(headerValue(head, "Content-Type"))
	return strings.HasPrefix(strings.TrimSpace(ct), "multipart/report")
}

func parseAddressListHeader(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	list, err := mail.ParseAddressList(raw)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, a := range list {
		if c := canonicalEmail(a.Address); c != "" {
			out = append(out, c)
		}
	}
	return out
}

func canonicalEmail(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if p, err := mail.ParseAddress(s); err == nil && p != nil {
		s = p.Address
	}
	local, dom, ok := strings.Cut(strings.ToLower(strings.TrimSpace(s)), "@")
	if !ok || local == "" || dom == "" || strings.ContainsAny(local+dom, " \t\r\n;<>") {
		return ""
	}
	return local + "@" + dom
}

func parseEffectiveDate(raw string, received time.Time) time.Time {
	if received.IsZero() {
		received = time.Now().UTC()
	}
	if strings.TrimSpace(raw) == "" {
		return received.UTC()
	}
	dt, err := mail.ParseDate(raw)
	if err != nil || dt.After(received) {
		return received.UTC()
	}
	return dt.UTC()
}

func stripWS(s string) string {
	out := make([]byte, 0, len(s))
	for i := range len(s) {
		c := s[i]
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			out = append(out, c)
		}
	}
	return string(out)
}
