// Package migrateops implements bulk IMAP migration, RFC 4180 CSV bulk
// user/alias provisioning, and background migration worker management.
package migrateops

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"hermex/internal/ssrfguard"
)

const (
	imapDialTimeout = 20 * time.Second
	imapOpTimeout   = 60 * time.Second
	maxIMAPLine     = 256 << 10
	maxIMAPLiteral  = 64 << 20
)

type imapFolderInfo struct {
	RawName    string
	Delim      string
	Attrs      []string
	NoSelect   bool
	SpecialUse string
}

type imapMsgMeta struct {
	UID          uint32
	Flags        []string
	InternalDate time.Time
	MessageID    string
	Subject      string
	From         string
	DateHeader   string
	Size         int64
}

type imapClient struct {
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
	tagN int
	host string
	port int
	tls  bool
}

func dialIMAP(ctx context.Context, host string, port int, tlsMode string, verifyTLS, allowInternal bool) (*imapClient, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := ssrfguard.GuardedDial(allowInternal)
	dialCtx, cancel := context.WithTimeout(ctx, imapDialTimeout)
	defer cancel()
	conn, err := dialer(dialCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("imap dial: %w", err)
	}
	mode := strings.ToLower(strings.TrimSpace(tlsMode))
	isTLS := mode == "imaps" || mode == "ssl" || mode == "tls"
	if isTLS {
		tlsCfg := makeIMAPTLSConfig(host, verifyTLS)
		tc := tls.Client(conn, tlsCfg)
		if err := tc.HandshakeContext(dialCtx); err != nil {
			return nil, errors.Join(fmt.Errorf("imap tls handshake: %w", err), conn.Close())
		}
		conn = tc
	}
	c := &imapClient{
		conn: conn,
		r:    bufio.NewReaderSize(conn, 32<<10),
		w:    bufio.NewWriterSize(conn, 8<<10),
		host: host,
		port: port,
		tls:  isTLS,
	}
	if err := c.expectGreeting(); err != nil {
		return nil, errors.Join(err, c.close())
	}
	if mode == "starttls" {
		if err := c.upgradeSTARTTLS(ctx, verifyTLS); err != nil {
			return nil, errors.Join(err, c.close())
		}
	}
	return c, nil
}

func makeIMAPTLSConfig(host string, verifyTLS bool) *tls.Config {
	return &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: !verifyTLS, // #nosec G402 -- operator-selected source TLS toggle
		MinVersion:         tls.VersionTLS12,
	}
}

func (c *imapClient) close() error {
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}

func (c *imapClient) expectGreeting() error {
	if err := c.setDeadline(); err != nil {
		return err
	}
	line, err := c.readLine()
	if err != nil {
		return fmt.Errorf("imap greeting: %w", err)
	}
	if !strings.HasPrefix(line, "* OK") && !strings.HasPrefix(line, "* PREAUTH") {
		return fmt.Errorf("imap unexpected greeting: %s", line)
	}
	return nil
}

func (c *imapClient) setDeadline() error {
	return c.conn.SetDeadline(time.Now().Add(imapOpTimeout))
}

func (c *imapClient) readLine() (string, error) {
	var out []byte
	for {
		frag, isPrefix, err := c.r.ReadLine()
		if err != nil {
			return "", err
		}
		out = append(out, frag...)
		if len(out) > maxIMAPLine {
			return "", fmt.Errorf("imap line exceeds %d bytes", maxIMAPLine)
		}
		if !isPrefix {
			return string(out), nil
		}
	}
}

func (c *imapClient) upgradeSTARTTLS(ctx context.Context, verifyTLS bool) error {
	if _, err := c.roundTrip("STARTTLS"); err != nil {
		return fmt.Errorf("imap STARTTLS: %w", err)
	}
	tlsCtx, cancel := context.WithTimeout(ctx, imapDialTimeout)
	defer cancel()
	tc := tls.Client(c.conn, makeIMAPTLSConfig(c.host, verifyTLS))
	if err := tc.HandshakeContext(tlsCtx); err != nil {
		return fmt.Errorf("imap STARTTLS handshake: %w", err)
	}
	c.conn = tc
	c.r = bufio.NewReaderSize(tc, 32<<10)
	c.w = bufio.NewWriterSize(tc, 8<<10)
	c.tls = true
	return nil
}

func (c *imapClient) nextTag() string {
	c.tagN++
	return fmt.Sprintf("H%04d", c.tagN)
}

func (c *imapClient) roundTrip(cmd string) ([]string, error) {
	if err := c.setDeadline(); err != nil {
		return nil, err
	}
	tag := c.nextTag()
	if _, err := c.w.WriteString(tag + " " + cmd + "\r\n"); err != nil {
		return nil, err
	}
	if err := c.w.Flush(); err != nil {
		return nil, err
	}
	return c.readUntilTagged(tag)
}

func (c *imapClient) readUntilTagged(tag string) ([]string, error) {
	var untagged []string
	prefix := tag + " "
	for {
		line, err := c.readLine()
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(line, prefix) {
			rest := strings.TrimSpace(line[len(prefix):])
			if strings.HasPrefix(strings.ToUpper(rest), "OK") {
				return untagged, nil
			}
			return nil, fmt.Errorf("imap command %s failed: %s", tag, rest)
		}
		if litLen, hasLit := parseTrailingLiteralSize(line); hasLit {
			lit, litErr := c.readLiteral(litLen)
			if litErr != nil {
				return nil, litErr
			}
			untagged = append(untagged, line+"\r\n"+string(lit))
			// Drain trailing line portion up to CRLF (e.g. closing ')').
			if _, tailErr := c.readLine(); tailErr != nil {
				return nil, tailErr
			}
			continue
		}
		untagged = append(untagged, line)
	}
}

func parseTrailingLiteralSize(line string) (int, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasSuffix(trimmed, "}") {
		return 0, false
	}
	openIdx := strings.LastIndexByte(trimmed, '{')
	if openIdx < 0 {
		return 0, false
	}
	inner := strings.TrimSuffix(trimmed[openIdx+1:len(trimmed)-1], "+")
	n, err := strconv.Atoi(inner)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func (c *imapClient) readLiteral(n int) ([]byte, error) {
	if n > maxIMAPLiteral {
		return nil, fmt.Errorf("imap literal %d exceeds limit %d", n, maxIMAPLiteral)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func imapQuote(s string) string {
	esc := strings.ReplaceAll(s, `\`, `\\`)
	esc = strings.ReplaceAll(esc, `"`, `\"`)
	return `"` + esc + `"`
}

func (c *imapClient) login(user, pass string) error {
	if _, err := c.roundTrip("LOGIN " + imapQuote(user) + " " + imapQuote(pass)); err != nil {
		return fmt.Errorf("imap login: %w", err)
	}
	return nil
}

func (c *imapClient) capability() (map[string]bool, error) {
	lines, err := c.roundTrip("CAPABILITY")
	if err != nil {
		return nil, err
	}
	caps := map[string]bool{}
	for _, line := range lines {
		upper := strings.ToUpper(line)
		if !strings.HasPrefix(upper, "* CAPABILITY ") {
			continue
		}
		for tok := range strings.FieldsSeq(upper[13:]) {
			caps[tok] = true
		}
	}
	return caps, nil
}

func (c *imapClient) authenticateXOAUTH2(user, accessToken string) error {
	if !c.tls {
		return errors.New("imap: XOAUTH2 requires TLS (ssl or starttls)")
	}
	if strings.TrimSpace(user) == "" || strings.TrimSpace(accessToken) == "" {
		return errors.New("imap: user and access token are required for XOAUTH2")
	}
	raw := "user=" + strings.TrimSpace(user) + "\x01auth=Bearer " + strings.TrimSpace(accessToken) + "\x01\x01"
	b64 := base64.StdEncoding.EncodeToString([]byte(raw))
	return c.saslAuthenticate("XOAUTH2", b64, "")
}

func (c *imapClient) authenticateOAuthBearer(user, accessToken string) error {
	if !c.tls {
		return errors.New("imap: OAUTHBEARER requires TLS (ssl or starttls)")
	}
	if strings.TrimSpace(user) == "" || strings.TrimSpace(accessToken) == "" {
		return errors.New("imap: user and access token are required for OAUTHBEARER")
	}
	raw := fmt.Sprintf("n,a=%s,\x01host=%s\x01port=%d\x01auth=Bearer %s\x01\x01",
		strings.TrimSpace(user), c.host, c.port, strings.TrimSpace(accessToken))
	b64 := base64.StdEncoding.EncodeToString([]byte(raw))
	return c.saslAuthenticate("OAUTHBEARER", b64, "AQ==")
}

func (c *imapClient) saslAuthenticate(mech, initRespB64, errAck string) error {
	if err := c.setDeadline(); err != nil {
		return err
	}
	tag := c.nextTag()
	if err := c.writeRawLine(tag + " AUTHENTICATE " + mech + " " + initRespB64); err != nil {
		return err
	}
	return c.finishSASLChallenge(tag, mech, errAck)
}

func (c *imapClient) writeRawLine(line string) error {
	if _, err := c.w.WriteString(line + "\r\n"); err != nil {
		return err
	}
	return c.w.Flush()
}

func (c *imapClient) finishSASLChallenge(tag, mech, errAck string) error {
	prefix := tag + " "
	var challengeMsg string
	for {
		line, err := c.readLine()
		if err != nil {
			return err
		}
		if after, ok := strings.CutPrefix(line, "+"); ok {
			challengeMsg = strings.TrimSpace(after)
			if err := c.writeRawLine(errAck); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(line, prefix) {
			rest := strings.TrimSpace(line[len(prefix):])
			if strings.HasPrefix(strings.ToUpper(rest), "OK") {
				return nil
			}
			return formatSASLFailure(mech, rest, challengeMsg)
		}
	}
}

func formatSASLFailure(mech, rest, challengeB64 string) error {
	if challengeB64 != "" {
		if decoded, err := base64.StdEncoding.DecodeString(challengeB64); err == nil && len(decoded) > 0 {
			return fmt.Errorf("imap %s failed: %s (%s)", mech, rest, strings.TrimSpace(string(decoded)))
		}
	}
	return fmt.Errorf("imap %s failed: %s", mech, rest)
}

func (c *imapClient) listFolders() ([]imapFolderInfo, error) {
	lines, err := c.roundTrip(`LIST "" "*"`)
	if err != nil {
		return nil, err
	}
	var out []imapFolderInfo
	for _, line := range lines {
		if info, ok := parseListLine(line); ok {
			out = append(out, info)
		}
	}
	return out, nil
}

func parseListLine(line string) (imapFolderInfo, bool) {
	upper := strings.ToUpper(line)
	if !strings.HasPrefix(upper, "* LIST (") {
		return imapFolderInfo{}, false
	}
	endAttrs := strings.IndexByte(line, ')')
	if endAttrs < 0 {
		return imapFolderInfo{}, false
	}
	rawAttrs := strings.Fields(line[8:endAttrs])
	rest := strings.TrimSpace(line[endAttrs+1:])
	delim, name, ok := parseDelimAndMailbox(rest)
	if !ok {
		return imapFolderInfo{}, false
	}
	info := imapFolderInfo{RawName: name, Delim: delim, Attrs: rawAttrs}
	for _, a := range rawAttrs {
		if strings.EqualFold(a, `\Noselect`) {
			info.NoSelect = true
		}
		if isSpecialUseAttr(a) {
			info.SpecialUse = a
		}
	}
	return info, true
}

func isSpecialUseAttr(a string) bool {
	switch strings.ToLower(a) {
	case `\sent`, `\trash`, `\drafts`, `\junk`, `\archive`:
		return true
	}
	return false
}

func parseDelimAndMailbox(rest string) (delim, name string, ok bool) {
	if strings.HasPrefix(rest, "NIL ") {
		delim = "/"
		rest = strings.TrimSpace(rest[4:])
	} else if strings.HasPrefix(rest, `"`) {
		endD := strings.IndexByte(rest[1:], '"')
		if endD < 0 {
			return "", "", false
		}
		delim = rest[1 : 1+endD]
		rest = strings.TrimSpace(rest[2+endD:])
	} else {
		return "", "", false
	}
	name = strings.Trim(rest, `"`)
	return delim, name, name != ""
}

func (c *imapClient) examineAndSearchAfter(rawName string, lastUID, prevValidity uint32) ([]uint32, uint32, error) {
	lines, err := c.roundTrip("EXAMINE " + imapQuote(rawName))
	if err != nil {
		return nil, 0, err
	}
	curValidity := parseUIDValidity(lines)
	query := "UID SEARCH ALL"
	if prevValidity > 0 && curValidity == prevValidity && lastUID > 0 {
		query = fmt.Sprintf("UID SEARCH UID %d:*", lastUID+1)
	}
	sLines, err := c.roundTrip(query)
	if err != nil {
		return nil, 0, err
	}
	uids := parseSearchUIDs(sLines)
	if prevValidity > 0 && curValidity == prevValidity && lastUID > 0 {
		uids = filterUIDsStrictlyAbove(uids, lastUID)
	}
	return uids, curValidity, nil
}

func parseUIDValidity(lines []string) uint32 {
	for _, line := range lines {
		upper := strings.ToUpper(line)
		_, after, ok := strings.Cut(upper, "[UIDVALIDITY ")
		if !ok {
			continue
		}
		rest := after
		end := strings.IndexByte(rest, ']')
		if end <= 0 {
			continue
		}
		if v, err := strconv.ParseUint(strings.TrimSpace(rest[:end]), 10, 32); err == nil {
			return uint32(v)
		}
	}
	return 0
}

func filterUIDsStrictlyAbove(uids []uint32, minExclusive uint32) []uint32 {
	var out []uint32
	for _, u := range uids {
		if u > minExclusive {
			out = append(out, u)
		}
	}
	return out
}

func parseSearchUIDs(lines []string) []uint32 {
	var uids []uint32
	for _, line := range lines {
		if !strings.HasPrefix(strings.ToUpper(line), "* SEARCH") {
			continue
		}
		for tok := range strings.FieldsSeq(line[8:]) {
			if u, err := strconv.ParseUint(tok, 10, 32); err == nil {
				uids = append(uids, uint32(u))
			}
		}
	}
	return uids
}

func (c *imapClient) fetchBatchMeta(uids []uint32) ([]imapMsgMeta, error) {
	setStr := formatUIDSet(uids)
	lines, err := c.roundTrip("UID FETCH " + setStr + " (FLAGS INTERNALDATE BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])")
	if err != nil {
		return nil, err
	}
	out := make([]imapMsgMeta, 0, len(lines))
	for _, line := range lines {
		if meta, ok := parseFetchMetaBlock(line); ok {
			out = append(out, meta)
		}
	}
	return out, nil
}

func (c *imapClient) fetchBatchParityMeta(uids []uint32) ([]imapMsgMeta, error) {
	setStr := formatUIDSet(uids)
	lines, err := c.roundTrip("UID FETCH " + setStr + " (RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER.FIELDS (MESSAGE-ID SUBJECT FROM DATE)])")
	if err != nil {
		return nil, err
	}
	out := make([]imapMsgMeta, 0, len(lines))
	for _, line := range lines {
		if meta, ok := parseFetchMetaBlock(line); ok {
			out = append(out, meta)
		}
	}
	return out, nil
}

func formatUIDSet(uids []uint32) string {
	parts := make([]string, len(uids))
	for i, u := range uids {
		parts[i] = strconv.FormatUint(uint64(u), 10)
	}
	return strings.Join(parts, ",")
}

func parseFetchMetaBlock(block string) (imapMsgMeta, bool) {
	hdr, body, hasBody := strings.Cut(block, "\r\n")
	if !hasBody {
		body = ""
	}
	if !strings.Contains(strings.ToUpper(hdr), "FETCH (") {
		return imapMsgMeta{}, false
	}
	uid, ok := extractFetchUID(hdr)
	if !ok {
		return imapMsgMeta{}, false
	}
	return imapMsgMeta{
		UID:          uid,
		Flags:        extractFetchFlags(hdr),
		InternalDate: extractFetchDate(hdr),
		MessageID:    extractHeaderField(body, "Message-ID"),
		Subject:      extractHeaderField(body, "Subject"),
		From:         extractHeaderField(body, "From"),
		DateHeader:   extractHeaderField(body, "Date"),
		Size:         extractFetchSize(hdr),
	}, true
}

func extractFetchSize(hdr string) int64 {
	upper := strings.ToUpper(hdr)
	idx := strings.Index(upper, "RFC822.SIZE ")
	if idx < 0 {
		return 0
	}
	fields := strings.Fields(hdr[idx+12:])
	if len(fields) == 0 {
		return 0
	}
	sz, err := strconv.ParseInt(strings.TrimRight(fields[0], ")"), 10, 64)
	if err != nil || sz < 0 {
		return 0
	}
	return sz
}

func extractFetchUID(hdr string) (uint32, bool) {
	upper := strings.ToUpper(hdr)
	idx := strings.Index(upper, "UID ")
	if idx < 0 {
		return 0, false
	}
	fields := strings.Fields(hdr[idx+4:])
	if len(fields) == 0 {
		return 0, false
	}
	u, err := strconv.ParseUint(strings.TrimRight(fields[0], ")"), 10, 32)
	return uint32(u), err == nil
}

func extractFetchFlags(hdr string) []string {
	upper := strings.ToUpper(hdr)
	idx := strings.Index(upper, "FLAGS (")
	if idx < 0 {
		return nil
	}
	rest := hdr[idx+7:]
	before, _, ok := strings.Cut(rest, ")")
	if !ok {
		return nil
	}
	return strings.Fields(before)
}

func extractFetchDate(hdr string) time.Time {
	upper := strings.ToUpper(hdr)
	idx := strings.Index(upper, `INTERNALDATE "`)
	if idx < 0 {
		return time.Time{}
	}
	rest := hdr[idx+14:]
	before, _, ok := strings.Cut(rest, "\"")
	if !ok {
		return time.Time{}
	}
	t, err := time.Parse("02-Jan-2006 15:04:05 -0700", before)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func extractHeaderField(hdrBody, name string) string {
	for line := range strings.SplitSeq(strings.ReplaceAll(hdrBody, "\r\n", "\n"), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (c *imapClient) fetchBatchBodies(uids []uint32) (map[uint32][]byte, error) {
	setStr := formatUIDSet(uids)
	lines, err := c.roundTrip("UID FETCH " + setStr + " (BODY.PEEK[])")
	if err != nil {
		return nil, err
	}
	out := map[uint32][]byte{}
	for _, block := range lines {
		hdr, raw, hasLit := strings.Cut(block, "\r\n")
		if !hasLit {
			continue
		}
		if uid, ok := extractFetchUID(hdr); ok {
			out[uid] = []byte(raw)
		}
	}
	return out, nil
}

func (c *imapClient) logout() {
	_, err := c.roundTrip("LOGOUT")
	if err != nil {
		return
	}
}

// decodeModifiedUTF7 decodes RFC 3501 Section 5.1.3 modified UTF-7 mailbox names.
func decodeModifiedUTF7(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '&' {
			out = append(out, s[i])
			continue
		}
		end := strings.IndexByte(s[i+1:], '-')
		if end < 0 {
			out = append(out, s[i:]...)
			break
		}
		if end == 0 {
			out = append(out, '&')
			i++
			continue
		}
		chunk := s[i+1 : i+1+end]
		out = append(out, decodeUTF7Chunk(chunk)...)
		i += end + 1
	}
	return string(out)
}

func decodeUTF7Chunk(chunk string) string {
	b64 := strings.ReplaceAll(chunk, ",", "/")
	for len(b64)%4 != 0 {
		b64 += "="
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw)%2 != 0 {
		return "&" + chunk + "-"
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = (uint16(raw[i*2]) << 8) | uint16(raw[i*2+1])
	}
	return string(utf16.Decode(u16))
}
