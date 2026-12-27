package smtp

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ipdefense"
	"hermex/internal/logging"
)

const (
	maxPeekHeaderBytes = 256 * 1024
	maxGreetPauseCap   = 15 * time.Second
	maxSolicitLineBuf  = 1536
)

// RRVSConfig configures RFC 7293 RRVS advertisement and unknown-timestamp handling.
type RRVSConfig struct {
	Enabled       bool
	RejectUnknown bool
}

// NoSolicitingConfig configures RFC 3865 NO-SOLICITING advertisement and enforcement.
type NoSolicitingConfig struct {
	Enabled  bool
	Keywords []string
}

// XClientConfig configures Postfix XCLIENT trusted proxies and LOGIN override permission.
type XClientConfig struct {
	TrustedCIDRs []string
	AllowLogin   bool
}

type compiledXClientConfig struct {
	nets       []*net.IPNet
	allowLogin bool
}

// GreetPauseConfig configures Sendmail-style pre-greeting early-talker rejection.
type GreetPauseConfig struct {
	Duration    time.Duration
	ExemptCIDRs []string
}

type compiledGreetPauseConfig struct {
	duration time.Duration
	exempt   []*net.IPNet
}

// RRVSChecker is optionally implemented by a Session to verify RFC 7293
// continuous mailbox ownership timestamps.
type RRVSChecker interface {
	CheckRRVS(addr string, since time.Time, noSupportAction string) error
}

// PeerObserver is optionally implemented by a Session when an authorized
// XCLIENT proxy overrides peer address, HELO, or pre-authenticated login.
type PeerObserver interface {
	SetPeer(remoteAddr, helo, login string)
}

// SetRRVSConfig updates RFC 7293 RRVS policy atomically.
func (s *Server) SetRRVSConfig(cfg RRVSConfig) {
	s.rrvsCfg.Store(&cfg)
}

func (s *Server) rrvsConfig() RRVSConfig {
	if p := s.rrvsCfg.Load(); p != nil {
		return *p
	}
	return RRVSConfig{Enabled: true, RejectUnknown: false}
}

// SetNoSolicitingConfig updates RFC 3865 NO-SOLICITING policy atomically.
func (s *Server) SetNoSolicitingConfig(cfg NoSolicitingConfig) {
	clean := make([]string, 0, len(cfg.Keywords))
	for _, kw := range cfg.Keywords {
		t := strings.TrimSpace(kw)
		if t != "" {
			clean = append(clean, t)
		}
	}
	s.noSolicitCfg.Store(&NoSolicitingConfig{Enabled: cfg.Enabled, Keywords: clean})
}

func (s *Server) noSolicitingConfig() NoSolicitingConfig {
	if p := s.noSolicitCfg.Load(); p != nil {
		return *p
	}
	return NoSolicitingConfig{}
}

// SetXClientConfig validates trusted proxy CIDRs and updates XCLIENT policy atomically.
func (s *Server) SetXClientConfig(cfg XClientConfig) error {
	nets, err := compileCIDRList("XCLIENT", cfg.TrustedCIDRs)
	if err != nil {
		return err
	}
	s.xclientCfg.Store(&compiledXClientConfig{nets: nets, allowLogin: cfg.AllowLogin})
	return nil
}

func (s *Server) xclientConfig() compiledXClientConfig {
	if p := s.xclientCfg.Load(); p != nil {
		return *p
	}
	return compiledXClientConfig{}
}

// SetGreetPauseConfig validates exempt CIDRs and updates greet_pause policy atomically.
func (s *Server) SetGreetPauseConfig(cfg GreetPauseConfig) error {
	if cfg.Duration < 0 {
		cfg.Duration = 0
	}
	if cfg.Duration > maxGreetPauseCap {
		cfg.Duration = maxGreetPauseCap
	}
	nets, err := compileCIDRList("greet_pause", cfg.ExemptCIDRs)
	if err != nil {
		return err
	}
	s.greetPauseCfg.Store(&compiledGreetPauseConfig{duration: cfg.Duration, exempt: nets})
	return nil
}

func (s *Server) greetPauseConfig() compiledGreetPauseConfig {
	if p := s.greetPauseCfg.Load(); p != nil {
		return *p
	}
	return compiledGreetPauseConfig{}
}

func compileCIDRList(label string, raw []string) ([]*net.IPNet, error) {
	nets := make([]*net.IPNet, 0, len(raw))
	for _, entry := range raw {
		c := strings.TrimSpace(entry)
		if c == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("smtp: invalid %s CIDR %q: %w", label, c, err)
		}
		nets = append(nets, ipNet)
	}
	return nets, nil
}

func (s *Server) xclientTrusted(remote string, lmtp bool) bool {
	if lmtp {
		return false
	}
	cfg := s.xclientConfig()
	return remoteMatchesNets(remote, cfg.nets)
}

func (s *Server) xclientEHLO(remote string, lmtp bool) string {
	if !s.xclientTrusted(remote, lmtp) {
		return ""
	}
	line := "XCLIENT NAME ADDR PORT PROTO HELO DESTADDR DESTPORT"
	if s.xclientConfig().allowLogin {
		line += " LOGIN"
	}
	return line
}

func formatNoSolicitingEHLO(cfg NoSolicitingConfig) string {
	if !cfg.Enabled {
		return ""
	}
	if len(cfg.Keywords) == 0 {
		return "NO-SOLICITING"
	}
	return "NO-SOLICITING " + strings.Join(cfg.Keywords, ",")
}

// checkGreetPause waits up to cfg.Duration before emitting the 220 banner on
// unauthenticated plaintext port 25 connections. Returns false when the client
// spoke prematurely or dropped the socket (connection is already closed).
func (s *Server) checkGreetPause(conn net.Conn, remote string, submission, isLMTP, isTLS bool) bool {
	if submission || isLMTP || isTLS {
		return true
	}
	cfg := s.greetPauseConfig()
	if cfg.duration <= 0 || remoteMatchesNets(remote, cfg.exempt) {
		return true
	}
	if err := conn.SetReadDeadline(time.Now().Add(cfg.duration)); err != nil {
		return true
	}
	var peek [1]byte
	n, err := conn.Read(peek[:])
	if clearErr := conn.SetReadDeadline(time.Time{}); clearErr != nil {
		s.logRefusalFailed(remote, clearErr)
	}
	return s.handleGreetPauseRead(conn, remote, n, err)
}

func (s *Server) handleGreetPauseRead(conn net.Conn, remote string, n int, err error) bool {
	if n > 0 {
		s.rejectEarlyTalker(conn, remote)
		return false
	}
	if err == nil {
		return true
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return true
	}
	if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
		s.logRefusalFailed(remote, cerr)
	}
	return false
}

func (s *Server) rejectEarlyTalker(conn net.Conn, remote string) {
	ipdefense.RecordFailure(directory.IPDefenseKindSMTPEnum, "smtp", remote, "greet_pause")
	s.Logger.Emit(logging.Event{
		Level: logging.LevelWarn, Subsystem: logging.SMTP, Name: "greet_pause.reject",
		RemoteAddr: remote,
	})
	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		s.logRefusalFailed(remote, err)
	}
	w := &ew{out: bufio.NewWriter(conn)}
	reply(w, 554, "5.7.1 pre-greeting traffic rejected")
	if w.err != nil {
		s.logRefusalFailed(remote, w.err)
	}
	if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
		s.logRefusalFailed(remote, cerr)
	}
}

// parseRRVSParam parses RFC 7293 §3.1 "RRVS=<date-time>[;C|R]" on RCPT TO.
func parseRRVSParam(arg string) (since time.Time, action string, present, ok bool) {
	_, after, found := strings.Cut(arg, ">")
	if !found {
		return time.Time{}, "", false, true
	}
	count := 0
	var raw string
	for f := range strings.FieldsSeq(after) {
		k, v, hasEq := strings.Cut(f, "=")
		if !strings.EqualFold(k, "RRVS") {
			continue
		}
		count++
		if !hasEq || v == "" {
			return time.Time{}, "", true, false
		}
		raw = v
	}
	if count == 0 {
		return time.Time{}, "", false, true
	}
	if count > 1 {
		return time.Time{}, "", true, false
	}
	ts, act, valid := parseRRVSValue(raw)
	return ts, act, true, valid
}

func parseRRVSValue(raw string) (time.Time, string, bool) {
	tsPart, act, hasSemi := strings.Cut(raw, ";")
	if hasSemi {
		act = strings.ToUpper(act)
		if act != "C" && act != "R" {
			return time.Time{}, "", false
		}
	} else {
		act = "R"
	}
	// RFC 7293 §3.1 forbids fractional seconds (time-secfrac).
	if strings.Contains(tsPart, ".") {
		return time.Time{}, "", false
	}
	ts, err := time.Parse(time.RFC3339, tsPart)
	if err != nil {
		return time.Time{}, "", false
	}
	return ts.UTC(), act, true
}

// parseSolicitParam parses RFC 3865 §2.3 "SOLICIT=<keywords>" on MAIL FROM.
func parseSolicitParam(arg string) (keywords []string, present, ok bool) {
	_, after, found := strings.Cut(arg, ">")
	if !found {
		return nil, false, true
	}
	count := 0
	var raw string
	for f := range strings.FieldsSeq(after) {
		k, v, hasEq := strings.Cut(f, "=")
		if !strings.EqualFold(k, "SOLICIT") {
			continue
		}
		count++
		if !hasEq || v == "" {
			return nil, true, false
		}
		raw = v
	}
	if count == 0 {
		return nil, false, true
	}
	if count > 1 {
		return nil, true, false
	}
	kws, valid := parseSolicitKeywordList(raw)
	return kws, true, valid
}

func parseSolicitKeywordList(raw string) ([]string, bool) {
	if len(raw) == 0 || len(raw) > directory.MaxNoSolicitingKeywordsLen {
		return nil, false
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if !directory.IsValidSolicitKeyword(p) {
			return nil, false
		}
		out = append(out, p)
	}
	return out, true
}

func matchSolicitKeywords(sent, policy []string) []string {
	if len(sent) == 0 || len(policy) == 0 {
		return nil
	}
	deny := make(map[string]struct{}, len(policy))
	for _, kw := range policy {
		deny[strings.ToLower(kw)] = struct{}{}
	}
	seen := make(map[string]struct{})
	var matched []string
	for _, kw := range sent {
		low := strings.ToLower(kw)
		if _, isDenied := deny[low]; !isDenied {
			continue
		}
		if _, dup := seen[low]; dup {
			continue
		}
		seen[low] = struct{}{}
		matched = append(matched, kw)
	}
	return matched
}

func mergeSolicitKeywords(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, src := range [][]string{a, b} {
		for _, kw := range src {
			low := strings.ToLower(kw)
			if _, dup := seen[low]; dup {
				continue
			}
			seen[low] = struct{}{}
			out = append(out, kw)
		}
	}
	return out
}

type xclientAttrs struct {
	hasName  bool
	name     string
	hasAddr  bool
	addr     string
	hasPort  bool
	port     string
	hasProto bool
	proto    string
	hasHelo  bool
	helo     string
	hasLogin bool
	login    string
	hasDestA bool
	destAddr string
	hasDestP bool
	destPort string
}

func parseXClientArgs(arg string) (xclientAttrs, error) {
	fields := strings.Fields(arg)
	if len(fields) == 0 {
		return xclientAttrs{}, errors.New("missing XCLIENT attributes")
	}
	var out xclientAttrs
	for _, f := range fields {
		k, rawVal, ok := strings.Cut(f, "=")
		if !ok || rawVal == "" {
			return xclientAttrs{}, fmt.Errorf("malformed XCLIENT attribute %q", f)
		}
		val, decOK := decodeXtext(rawVal)
		if !decOK {
			return xclientAttrs{}, fmt.Errorf("invalid xtext in XCLIENT %s", k)
		}
		if err := assignXClientAttr(&out, strings.ToUpper(k), val); err != nil {
			return xclientAttrs{}, err
		}
	}
	return out, nil
}

func assignXClientAttr(out *xclientAttrs, key, val string) error {
	switch key {
	case "NAME":
		out.hasName, out.name = true, normalizeXClientSpecial(val)
	case "ADDR":
		ip, err := parseXClientIP(val)
		if err != nil {
			return err
		}
		out.hasAddr, out.addr = true, ip
	case "PORT":
		port, err := parseXClientPort(val)
		if err != nil {
			return err
		}
		out.hasPort, out.port = true, port
	case "PROTO":
		up := strings.ToUpper(val)
		if up != "SMTP" && up != "ESMTP" {
			return errors.New("invalid XCLIENT PROTO")
		}
		out.hasProto, out.proto = true, up
	default:
		return assignXClientExtraAttr(out, key, val)
	}
	return nil
}

func assignXClientExtraAttr(out *xclientAttrs, key, val string) error {
	switch key {
	case "HELO":
		out.hasHelo, out.helo = true, normalizeXClientSpecial(val)
	case "LOGIN":
		out.hasLogin, out.login = true, normalizeXClientSpecial(val)
	case "DESTADDR":
		ip, err := parseXClientIP(val)
		if err != nil {
			return err
		}
		out.hasDestA, out.destAddr = true, ip
	case "DESTPORT":
		port, err := parseXClientPort(val)
		if err != nil {
			return err
		}
		out.hasDestP, out.destPort = true, port
	default:
		return fmt.Errorf("unknown XCLIENT attribute %q", key)
	}
	return nil
}

func normalizeXClientSpecial(val string) string {
	up := strings.ToUpper(val)
	if up == "[UNAVAILABLE]" || up == "[TEMPUNAVAIL]" {
		return ""
	}
	return val
}

func parseXClientIP(val string) (string, error) {
	if strings.EqualFold(val, "[UNAVAILABLE]") {
		return "", nil
	}
	raw := val
	if len(raw) > 5 && strings.EqualFold(raw[:5], "IPV6:") {
		raw = raw[5:]
		ip := net.ParseIP(raw)
		if ip == nil || ip.To4() != nil {
			return "", errors.New("invalid XCLIENT IPv6 address")
		}
		return ip.String(), nil
	}
	ip := net.ParseIP(raw)
	if ip == nil || ip.To4() == nil {
		return "", errors.New("invalid XCLIENT IPv4 address")
	}
	return ip.String(), nil
}

func parseXClientPort(val string) (string, error) {
	if strings.EqualFold(val, "[UNAVAILABLE]") {
		return "", nil
	}
	n, err := strconv.Atoi(val)
	if err != nil || n < 1 || n > 65535 {
		return "", errors.New("invalid XCLIENT port")
	}
	return strconv.Itoa(n), nil
}

func decodeXtext(s string) (string, bool) {
	if !validXtext(s) {
		return "", false
	}
	if !strings.ContainsRune(s, '+') {
		return s, true
	}
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '+' {
			out = append(out, s[i])
			continue
		}
		v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			return "", false
		}
		out = append(out, byte(v))
		i += 2
	}
	return string(out), true
}

// peekHeaderBlock reads message headers up to the first blank line (capped at
// maxPeekHeaderBytes) and returns both the header bytes and a replay reader
// covering the full original stream without buffering large bodies.
func peekHeaderBlock(r io.Reader) ([]byte, io.Reader, error) {
	br := bufio.NewReader(r)
	var hdr []byte
	for len(hdr) < maxPeekHeaderBytes {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			hdr = append(hdr, line...)
			trimmed := bytes.TrimRight(line, "\r\n")
			if len(trimmed) == 0 {
				return hdr, io.MultiReader(bytes.NewReader(hdr), br), nil
			}
		}
		if errors.Is(err, io.EOF) {
			return hdr, io.MultiReader(bytes.NewReader(hdr), br), nil
		}
		if err != nil {
			return nil, nil, err
		}
	}
	return hdr, io.MultiReader(bytes.NewReader(hdr), br), nil
}

type rrvsHeaderEntry struct {
	addr  string
	since time.Time
}

func extractHeaderValues(hdr []byte, targetName string) []string {
	var vals []string
	var curName, curVal string
	flush := func() {
		if strings.EqualFold(curName, targetName) && strings.TrimSpace(curVal) != "" {
			vals = append(vals, strings.TrimSpace(curVal))
		}
		curName, curVal = "", ""
	}
	for _, rawLine := range bytes.Split(hdr, []byte("\n")) {
		line := strings.TrimSuffix(string(rawLine), "\r")
		if line == "" {
			break
		}
		if (line[0] == ' ' || line[0] == '\t') && curName != "" {
			curVal += " " + strings.TrimSpace(line)
			continue
		}
		flush()
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		curName, curVal = strings.TrimSpace(name), strings.TrimSpace(val)
	}
	flush()
	return vals
}

func extractSolicitationHeader(hdr []byte) []string {
	var out []string
	for _, raw := range extractHeaderValues(hdr, "Solicitation") {
		clean := strings.ReplaceAll(raw, " ", "")
		if kws, ok := parseSolicitKeywordList(clean); ok {
			out = mergeSolicitKeywords(out, kws)
		}
	}
	return out
}

func extractRRVSHeaders(hdr []byte) []rrvsHeaderEntry {
	var out []rrvsHeaderEntry
	for _, raw := range extractHeaderValues(hdr, "Require-Recipient-Valid-Since") {
		addr, dateStr, ok := strings.Cut(raw, ";")
		if !ok {
			continue
		}
		addr = strings.ToLower(strings.TrimSpace(addr))
		if addr == "" {
			continue
		}
		ts, err := mail.ParseDate(strings.TrimSpace(dateStr))
		if err != nil {
			continue
		}
		out = append(out, rrvsHeaderEntry{addr: addr, since: ts.UTC()})
	}
	return out
}

// IsRFC2142RoleAccount reports whether addr uses a standard role local-part
// exempt from RFC 7293 RRVS ownership checks.
func IsRFC2142RoleAccount(addr string) bool {
	local, _, ok := strings.Cut(strings.ToLower(strings.TrimSpace(addr)), "@")
	if !ok {
		return false
	}
	switch local {
	case "postmaster", "abuse", "hostmaster", "webmaster", "noc", "security",
		"usenet", "news", "uucp", "ftp", "mailer-daemon":
		return true
	default:
		return false
	}
}

func (c *smtpConn) cmdXCLIENT(arg string) bool {
	if !c.srv.xclientTrusted(c.remote, c.lmtp) {
		c.reply(550, "5.7.1 XCLIENT not permitted")
		return true
	}
	if c.xclientAddrSet {
		c.reply(550, "5.7.1 XCLIENT ADDR already set")
		return true
	}
	attrs, err := parseXClientArgs(arg)
	if err != nil {
		c.reply(501, "5.5.4 "+err.Error())
		return true
	}
	if attrs.hasLogin && !c.srv.xclientConfig().allowLogin {
		c.reply(550, "5.7.1 XCLIENT LOGIN not permitted")
		return true
	}
	c.applyXClientAttrs(attrs)
	c.resetTxn()
	c.greeted = false
	c.event(logging.LevelInfo, "xclient", logging.Fields{"remote": c.remote, "helo": c.helo, "login": attrs.login})
	c.reply(220, c.srv.hostname()+" ESMTP hermEX")
	return true
}

func (c *smtpConn) applyXClientAttrs(a xclientAttrs) {
	if a.hasName {
		c.remoteName = a.name
	}
	if a.hasHelo {
		c.helo = a.helo
	}
	if a.hasProto {
		c.xclientProto = a.proto
	}
	if a.hasDestA {
		c.destAddr = a.destAddr
	}
	if a.hasDestP {
		c.destPort = a.destPort
	}
	c.applyXClientPeer(a)
}

func (c *smtpConn) applyXClientPeer(a xclientAttrs) {
	if a.hasAddr || a.hasPort {
		c.overridePeerAddr(a)
	}
	login := ""
	if a.hasLogin && c.srv.xclientConfig().allowLogin {
		login = a.login
		c.authed = login != ""
	}
	if obs, ok := c.sess.(PeerObserver); ok {
		obs.SetPeer(c.remote, c.helo, login)
	}
}

func (c *smtpConn) overridePeerAddr(a xclientAttrs) {
	host, port, err := net.SplitHostPort(c.remote)
	if err != nil {
		host, port = c.remote, "0"
	}
	if a.hasAddr && a.addr != "" {
		host = a.addr
		c.xclientAddrSet = true
	}
	if a.hasPort && a.port != "" {
		port = a.port
	}
	c.remote = net.JoinHostPort(host, port)
}

func (c *smtpConn) checkRcptExtensions(arg, addr string) bool {
	if noSol := c.srv.noSolicitingConfig(); noSol.Enabled {
		if matched := matchSolicitKeywords(c.solicitKeywords, noSol.Keywords); len(matched) > 0 {
			c.reply(550, fmt.Sprintf("5.7.1 <%s> SOLICIT=%s", addr, strings.Join(matched, ",")))
			return false
		}
	}
	rrvsTime, rrvsAct, rrvsPresent, rrvsOK := parseRRVSParam(arg)
	if !rrvsPresent {
		return true
	}
	if !rrvsOK || !c.srv.rrvsConfig().Enabled {
		c.reply(501, "5.5.4 syntax error in RRVS parameter")
		return false
	}
	if checker, ok := c.sess.(RRVSChecker); ok {
		if err := checker.CheckRRVS(addr, rrvsTime, rrvsAct); err != nil {
			replySessionErr(c.w, err, c.logInternal)
			return false
		}
	}
	if c.rrvsUsed == nil {
		c.rrvsUsed = make(map[string]struct{})
	}
	c.rrvsUsed[strings.ToLower(strings.TrimSpace(addr))] = struct{}{}
	return true
}

func (c *smtpConn) checkHeaderPolicies(hdr []byte) error {
	if hdrKws := extractSolicitationHeader(hdr); len(hdrKws) > 0 {
		c.solicitKeywords = mergeSolicitKeywords(c.solicitKeywords, hdrKws)
	}
	if noSol := c.srv.noSolicitingConfig(); noSol.Enabled {
		if matched := matchSolicitKeywords(c.solicitKeywords, noSol.Keywords); len(matched) > 0 {
			return &PermError{Code: 550, Message: "5.7.1 SOLICIT=" + strings.Join(matched, ",")}
		}
	}
	return c.checkRRVSHeaders(hdr)
}

func (c *smtpConn) checkRRVSHeaders(hdr []byte) error {
	if !c.srv.rrvsConfig().Enabled {
		return nil
	}
	checker, ok := c.sess.(RRVSChecker)
	if !ok {
		return nil
	}
	entries := extractRRVSHeaders(hdr)
	for _, entry := range entries {
		if _, usedExt := c.rrvsUsed[entry.addr]; usedExt {
			continue
		}
		if _, isRcpt := c.rcptAddrs[entry.addr]; !isRcpt {
			continue
		}
		if err := checker.CheckRRVS(entry.addr, entry.since, "R"); err != nil {
			return err
		}
	}
	return nil
}
