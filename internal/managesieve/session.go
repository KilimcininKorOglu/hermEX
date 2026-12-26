package managesieve

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/ipdefense"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/sasl"
	"hermex/internal/sieve"
)

type sessState int

const (
	stateNotAuth sessState = iota
	stateAuth
	stateLogout
)

type conn struct {
	srv   *Server
	nc    net.Conn
	br    *bufio.Reader
	bw    *bufio.Writer
	state sessState
	isTLS bool
	user  string
	st    *objectstore.Store
	werr  error
}

func (s *Server) handle(nc net.Conn) {
	if _, blocked := ipdefense.CheckBlocked("sieve", remoteAddrStr(nc)); blocked {
		s.writeBlockedAndClose(nc)
		return
	}
	c := &conn{
		srv:   s,
		nc:    nc,
		br:    bufio.NewReader(nc),
		bw:    bufio.NewWriter(nc),
		state: stateNotAuth,
	}
	if tlsConn, ok := nc.(*tls.Conn); ok && tlsConn != nil {
		c.isTLS = true
	}
	defer c.cleanup()

	c.event(logging.LevelInfo, "conn.accept", logging.Fields{"tls": c.isTLS})
	c.writeCapabilities(true)
	c.flush()

	for c.state != stateLogout && c.werr == nil {
		if !c.stepCommand() {
			return
		}
	}
}

func (c *conn) stepCommand() bool {
	settings := c.srv.liveSettings()
	maxLit := settings.MaxScriptBytes + 8192
	lineMax := c.srv.MaxLineBytes
	if (c.isTLS || c.srv.AllowInsecureAuth) && directory.OAuthAvailable(c.srv.Auth) && lineMax < sasl.MaxSASLLineBytes {
		lineMax = sasl.MaxSASLLineBytes
	}
	cmd, err := readCommand(c.br, lineMax, maxLit)
	if errors.Is(err, errLineTooLong) {
		c.fail("COMMAND-TOO-LONG", "Command line too long")
		return true
	}
	if errors.Is(err, errLiteralTooBig) {
		writeStatus(c.bw, &c.werr, "BYE", "QUOTA/MAXSIZE", "Script exceeds server maximum size")
		c.flush()
		return false
	}
	if err != nil {
		if errors.Is(err, errSyntax) || errors.Is(err, errUnexpectedCRLF) {
			c.fail("", "Syntax error")
			return true
		}
		return false
	}
	c.dispatch(cmd)
	c.flush()
	return true
}

func (c *conn) cleanup() {
	if c.st != nil {
		if err := c.st.Close(); err != nil {
			c.event(logging.LevelWarn, "store.close.fail", logging.Fields{"error": err.Error()})
		}
	}
	if err := c.nc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		c.event(logging.LevelWarn, "conn.close.fail", logging.Fields{"error": err.Error()})
	}
}

func (c *conn) flush() {
	if c.werr != nil {
		return
	}
	if err := c.bw.Flush(); err != nil {
		c.werr = err
	}
}

func (c *conn) ok(code, msg string) { writeStatus(c.bw, &c.werr, "OK", code, msg) }
func (c *conn) fail(code, msg string) {
	writeStatus(c.bw, &c.werr, "NO", code, msg)
}

func (c *conn) writeCapabilities(withOK bool) {
	settings := c.srv.liveSettings()
	writeCapLine(c.bw, &c.werr, "IMPLEMENTATION", "hermEX ManageSieve")
	writeCapLine(c.bw, &c.werr, "SIEVE", strings.Join(sieve.Capabilities, " "))
	writeCapLine(c.bw, &c.werr, "EXTLISTS", "urn tag")
	if c.isTLS || c.srv.AllowInsecureAuth {
		mechs := "PLAIN LOGIN"
		if directory.OAuthAvailable(c.srv.Auth) {
			mechs = "PLAIN LOGIN OAUTHBEARER XOAUTH2"
		}
		writeCapLine(c.bw, &c.werr, "SASL", mechs)
	}
	if !c.isTLS && c.srv.TLSConfig != nil {
		writeCapLine(c.bw, &c.werr, "STARTTLS")
	}
	writeCapLine(c.bw, &c.werr, "MAXREDIRECTS", strconv.Itoa(settings.MaxRedirects))
	writeCapLine(c.bw, &c.werr, "UNAUTHENTICATE")
	writeCapLine(c.bw, &c.werr, "VERSION", "1.0")
	if withOK {
		c.ok("", "hermEX ManageSieve ready")
	}
}

func (c *conn) cmdStartTLS(args []string) {
	if len(args) != 0 {
		c.fail("", "STARTTLS takes no arguments")
		return
	}
	if c.state != stateNotAuth || c.isTLS || c.srv.TLSConfig == nil {
		c.fail("", "STARTTLS not permitted in current state")
		return
	}
	if c.br.Buffered() > 0 {
		// Pipelined bytes behind STARTTLS indicate injection; terminate silently.
		c.event(logging.LevelWarn, "starttls.injection", nil)
		c.state = stateLogout
		return
	}
	c.ok("", "Begin TLS negotiation now")
	c.flush()
	if c.werr != nil {
		return
	}
	tc := tls.Server(c.nc, c.srv.TLSConfig)
	if err := tc.Handshake(); err != nil {
		observability.RecordTLSHandshake(directory.TLSObservatoryDelta{
			Direction: "client", Protocol: "sieve", Outcome: "failure",
		})
		c.state = stateLogout
		return
	}
	cs := tc.ConnectionState()
	observability.RecordTLSHandshake(directory.TLSObservatoryDelta{
		Direction:  "client",
		Protocol:   "sieve",
		TLSVersion: observability.FormatTLSVersion(cs.Version),
		TLSCurve:   observability.FormatTLSCurve(cs.CurveID),
		Outcome:    "success",
	})
	c.nc = tc
	c.br = bufio.NewReader(tc)
	c.bw = bufio.NewWriter(tc)
	c.isTLS = true
	c.writeCapabilities(true)
}

func (c *conn) cmdAuthenticate(args []string) {
	if c.state != stateNotAuth {
		c.fail("", "Already authenticated")
		return
	}
	if !c.isTLS && !c.srv.AllowInsecureAuth {
		c.fail("ENCRYPT-NEEDED", "TLS encryption required before authentication")
		return
	}
	if len(args) < 1 || len(args) > 2 {
		c.fail("", "AUTHENTICATE expects mechanism [initial-response]")
		return
	}
	c.dispatchAuthenticateMech(strings.ToUpper(args[0]), args[1:])
}

func (c *conn) dispatchAuthenticateMech(mech string, rest []string) {
	switch mech {
	case "PLAIN":
		c.authPlain(rest)
	case "LOGIN":
		c.authLogin(rest)
	case "OAUTHBEARER":
		c.authOAuth(rest, false)
	case "XOAUTH2":
		c.authOAuth(rest, true)
	case cluster.ProxySASLMech:
		c.authProxy(rest)
	default:
		c.fail("", "Unsupported SASL mechanism")
	}
}

func (c *conn) authPlain(rest []string) {
	var enc string
	if len(rest) == 1 {
		enc = rest[0]
	} else {
		writeStatusLineChallenge(c.bw, &c.werr, "")
		c.flush()
		val, ok := c.readSASLReply()
		if !ok {
			c.fail("", "Authentication cancelled")
			return
		}
		enc = val
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		c.fail("", "Malformed SASL payload")
		return
	}
	user, pass, ok := sasl.ParsePlain(string(raw))
	if !ok {
		c.fail("", "Malformed SASL PLAIN credentials")
		return
	}
	c.finishLogin(user, pass)
}

func (c *conn) authLogin(rest []string) {
	if len(rest) > 0 {
		c.fail("", "LOGIN does not accept an initial response")
		return
	}
	writeStatusLineChallenge(c.bw, &c.werr, "Username:")
	c.flush()
	u64, ok := c.readSASLReply()
	if !ok {
		c.fail("", "Authentication cancelled")
		return
	}
	writeStatusLineChallenge(c.bw, &c.werr, "Password:")
	c.flush()
	p64, ok := c.readSASLReply()
	if !ok {
		c.fail("", "Authentication cancelled")
		return
	}
	ub, err1 := base64.StdEncoding.DecodeString(u64)
	pb, err2 := base64.StdEncoding.DecodeString(p64)
	if err1 != nil || err2 != nil {
		c.fail("", "Malformed base64 response")
		return
	}
	c.finishLogin(string(ub), string(pb))
}

func (c *conn) authOAuth(rest []string, isXOAUTH2 bool) {
	if !directory.OAuthAvailable(c.srv.Auth) {
		c.fail("", "Unsupported SASL mechanism")
		return
	}
	enc, ok := c.readOAuthSASLToken(rest)
	if !ok {
		c.fail("", "Authentication cancelled")
		return
	}
	raw, okDec := sasl.DecodeBase64Response(enc)
	if !okDec {
		c.fail("", "Malformed SASL payload")
		return
	}
	creds, okParse := parseSieveOAuthPayload(raw, isXOAUTH2)
	if !okParse {
		c.failSieveOAuth(isXOAUTH2)
		return
	}
	c.completeSieveOAuth(creds, isXOAUTH2)
}

func (c *conn) readOAuthSASLToken(rest []string) (string, bool) {
	if len(rest) == 1 {
		return rest[0], true
	}
	writeStatusLineChallenge(c.bw, &c.werr, "")
	c.flush()
	s, err := readStringLine(c.br, max(c.srv.MaxLineBytes, sasl.MaxSASLLineBytes), sasl.MaxSASLLineBytes)
	if err != nil || s == "*" {
		return "", false
	}
	return s, true
}

func parseSieveOAuthPayload(raw string, isXOAUTH2 bool) (sasl.OAuthCredentials, bool) {
	if isXOAUTH2 {
		return sasl.ParseXOAUTH2(raw)
	}
	return sasl.ParseOAUTHBEARER(raw)
}

func (c *conn) completeSieveOAuth(creds sasl.OAuthCredentials, isXOAUTH2 bool) {
	if !c.checkAuthAllowed(creds.User) {
		return
	}
	mbox, canon, ok := directory.AuthenticateClientBearerContext(context.Background(), c.srv.Auth, creds.User, "sieve", creds.Token, "sieve", remoteAddrStr(c.nc))
	if !ok {
		directory.RecordProtocolLogin(c.srv.Auth, directory.LoginEventInput{Email: creds.User, Protocol: "sieve", AuthMethod: "oauth2", Outcome: directory.LoginOutcomeFailure, ClientIP: remoteAddrStr(c.nc)})
		c.recordAuthFailure(creds.User)
		c.failSieveOAuth(isXOAUTH2)
		return
	}
	directory.RecordProtocolLogin(c.srv.Auth, directory.LoginEventInput{Email: canon, Protocol: "sieve", AuthMethod: "oauth2", Outcome: directory.LoginOutcomeSuccess, ClientIP: remoteAddrStr(c.nc)})
	privs, found := c.srv.Auth.Privileges(canon)
	if !found || !privs.Sieve {
		c.fail("", "Sieve service disabled for user")
		return
	}
	if c.rejectIfMoving(canon) {
		return
	}
	if proxied := c.maybeProxySieve(canon); proxied {
		return
	}
	c.openLocalSieveStore(canon, mbox, "auth.oauth.ok", nil)
}

func (c *conn) readSASLReply() (string, bool) {
	s, err := readStringLine(c.br, c.srv.MaxLineBytes, 4096)
	if err != nil || s == "*" {
		return "", false
	}
	return s, true
}

func (c *conn) failSieveOAuth(isXOAUTH2 bool) {
	scope := "openid email offline_access sieve"
	var b64 string
	var ok bool
	if isXOAUTH2 {
		b64, ok = sasl.FormatXOAUTH2Error("401", scope)
	} else {
		oidc := ""
		if h := strings.TrimSpace(c.srv.Hostname); h != "" {
			oidc = "https://" + h + "/.well-known/openid-configuration"
		}
		b64, ok = sasl.FormatOAUTHBEARERError("invalid_token", scope, oidc)
	}
	if ok && b64 != "" {
		writeMS(c.bw, &c.werr, quoteMS(b64)+"\r\n")
		c.flush()
		if _, rOK := c.readSASLReply(); !rOK {
			c.fail("", "Authentication cancelled")
			return
		}
	}
	c.fail("", "Invalid credentials")
}

func writeStatusLineChallenge(bw *bufio.Writer, werr *error, prompt string) {
	enc := base64.StdEncoding.EncodeToString([]byte(prompt))
	writeMS(bw, werr, quoteMS(enc)+"\r\n")
}

func (c *conn) finishLogin(user, pass string) {
	if !c.checkAuthAllowed(user) {
		return
	}
	mbox, ok := directory.AuthenticateClientContext(c.srv.Auth, user, pass, "sieve", remoteAddrStr(c.nc))
	if !ok {
		directory.RecordProtocolLogin(c.srv.Auth, directory.LoginEventInput{Email: user, Protocol: "sieve", AuthMethod: "password", Outcome: directory.LoginOutcomeFailure, ClientIP: remoteAddrStr(c.nc)})
		c.recordAuthFailure(user)
		c.fail("", "Invalid credentials")
		return
	}
	directory.RecordProtocolLogin(c.srv.Auth, directory.LoginEventInput{Email: user, Protocol: "sieve", AuthMethod: "password", Outcome: directory.LoginOutcomeSuccess, ClientIP: remoteAddrStr(c.nc)})
	privs, found := c.srv.Auth.Privileges(user)
	if !found || !privs.Sieve {
		c.fail("", "Sieve service disabled for user")
		return
	}
	if c.rejectIfMoving(user) {
		return
	}
	if proxied := c.maybeProxySieve(user); proxied {
		return
	}
	c.openLocalSieveStore(user, mbox, "auth.ok", nil)
}

func (c *conn) openLocalSieveStore(user, mbox, eventName string, fields logging.Fields) {
	st, err := objectstore.OpenExisting(mbox)
	if err != nil {
		c.event(logging.LevelError, "store.open.fail", logging.Fields{"error": err.Error()})
		c.fail("TRYLATER", "Mailbox unavailable")
		return
	}
	c.recordAuthSuccess(user)
	c.user = user
	c.st = st
	c.state = stateAuth
	c.event(logging.LevelInfo, eventName, fields)
	c.ok("", "Logged in")
}

func (c *conn) checkAuthAllowed(user string) bool {
	if c.srv.Limiter == nil {
		return true
	}
	if !c.srv.Limiter.Allowed(remoteAddrStr(c.nc), user) {
		c.fail("TRYLATER", "Too many authentication failures; try again later")
		return false
	}
	return true
}

func (s *Server) writeBlockedAndClose(nc net.Conn) {
	if err := nc.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		s.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Sieve, Name: "conn.block_fail", RemoteAddr: remoteAddrStr(nc), Err: err.Error()})
	}
	if _, err := nc.Write([]byte("BYE \"Access temporarily blocked\"\r\n")); err != nil {
		s.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Sieve, Name: "conn.block_fail", RemoteAddr: remoteAddrStr(nc), Err: err.Error()})
	}
	if err := nc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		s.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Sieve, Name: "conn.block_fail", RemoteAddr: remoteAddrStr(nc), Err: err.Error()})
	}
}

func (c *conn) recordAuthFailure(user string) {
	addr := remoteAddrStr(c.nc)
	if c.srv.Limiter != nil {
		c.srv.Limiter.Fail(addr, user)
	} else {
		ipdefense.RecordFailure(directory.IPDefenseKindAuthFail, "sieve", addr, user)
	}
	ipdefense.Tarpit("sieve", directory.IPDefenseKindAuthFail, addr)
}

func (c *conn) recordAuthSuccess(user string) {
	if c.srv.Limiter != nil {
		c.srv.Limiter.Succeed(remoteAddrStr(c.nc), user)
	}
}

func remoteAddrStr(nc net.Conn) string {
	if nc == nil || nc.RemoteAddr() == nil {
		return ""
	}
	return nc.RemoteAddr().String()
}

func (c *conn) event(level logging.Level, name string, fields logging.Fields) {
	c.srv.Logger.Emit(logging.Event{
		Level:      level,
		Subsystem:  logging.Sieve,
		Name:       name,
		User:       c.user,
		RemoteAddr: remoteAddrStr(c.nc),
		Fields:     fields,
	})
}

func (c *conn) cmdUnauthenticate(args []string) {
	if len(args) != 0 {
		c.fail("", "UNAUTHENTICATE takes no arguments")
		return
	}
	if c.state != stateAuth {
		c.fail("", "Not authenticated")
		return
	}
	if c.st != nil {
		if err := c.st.Close(); err != nil {
			c.event(logging.LevelWarn, "store.close.fail", logging.Fields{"error": err.Error()})
		}
		c.st = nil
	}
	c.user = ""
	c.state = stateNotAuth
	c.ok("", fmt.Sprintf("Session reset for %s", c.srv.Hostname))
}
