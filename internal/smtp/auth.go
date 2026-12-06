package smtp

import (
	"encoding/base64"
	"net/textproto"
	"strings"

	"hermex/internal/netline"
	"hermex/internal/sasl"
)

// Authenticator is an optional Session capability. A session that implements it
// can validate SMTP AUTH credentials; the server then offers AUTH (PLAIN and
// LOGIN), but only over a TLS link, since both mechanisms send the password as
// reversible base64. Auth reports whether the credentials are valid; the session
// records the authenticated identity for later send authorization.
type Authenticator interface {
	Auth(username, password string) bool
}

// OAuthAuthenticator is an optional Session capability for SASL OAUTHBEARER
// and XOAUTH2 Bearer token verification over TLS.
type OAuthAuthenticator interface {
	AuthBearer(user, token string) bool
	OAuthAvailable() bool
	OAuthHostname() string
}

// handleAuth runs the AUTH exchange (RFC 4954) for PLAIN, LOGIN, OAUTHBEARER,
// and XOAUTH2. AUTH is refused on a plaintext link or by a session that cannot
// authenticate. A successful exchange replies 235 and returns true; a rejected
// credential replies 535.
func (s *Server) handleAuth(w *ew, tp *textproto.Reader, arg string, sess Session, isTLS, canAuth bool) bool {
	auth, ok := sess.(Authenticator)
	if !canAuth || !ok {
		reply(w, 503, "5.5.1 AUTH not available")
		return false
	}
	if !isTLS {
		reply(w, 538, "5.7.11 STARTTLS required before AUTH")
		return false
	}
	mechanism, initial, _ := strings.Cut(arg, " ")
	switch strings.ToUpper(mechanism) {
	case "PLAIN":
		return authPlain(w, tp, s.commandLineLimit(), initial, auth)
	case "LOGIN":
		return authLogin(w, tp, s.commandLineLimit(), initial, auth)
	case "OAUTHBEARER":
		return s.authOAuth(w, tp, sess, initial, false)
	case "XOAUTH2":
		return s.authOAuth(w, tp, sess, initial, true)
	default:
		reply(w, 504, "5.5.4 Unrecognized authentication type")
		return false
	}
}

func (s *Server) saslLineLimit() int {
	lim := s.commandLineLimit()
	if lim < sasl.MaxSASLLineBytes {
		return sasl.MaxSASLLineBytes
	}
	return lim
}

func (s *Server) authOAuth(w *ew, tp *textproto.Reader, sess Session, initial string, isXOAUTH2 bool) bool {
	oa, ok := sess.(OAuthAuthenticator)
	if !ok || !oa.OAuthAvailable() {
		reply(w, 504, "5.5.4 Unrecognized authentication type")
		return false
	}
	resp, cont := authResponse(w, tp, s.saslLineLimit(), initial, "")
	if !cont {
		return false
	}
	raw, okDec := sasl.DecodeBase64Response(resp)
	if !okDec {
		reply(w, 501, "5.5.2 invalid base64")
		return false
	}
	creds, okParse := parseSMTPOAuthPayload(raw, isXOAUTH2)
	if !okParse {
		s.failSMTPOAuth(w, tp, oa.OAuthHostname(), isXOAUTH2)
		return false
	}
	if !oa.AuthBearer(creds.User, creds.Token) {
		s.failSMTPOAuth(w, tp, oa.OAuthHostname(), isXOAUTH2)
		return false
	}
	reply(w, 235, "2.7.0 authentication successful")
	return true
}

func parseSMTPOAuthPayload(raw string, isXOAUTH2 bool) (sasl.OAuthCredentials, bool) {
	if isXOAUTH2 {
		return sasl.ParseXOAUTH2(raw)
	}
	return sasl.ParseOAUTHBEARER(raw)
}

func (s *Server) failSMTPOAuth(w *ew, tp *textproto.Reader, host string, isXOAUTH2 bool) {
	challenge := smtpOAuthErrorChallenge(host, isXOAUTH2)
	if challenge != "" {
		reply(w, 334, challenge)
		if _, err := netline.ReadLine(tp.R, s.saslLineLimit()); err != nil {
			reply(w, 535, "5.7.8 authentication failed")
			return
		}
	}
	reply(w, 535, "5.7.8 authentication failed")
}

func smtpOAuthErrorChallenge(host string, isXOAUTH2 bool) string {
	scope := "openid email offline_access smtp"
	if isXOAUTH2 {
		b64, ok := sasl.FormatXOAUTH2Error("401", scope)
		if !ok {
			return ""
		}
		return b64
	}
	oidc := ""
	if strings.TrimSpace(host) != "" {
		oidc = "https://" + strings.TrimSpace(host) + "/.well-known/openid-configuration"
	}
	b64, ok := sasl.FormatOAUTHBEARERError("invalid_token", scope, oidc)
	if !ok {
		return ""
	}
	return b64
}

// authPlain handles AUTH PLAIN: the credential is a single base64 token decoding
// to authzid\0authcid\0password (RFC 4616). It may arrive inline or in a
// continuation line after a 334 challenge.
func authPlain(w *ew, tp *textproto.Reader, max int, initial string, auth Authenticator) bool {
	resp, ok := authResponse(w, tp, max, initial, "")
	if !ok {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(resp)
	if err != nil {
		reply(w, 501, "5.5.2 invalid base64")
		return false
	}
	user, pass, ok := sasl.ParsePlain(string(decoded))
	if !ok {
		reply(w, 501, "5.5.2 malformed PLAIN response")
		return false
	}
	return finishAuth(w, auth, user, pass)
}

// authLogin handles AUTH LOGIN: the server prompts for the base64 username then
// password (the username may arrive inline with the AUTH command).
func authLogin(w *ew, tp *textproto.Reader, max int, initial string, auth Authenticator) bool {
	user, ok := authResponse(w, tp, max, initial, "VXNlcm5hbWU6") // "Username:"
	if !ok {
		return false
	}
	username, err := base64.StdEncoding.DecodeString(user)
	if err != nil {
		reply(w, 501, "5.5.2 invalid base64")
		return false
	}
	pass, ok := authResponse(w, tp, max, "", "UGFzc3dvcmQ6") // "Password:"
	if !ok {
		return false
	}
	password, err := base64.StdEncoding.DecodeString(pass)
	if err != nil {
		reply(w, 501, "5.5.2 invalid base64")
		return false
	}
	return finishAuth(w, auth, string(username), string(password))
}

// authResponse returns the client's response token: the inline value when
// present, else a 334 challenge is sent and the continuation line read. A lone
// "*" aborts the exchange (RFC 4954).
func authResponse(w *ew, tp *textproto.Reader, max int, inline, challenge string) (string, bool) {
	resp := inline
	if resp == "" {
		reply(w, 334, challenge)
		// The same cap as a command line: this reader is reached before the client
		// has authenticated.
		line, err := netline.ReadLine(tp.R, max)
		if err != nil {
			return "", false
		}
		resp = line
	}
	if resp == "*" {
		reply(w, 501, "5.7.8 authentication aborted")
		return "", false
	}
	return resp, true
}

// finishAuth validates the credentials, replies, and reports whether they held.
func finishAuth(w *ew, auth Authenticator, user, password string) bool {
	if !auth.Auth(user, password) {
		reply(w, 535, "5.7.8 authentication failed")
		return false
	}
	reply(w, 235, "2.7.0 authentication successful")
	return true
}
