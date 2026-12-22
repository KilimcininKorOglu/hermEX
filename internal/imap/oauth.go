package imap

import (
	"context"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/sasl"
)

func (c *conn) authOAuth(tag string, args []token, isXOAUTH2 bool) {
	if !directory.OAuthAvailable(c.srv.Auth) {
		c.no(tag, "unsupported authentication mechanism")
		return
	}
	creds, okParse := c.readParsedOAuthCreds(tag, args, isXOAUTH2)
	if !okParse {
		return
	}
	c.completeIMAPOAuth(tag, creds, isXOAUTH2)
}

func (c *conn) readParsedOAuthCreds(tag string, args []token, isXOAUTH2 bool) (sasl.OAuthCredentials, bool) {
	enc, ok := c.readSASLArgOrChallenge(args)
	if !ok {
		c.bad(tag, "authentication cancelled")
		return sasl.OAuthCredentials{}, false
	}
	raw, okDec := sasl.DecodeBase64Response(enc)
	if !okDec {
		c.bad(tag, "invalid base64")
		return sasl.OAuthCredentials{}, false
	}
	creds, okParse := parseIMAPOAuthPayload(raw, isXOAUTH2)
	if !okParse {
		c.failIMAPOAuth(tag, isXOAUTH2, creds.Discovery)
		return sasl.OAuthCredentials{}, false
	}
	return creds, true
}

func (c *conn) completeIMAPOAuth(tag string, creds sasl.OAuthCredentials, isXOAUTH2 bool) {
	host := remoteHost(c.nc)
	if c.srv.Limiter != nil && !c.srv.Limiter.Allowed(host, creds.User) {
		c.srv.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.IMAP, Name: "auth.throttled", User: creds.User, RemoteAddr: host})
		c.no(tag, "[AUTHENTICATIONFAILED] too many failed attempts, try again later")
		return
	}
	path, canon, authed := directory.AuthenticateClientBearerContext(context.Background(), c.srv.Auth, creds.User, "imap", creds.Token, "imap", host)
	if !authed {
		directory.RecordProtocolLogin(c.srv.Auth, directory.LoginEventInput{Email: creds.User, Protocol: "imap", AuthMethod: "oauth2", Outcome: directory.LoginOutcomeFailure, ClientIP: host})
		if c.srv.Limiter != nil {
			c.srv.Limiter.Fail(host, creds.User)
		}
		c.srv.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.IMAP, Name: "auth.oauth.fail", User: creds.User, RemoteAddr: host})
		c.failIMAPOAuth(tag, isXOAUTH2, false)
		return
	}
	directory.RecordProtocolLogin(c.srv.Auth, directory.LoginEventInput{Email: canon, Protocol: "imap", AuthMethod: "oauth2", Outcome: directory.LoginOutcomeSuccess, ClientIP: host})
	if c.srv.Limiter != nil {
		c.srv.Limiter.Succeed(host, canon)
	}
	if privs, okPriv := c.srv.Auth.Privileges(canon); !okPriv || !privs.POP3IMAP {
		c.srv.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.IMAP, Name: "auth.denied", User: canon, RemoteAddr: host, Fields: logging.Fields{"service": "pop3imap"}})
		c.no(tag, "[AUTHORIZATIONFAILED] IMAP access is disabled for this account")
		return
	}
	c.routeOrOpenMailbox(tag, canon, path)
}

func parseIMAPOAuthPayload(raw string, isXOAUTH2 bool) (sasl.OAuthCredentials, bool) {
	if isXOAUTH2 {
		return sasl.ParseXOAUTH2(raw)
	}
	return sasl.ParseOAUTHBEARER(raw)
}

func (c *conn) failIMAPOAuth(tag string, isXOAUTH2, isDiscovery bool) {
	challenge := c.buildIMAPOAuthChallenge(isXOAUTH2, isDiscovery)
	if challenge != "" {
		c.wf("+ %s\r\n", challenge)
		c.flush()
		line, err := c.rd.readLine()
		if err != nil {
			c.state = stateLogout
			return
		}
		if strings.TrimSpace(line) == "*" {
			c.no(tag, "[AUTHENTICATIONFAILED] authentication cancelled")
			return
		}
	}
	c.no(tag, "[AUTHENTICATIONFAILED] OAuth authentication failed")
}

func (c *conn) buildIMAPOAuthChallenge(isXOAUTH2, _ bool) string {
	scope := "openid email offline_access imap"
	if isXOAUTH2 {
		b64, ok := sasl.FormatXOAUTH2Error("401", scope)
		if !ok {
			return ""
		}
		return b64
	}
	oidcURL := ""
	if h := strings.TrimSpace(c.srv.Hostname); h != "" {
		oidcURL = "https://" + h + "/.well-known/openid-configuration"
	}
	b64, ok := sasl.FormatOAUTHBEARERError("invalid_token", scope, oidcURL)
	if !ok {
		return ""
	}
	return b64
}
