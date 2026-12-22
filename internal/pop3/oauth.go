package pop3

import (
	"context"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/netline"
	"hermex/internal/sasl"
)

func (c *pop3Session) authSessionOAuth(initial string, isXOAUTH2 bool) bool {
	if !directory.OAuthAvailable(c.s.Auth) {
		errLine(c.w, "[AUTH] unsupported authentication mechanism")
		return false
	}
	resp, cont := saslResponse(c.w, c.tp, c.saslLineLimit(), initial, "")
	if !cont {
		errLine(c.w, "[AUTH] authentication cancelled")
		return false
	}
	raw, okDec := sasl.DecodeBase64Response(resp)
	if !okDec {
		errLine(c.w, "[AUTH] invalid base64")
		return false
	}
	creds, okParse := parsePOP3OAuthPayload(raw, isXOAUTH2)
	if !okParse {
		c.failPOP3OAuth(isXOAUTH2)
		return false
	}
	return c.completePOP3OAuthLogin(creds, isXOAUTH2)
}

func (c *pop3Session) completePOP3OAuthLogin(creds sasl.OAuthCredentials, isXOAUTH2 bool) bool {
	addr := c.conn.RemoteAddr().String()
	if c.s.Limiter != nil && !c.s.Limiter.Allowed(addr, creds.User) {
		c.event(logging.LevelWarn, "auth.throttled", nil)
		errLine(c.w, "[AUTH] too many failed attempts, try again later")
		return false
	}
	path, canon, authed := directory.AuthenticateClientBearerContext(context.Background(), c.s.Auth, creds.User, "pop3", creds.Token, "pop3", addr)
	if !authed {
		directory.RecordProtocolLogin(c.s.Auth, directory.LoginEventInput{Email: creds.User, Protocol: "pop3", AuthMethod: "oauth2", Outcome: directory.LoginOutcomeFailure, ClientIP: addr})
		if c.s.Limiter != nil {
			c.s.Limiter.Fail(addr, creds.User)
		}
		c.event(logging.LevelWarn, "auth.oauth.fail", logging.Fields{"user": creds.User})
		c.failPOP3OAuth(isXOAUTH2)
		return false
	}
	directory.RecordProtocolLogin(c.s.Auth, directory.LoginEventInput{Email: canon, Protocol: "pop3", AuthMethod: "oauth2", Outcome: directory.LoginOutcomeSuccess, ClientIP: addr})
	if c.s.Limiter != nil {
		c.s.Limiter.Succeed(addr, canon)
	}
	if privs, known := c.s.Auth.Privileges(canon); !known || !privs.POP3IMAP {
		c.event(logging.LevelWarn, "auth.denied", logging.Fields{"service": "pop3imap", "user": canon})
		errLine(c.w, "[AUTH] POP3/IMAP access is disabled for this account")
		return false
	}
	return c.openOrProxyPOP3OAuth(canon, path)
}

func (c *pop3Session) openOrProxyPOP3OAuth(canon, path string) bool {
	if c.s.Cluster != nil {
		if c.s.Cluster.IsMailboxLocked(canon) {
			errLine(c.w, "[SYS/TEMP] mailbox move in progress, please retry later")
			return false
		}
		if _, proxied, done, handled := c.tryClusterLogin(canon); handled {
			return proxied && done
		}
	}
	opened, okOpen := c.s.openLocalMaildrop(c.w, c.conn, canon, path, "auth.oauth.ok", nil)
	if !okOpen {
		return false
	}
	c.user = canon
	c.mb = opened
	return false
}

func parsePOP3OAuthPayload(raw string, isXOAUTH2 bool) (sasl.OAuthCredentials, bool) {
	if isXOAUTH2 {
		return sasl.ParseXOAUTH2(raw)
	}
	return sasl.ParseOAUTHBEARER(raw)
}

func (c *pop3Session) failPOP3OAuth(isXOAUTH2 bool) {
	challenge := c.buildPOP3OAuthChallenge(isXOAUTH2)
	if challenge != "" {
		c.w.printf("+ %s\r\n", challenge)
		c.w.flush()
		if _, err := netline.ReadLine(c.tp.R, c.saslLineLimit()); err != nil {
			return
		}
	}
	errLine(c.w, "[AUTH] authentication failed")
}

func (c *pop3Session) buildPOP3OAuthChallenge(isXOAUTH2 bool) string {
	scope := "openid email offline_access pop3"
	if isXOAUTH2 {
		b64, ok := sasl.FormatXOAUTH2Error("401", scope)
		if !ok {
			return ""
		}
		return b64
	}
	oidc := ""
	if h := strings.TrimSpace(c.s.Hostname); h != "" {
		oidc = "https://" + h + "/.well-known/openid-configuration"
	}
	b64, ok := sasl.FormatOAUTHBEARERError("invalid_token", scope, oidc)
	if !ok {
		return ""
	}
	return b64
}
