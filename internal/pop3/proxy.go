package pop3

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"strings"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/sasl"
)

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (bc *bufferedConn) Read(p []byte) (int, error) { return bc.r.Read(p) }

func (c *pop3Session) writeSASLList() {
	c.w.str("+OK\r\n")
	c.w.str("PLAIN\r\n")
	c.w.str("LOGIN\r\n")
	if directory.OAuthAvailable(c.s.Auth) {
		c.w.str("OAUTHBEARER\r\n")
		c.w.str("XOAUTH2\r\n")
	}
	c.w.str(".\r\n")
	c.w.flush()
}

func (c *pop3Session) authSessionPlain(initial string) bool {
	resp, cont := saslResponse(c.w, c.tp, c.s.commandLineLimit(), initial, "")
	if !cont {
		errLine(c.w, "[AUTH] authentication cancelled")
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(resp)
	if err != nil {
		errLine(c.w, "[AUTH] invalid base64")
		return false
	}
	user, pass, ok := sasl.ParsePlain(string(raw))
	if !ok {
		errLine(c.w, "[AUTH] malformed PLAIN response")
		return false
	}
	return c.applySessionLogin(user, pass)
}

func (c *pop3Session) authSessionLogin(initial string) bool {
	u, cont := saslResponse(c.w, c.tp, c.s.commandLineLimit(), initial, "VXNlcm5hbWU6")
	if !cont {
		errLine(c.w, "[AUTH] authentication cancelled")
		return false
	}
	userBytes, err := base64.StdEncoding.DecodeString(u)
	if err != nil {
		errLine(c.w, "[AUTH] invalid base64")
		return false
	}
	p, cont := saslResponse(c.w, c.tp, c.s.commandLineLimit(), "", "UGFzc3dvcmQ6")
	if !cont {
		errLine(c.w, "[AUTH] authentication cancelled")
		return false
	}
	passBytes, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		errLine(c.w, "[AUTH] invalid base64")
		return false
	}
	return c.applySessionLogin(string(userBytes), string(passBytes))
}

func (c *pop3Session) applySessionLogin(user, pass string) bool {
	m, proxied, done := c.authenticateOrProxy(user, pass)
	if proxied {
		return done
	}
	if m == nil {
		return false
	}
	c.user = user
	c.mb = m
	return false
}

func (c *pop3Session) authenticateOrProxy(user, pass string) (m *mailbox, proxied, done bool) {
	path, okAuth := c.s.verifyCredentials(c.w, c.conn, user, pass)
	if !okAuth {
		return nil, false, false
	}
	if c.s.Cluster != nil {
		if c.s.Cluster.IsMailboxLocked(user) {
			errLine(c.w, "[SYS/TEMP] mailbox move in progress, please retry later")
			return nil, true, false
		}
		if mProxy, proxied, done, handled := c.tryClusterLogin(user); handled {
			return mProxy, proxied, done
		}
	}
	opened, okOpen := c.s.openLocalMaildrop(c.w, c.conn, user, path, "auth.ok", nil)
	if !okOpen {
		return nil, false, false
	}
	return opened, false, false
}

func (c *pop3Session) tryClusterLogin(user string) (m *mailbox, proxied, done, handled bool) {
	dec, ok := c.s.Cluster.ResolveUser(user)
	if !ok {
		if c.s.Cluster.EdgeOnly() {
			errLine(c.w, "[SYS/TEMP] mailbox server temporarily unavailable")
			return nil, true, false, true
		}
		return nil, false, false, false
	}
	if dec.NodeMaintenance {
		errLine(c.w, "[SYS/TEMP] Server in maintenance mode, please retry later")
		return nil, true, false, true
	}
	if dec.Local {
		return nil, false, false, false
	}
	if dec.NodeUnhealthy {
		errLine(c.w, "[SYS/TEMP] mailbox server temporarily unavailable")
		return nil, true, false, true
	}
	if err := c.proxyToUpstream(user, dec); err != nil {
		c.event(logging.LevelWarn, "proxy.fail", logging.Fields{"error": err.Error()})
		errLine(c.w, "[SYS/TEMP] mailbox server temporarily unavailable")
		return nil, true, false, true
	}
	return nil, true, true, true
}

func (c *pop3Session) finishProxySASL(initial string) {
	resp, cont := saslResponse(c.w, c.tp, c.s.commandLineLimit(), initial, "")
	if !cont {
		errLine(c.w, "[AUTH] authentication cancelled")
		return
	}
	claims, err := cluster.VerifyProxySASL(c.s.InternalSecret, resp, time.Now())
	if err != nil {
		errLine(c.w, "[AUTH] invalid proxy credential")
		return
	}
	if c.s.Cluster != nil && c.s.Cluster.IsMailboxLocked(claims.User) {
		errLine(c.w, "[SYS/TEMP] mailbox move in progress, please retry later")
		return
	}
	path, isLocal := c.s.resolveProxyMailbox(claims.User)
	if !isLocal {
		errLine(c.w, "[SYS/TEMP] mailbox not local to this node")
		return
	}
	if privs, known := c.s.Auth.Privileges(claims.User); !known || !privs.POP3IMAP {
		errLine(c.w, "[AUTH] POP3/IMAP access is disabled for this account")
		return
	}
	m, okOpen := c.s.openLocalMaildrop(c.w, c.conn, claims.User, path, "auth.proxy.ok", logging.Fields{
		"hop": claims.Hop, "client": claims.ClientAddr,
	})
	if okOpen {
		c.user = claims.User
		c.mb = m
	}
}

func (s *Server) resolveProxyMailbox(user string) (string, bool) {
	if s.Cluster != nil {
		dec, ok := s.Cluster.ResolveUser(user)
		return dec.Maildir, ok && dec.Local
	}
	if acc, ok := s.Auth.(directory.Accounts); ok {
		return acc.Resolve(user)
	}
	return "", false
}

func (c *pop3Session) proxyToUpstream(user string, dec cluster.RouteDecision) error {
	if !dec.HasServer || strings.TrimSpace(dec.Server.InternalPOP3Addr) == "" {
		return errors.New("target server has no internal_pop3_addr")
	}
	tok, err := cluster.EncodeProxySASL(c.s.InternalSecret, user, c.conn.RemoteAddr().String(), 0, time.Now())
	if err != nil {
		return err
	}
	upConn, okLine, err := openUpstreamPOP3(dec, c.utf8, tok)
	if err != nil {
		c.s.Cluster.RecordNodeFailure(dec.NodeID, err.Error())
		return err
	}
	c.s.Cluster.RecordNodeSuccess(dec.NodeID, 0, false)
	c.user = user
	c.event(logging.LevelInfo, "auth.proxy.forwarded", logging.Fields{"target_node": dec.NodeID})
	c.w.str(okLine + "\r\n")
	c.w.flush()
	if c.w.err != nil {
		if err := upConn.Close(); err != nil {
			c.event(logging.LevelWarn, "proxy.close.fail", logging.Fields{"error": err.Error()})
		}
		return c.w.err
	}
	cluster.Splice(c.tp.R, c.w.out, c.w.out.Flush, c.conn.Close, upConn)
	return nil
}

func openUpstreamPOP3(dec cluster.RouteDecision, useUTF8 bool, saslTok string) (net.Conn, string, error) {
	nc, err := cluster.DialUpstream(dec.Server.InternalPOP3Addr, 5*time.Second)
	if err != nil {
		return nil, "", err
	}
	br := bufio.NewReader(nc)
	tp := textproto.NewReader(br)
	greeting, err := tp.ReadLine()
	if err != nil || !strings.HasPrefix(greeting, "+OK") {
		return nil, "", errors.Join(fmt.Errorf("unexpected pop3 greeting %q: %w", greeting, err), nc.Close())
	}
	hasSTLS, err := upstreamPOP3HasSTLS(nc, tp)
	if err != nil {
		return nil, "", errors.Join(err, nc.Close())
	}
	if hasSTLS {
		upgraded, nextBr, nextTp, upErr := upgradeUpstreamPOP3TLS(nc, dec.Server.Hostname)
		if upErr != nil {
			return nil, "", upErr
		}
		nc, br, tp = upgraded, nextBr, nextTp
	}
	okLine, err := authenticateUpstreamPOP3(nc, tp, useUTF8, saslTok)
	if err != nil {
		return nil, "", errors.Join(err, nc.Close())
	}
	return &bufferedConn{Conn: nc, r: br}, okLine, nil
}

func upstreamPOP3HasSTLS(nc net.Conn, tp *textproto.Reader) (bool, error) {
	if _, err := fmt.Fprintf(nc, "CAPA\r\n"); err != nil {
		return false, err
	}
	head, err := tp.ReadLine()
	if err != nil || !strings.HasPrefix(head, "+OK") {
		return false, nil
	}
	lines, err := tp.ReadDotLines()
	if err != nil {
		return false, err
	}
	for _, l := range lines {
		if strings.EqualFold(strings.TrimSpace(l), "STLS") {
			return true, nil
		}
	}
	return false, nil
}

func upgradeUpstreamPOP3TLS(nc net.Conn, serverName string) (net.Conn, *bufio.Reader, *textproto.Reader, error) {
	if _, err := fmt.Fprintf(nc, "STLS\r\n"); err != nil {
		return nil, nil, nil, errors.Join(err, nc.Close())
	}
	br := bufio.NewReader(nc)
	tp := textproto.NewReader(br)
	reply, err := tp.ReadLine()
	if err != nil || !strings.HasPrefix(reply, "+OK") {
		return nil, nil, nil, errors.Join(fmt.Errorf("upstream stls failed %q: %w", reply, err), nc.Close())
	}
	tlsConn, err := cluster.UpgradeUpstreamTLS(nc, serverName)
	if err != nil {
		return nil, nil, nil, err
	}
	nextBr := bufio.NewReader(tlsConn)
	return tlsConn, nextBr, textproto.NewReader(nextBr), nil
}

func authenticateUpstreamPOP3(nc net.Conn, tp *textproto.Reader, useUTF8 bool, saslTok string) (string, error) {
	if useUTF8 {
		if _, err := fmt.Fprintf(nc, "UTF8\r\n"); err != nil {
			return "", err
		}
		if _, err := tp.ReadLine(); err != nil {
			return "", err
		}
	}
	if _, err := fmt.Fprintf(nc, "AUTH %s %s\r\n", cluster.ProxySASLMech, saslTok); err != nil {
		return "", err
	}
	reply, err := tp.ReadLine()
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(reply, "+OK") {
		return "", fmt.Errorf("upstream pop3 auth failed: %s", reply)
	}
	return reply, nil
}
