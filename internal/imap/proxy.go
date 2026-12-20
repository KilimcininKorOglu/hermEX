package imap

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/logging"
)

func (c *conn) readSASLArgOrChallenge(args []token) (string, bool) {
	if len(args) >= 2 {
		return args[1].str()
	}
	return c.saslChallenge("")
}

func (c *conn) authProxy(tag string, args []token) {
	resp, ok := c.readSASLArgOrChallenge(args)
	if !ok {
		c.bad(tag, "authentication cancelled")
		return
	}
	claims, err := cluster.VerifyProxySASL(c.srv.InternalSecret, resp, time.Now())
	if err != nil {
		c.no(tag, "[AUTHENTICATIONFAILED] invalid proxy credential")
		return
	}
	if c.rejectIfMoving(tag, claims.User) {
		return
	}
	path, isLocal := c.resolveProxyTargetMailbox(claims.User)
	if !isLocal {
		c.no(tag, "[UNAVAILABLE] mailbox not local to this node")
		return
	}
	if privs, ok := c.srv.Auth.Privileges(claims.User); !ok || !privs.POP3IMAP {
		c.no(tag, "[AUTHORIZATIONFAILED] IMAP access is disabled for this account")
		return
	}
	c.openLocalMailboxAndCompleteAuth(tag, claims.User, path, "auth.proxy.ok", logging.Fields{
		"hop": claims.Hop, "client": claims.ClientAddr,
	})
}

func (c *conn) resolveProxyTargetMailbox(user string) (string, bool) {
	if c.srv.Cluster != nil {
		dec, ok := c.srv.Cluster.ResolveUser(user)
		return dec.Maildir, ok && dec.Local
	}
	if c.srv.Accounts != nil {
		return c.srv.Accounts.Resolve(user)
	}
	if acc, ok := c.srv.Auth.(directory.Accounts); ok {
		return acc.Resolve(user)
	}
	return "", false
}

func (c *conn) rejectIfMoving(tag, user string) bool {
	if c.srv.Cluster != nil && c.srv.Cluster.IsMailboxLocked(user) {
		c.no(tag, "[UNAVAILABLE] mailbox move in progress, please retry later")
		return true
	}
	return false
}

func (c *conn) maybeProxyIMAP(tag, user string) (bool, error) {
	if c.srv.Cluster == nil {
		return false, nil
	}
	dec, ok := c.srv.Cluster.ResolveUser(user)
	if !ok {
		if c.srv.Cluster.EdgeOnly() {
			return true, errors.New("edge node has no route")
		}
		return false, nil
	}
	if dec.NodeMaintenance {
		c.no(tag, "[UNAVAILABLE] Server in maintenance mode, please retry later")
		return true, nil
	}
	if dec.Local {
		return false, nil
	}
	if dec.NodeUnhealthy {
		return true, errors.New("target mailbox node circuit open")
	}
	return true, c.proxyToUpstream(tag, user, dec)
}

func (c *conn) proxyToUpstream(tag, user string, dec cluster.RouteDecision) error {
	if !dec.HasServer || strings.TrimSpace(dec.Server.InternalIMAPAddr) == "" {
		return errors.New("target server has no internal_imap_addr")
	}
	tok, err := cluster.EncodeProxySASL(c.srv.InternalSecret, user, remoteHost(c.nc), 0, time.Now())
	if err != nil {
		return err
	}
	upConn, okLine, err := openUpstreamIMAP(dec, tok)
	if err != nil {
		c.srv.Cluster.RecordNodeFailure(dec.NodeID, err.Error())
		return err
	}
	c.srv.Cluster.RecordNodeSuccess(dec.NodeID, 0, false)
	c.completeProxiedLogin(tag, user, okLine, dec.NodeID, upConn)
	return nil
}

func openUpstreamIMAP(dec cluster.RouteDecision, saslTok string) (net.Conn, string, error) {
	nc, err := cluster.DialUpstream(dec.Server.InternalIMAPAddr, 5*time.Second)
	if err != nil {
		return nil, "", err
	}
	br := bufio.NewReader(nc)
	greeting, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(strings.ToUpper(greeting), "* OK") {
		return nil, "", errors.Join(fmt.Errorf("unexpected imap greeting %q: %w", strings.TrimSpace(greeting), err), nc.Close())
	}
	if strings.Contains(strings.ToUpper(greeting), "STARTTLS") {
		upgraded, err := upgradeUpstreamIMAP(nc, br, dec.Server.Hostname)
		if err != nil {
			return nil, "", err
		}
		nc = upgraded
		br = bufio.NewReader(nc)
	}
	okLine, err := authenticateUpstreamIMAP(nc, br, saslTok)
	if err != nil {
		return nil, "", errors.Join(err, nc.Close())
	}
	return nc, okLine, nil
}

func upgradeUpstreamIMAP(nc net.Conn, br *bufio.Reader, serverName string) (net.Conn, error) {
	if _, err := fmt.Fprintf(nc, "P0 STARTTLS\r\n"); err != nil {
		return nil, errors.Join(err, nc.Close())
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, errors.Join(err, nc.Close())
		}
		if strings.HasPrefix(line, "* ") {
			continue
		}
		if !strings.HasPrefix(strings.ToUpper(line), "P0 OK") {
			return nil, errors.Join(fmt.Errorf("upstream starttls failed: %s", strings.TrimSpace(line)), nc.Close())
		}
		return cluster.UpgradeUpstreamTLS(nc, serverName)
	}
}

func authenticateUpstreamIMAP(nc net.Conn, br *bufio.Reader, saslTok string) (string, error) {
	if _, err := fmt.Fprintf(nc, "P1 AUTHENTICATE %s %s\r\n", cluster.ProxySASLMech, saslTok); err != nil {
		return "", err
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(line, "* ") {
			continue
		}
		if !strings.HasPrefix(strings.ToUpper(line), "P1 OK") {
			return "", fmt.Errorf("upstream auth failed: %s", strings.TrimSpace(line))
		}
		return strings.TrimPrefix(line, "P1 "), nil
	}
}

func (c *conn) completeProxiedLogin(tag, user, okSuffix string, targetNode int, upConn net.Conn) {
	c.user = user
	c.event(logging.LevelInfo, "auth.proxy.forwarded", logging.Fields{"target_node": targetNode})
	c.wf("%s %s", tag, okSuffix)
	c.flush()
	if c.werr != nil {
		if err := upConn.Close(); err != nil {
			c.event(logging.LevelWarn, "proxy.close.fail", logging.Fields{"error": err.Error()})
		}
		return
	}
	cluster.Splice(c.rd.br, c.bw, c.spliceFlush, c.nc.Close, upConn)
	c.state = stateLogout
}

func (c *conn) spliceFlush() error {
	if err := c.bw.Flush(); err != nil {
		return err
	}
	if c.fw != nil {
		return c.fw.Flush()
	}
	return nil
}
