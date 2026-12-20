package managesieve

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

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (bc *bufferedConn) Read(p []byte) (int, error) { return bc.r.Read(p) }

func (c *conn) authProxy(rest []string) {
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
	claims, err := cluster.VerifyProxySASL(c.srv.InternalSecret, enc, time.Now())
	if err != nil {
		c.fail("", "Invalid proxy credential")
		return
	}
	if c.rejectIfMoving(claims.User) {
		return
	}
	mbox, isLocal := c.resolveProxyMailbox(claims.User)
	if !isLocal {
		c.fail("TRYLATER", "Mailbox not local to this node")
		return
	}
	privs, found := c.srv.Auth.Privileges(claims.User)
	if !found || !privs.Sieve {
		c.fail("", "Sieve service disabled for user")
		return
	}
	c.openLocalSieveStore(claims.User, mbox, "auth.proxy.ok", logging.Fields{
		"hop": claims.Hop, "client": claims.ClientAddr,
	})
}

func (c *conn) resolveProxyMailbox(user string) (string, bool) {
	if c.srv.Cluster != nil {
		dec, ok := c.srv.Cluster.ResolveUser(user)
		return dec.Maildir, ok && dec.Local
	}
	if acc, ok := c.srv.Auth.(directory.Accounts); ok {
		return acc.Resolve(user)
	}
	return "", false
}

func (c *conn) rejectIfMoving(user string) bool {
	if c.srv.Cluster != nil && c.srv.Cluster.IsMailboxLocked(user) {
		c.fail("TRYLATER", "Mailbox move in progress, please retry later")
		return true
	}
	return false
}

func (c *conn) maybeProxySieve(user string) bool {
	if c.srv.Cluster == nil {
		return false
	}
	dec, ok := c.srv.Cluster.ResolveUser(user)
	if !ok {
		if c.srv.Cluster.EdgeOnly() {
			c.fail("TRYLATER", "Mailbox server temporarily unavailable")
			return true
		}
		return false
	}
	if dec.NodeMaintenance {
		c.fail("TRYLATER", "Server in maintenance mode, please retry later")
		return true
	}
	if dec.Local {
		return false
	}
	if dec.NodeUnhealthy {
		c.fail("TRYLATER", "Mailbox server temporarily unavailable")
		return true
	}
	if err := c.proxyToUpstream(user, dec); err != nil {
		c.event(logging.LevelWarn, "proxy.fail", logging.Fields{"error": err.Error()})
		c.fail("TRYLATER", "Mailbox server temporarily unavailable")
	}
	return true
}

func (c *conn) proxyToUpstream(user string, dec cluster.RouteDecision) error {
	if !dec.HasServer || strings.TrimSpace(dec.Server.InternalSieveAddr) == "" {
		return errors.New("target server has no internal_sieve_addr")
	}
	tok, err := cluster.EncodeProxySASL(c.srv.InternalSecret, user, remoteAddrStr(c.nc), 0, time.Now())
	if err != nil {
		return err
	}
	upConn, err := openUpstreamSieve(dec, tok)
	if err != nil {
		c.srv.Cluster.RecordNodeFailure(dec.NodeID, err.Error())
		return err
	}
	c.srv.Cluster.RecordNodeSuccess(dec.NodeID, 0, false)
	c.recordAuthSuccess(user)
	c.user = user
	c.event(logging.LevelInfo, "auth.proxy.forwarded", logging.Fields{"target_node": dec.NodeID})
	c.ok("", "Logged in")
	c.flush()
	if c.werr != nil {
		if cerr := upConn.Close(); cerr != nil {
			c.event(logging.LevelWarn, "proxy.close.fail", logging.Fields{"error": cerr.Error()})
		}
		return nil
	}
	cluster.Splice(c.br, c.bw, c.bw.Flush, c.nc.Close, upConn)
	c.state = stateLogout
	return nil
}

func openUpstreamSieve(dec cluster.RouteDecision, saslTok string) (net.Conn, error) {
	nc, err := cluster.DialUpstream(dec.Server.InternalSieveAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	br := bufio.NewReader(nc)
	hasSTARTTLS, err := readSieveCapabilities(br)
	if err != nil {
		return nil, errors.Join(err, nc.Close())
	}
	if hasSTARTTLS {
		upgraded, nextBr, upErr := upgradeUpstreamSieveTLS(nc, br, dec.Server.Hostname)
		if upErr != nil {
			return nil, upErr
		}
		nc, br = upgraded, nextBr
	}
	if err := authenticateUpstreamSieve(nc, br, saslTok); err != nil {
		return nil, errors.Join(err, nc.Close())
	}
	return &bufferedConn{Conn: nc, r: br}, nil
}

func readSieveCapabilities(br *bufio.Reader) (hasSTARTTLS bool, err error) {
	for {
		line, rErr := br.ReadString('\n')
		if rErr != nil {
			return false, rErr
		}
		trimmed := strings.TrimSpace(line)
		upper := strings.ToUpper(trimmed)
		if strings.Contains(upper, `"STARTTLS"`) {
			hasSTARTTLS = true
		}
		if strings.HasPrefix(upper, "OK") {
			return hasSTARTTLS, nil
		}
		if strings.HasPrefix(upper, "BYE") || strings.HasPrefix(upper, "NO") {
			return false, fmt.Errorf("upstream sieve capability error: %s", trimmed)
		}
	}
}

func upgradeUpstreamSieveTLS(nc net.Conn, br *bufio.Reader, serverName string) (net.Conn, *bufio.Reader, error) {
	if _, err := fmt.Fprintf(nc, "STARTTLS\r\n"); err != nil {
		return nil, nil, errors.Join(err, nc.Close())
	}
	reply, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(reply)), "OK") {
		return nil, nil, errors.Join(fmt.Errorf("upstream sieve starttls failed %q: %w", strings.TrimSpace(reply), err), nc.Close())
	}
	tlsConn, err := cluster.UpgradeUpstreamTLS(nc, serverName)
	if err != nil {
		return nil, nil, err
	}
	nextBr := bufio.NewReader(tlsConn)
	if _, err := readSieveCapabilities(nextBr); err != nil {
		return nil, nil, errors.Join(err, tlsConn.Close())
	}
	return tlsConn, nextBr, nil
}

func authenticateUpstreamSieve(nc net.Conn, br *bufio.Reader, saslTok string) error {
	if _, err := fmt.Fprintf(nc, "AUTHENTICATE %q %q\r\n", cluster.ProxySASLMech, saslTok); err != nil {
		return err
	}
	reply, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(reply)), "OK") {
		return fmt.Errorf("upstream sieve auth failed: %s", strings.TrimSpace(reply))
	}
	return nil
}
