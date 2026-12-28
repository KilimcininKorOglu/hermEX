package mta

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"hermex/internal/logging"
	"hermex/internal/observability"
	"hermex/internal/smtp"
)

const (
	lmtpDialTimeout = 5 * time.Second
	lmtpOpTimeout   = 15 * time.Second
	lmtpAuthUser    = "hermex-lmtp"
)

var errLMTPFallback = errors.New("lmtp cross-pod delivery unavailable before body transfer")

type lmtpClientConn struct {
	conn net.Conn
	tp   *textproto.Reader
	bw   *bufio.Writer
}

func deliverRemoteTargetLMTPFirst(localHost string, t target, from string, raw, stored []byte, folder int64, meta deliveryMeta, received time.Time) error {
	return deliverRemoteTargetLMTPFirstWithContext(context.Background(), localHost, t, from, raw, stored, folder, meta, received, "", "")
}

func deliverRemoteTargetLMTPFirstWithContext(ctx context.Context, localHost string, t target, from string, raw, stored []byte, folder int64, meta deliveryMeta, received time.Time, traceID, parentSID string) error {
	sp, end := newChildSpanInfo(ctx, "cluster.lmtp.deliver", attribute.Int("hermex.target_node", t.homeserver))
	defer end()
	if parentSID != "" {
		sp.parentSpanID = parentSID
	}
	item := makeDeliverItem(t, raw, stored, folder, meta)
	item.TraceID = traceID
	item.Traceparent = sp.traceparent
	item.Tracestate = sp.tracestate
	rt := clusterHook.Load()
	wireRaw := observability.SetMessageTraceHeaders(raw, sp.traceparent, sp.tracestate)
	if rt != nil && rt.router != nil && len(rt.secret) > 0 {
		if lmtpErr, tried := tryClusterLMTPItem(rt, localHost, t.homeserver, from, t.addr, wireRaw); tried {
			if !errors.Is(lmtpErr, errLMTPFallback) {
				return lmtpErr
			}
			logClusterWarn(rt.logger, "cluster.lmtp.fallback_http", t.addr, t.homeserver, lmtpErr)
		}
	}
	if err := deliverRemoteBatchWithContext(sp.ctx, t.homeserver, from, received, []DeliverItem{item}); err != nil {
		return &smtp.TempError{Message: "4.3.0 could not deliver the message, please retry later"}
	}
	return nil
}

func makeDeliverItem(t target, raw, stored []byte, folder int64, meta deliveryMeta) DeliverItem {
	item := DeliverItem{
		Address:       t.addr,
		RawB64:        base64.StdEncoding.EncodeToString(raw),
		Folder:        folder,
		CatchAll:      t.catchAll,
		TargetMailbox: t.mailboxAddr,
		TargetFolder:  t.targetFolder,
		TargetNode:    t.homeserver,
		SpamTested:    meta.spam.Tested,
		SpamScore:     meta.spam.Score,
		SpamThreshold: meta.spam.Threshold,
		SpamFlag:      meta.spam.Spam,
		VirusTested:   meta.virus.Tested,
		VirusLevel:    meta.virus.Level,
	}
	if len(stored) > 0 {
		item.StoredB64 = base64.StdEncoding.EncodeToString(stored)
	}
	return item
}

func tryClusterLMTPItem(rt *clusterRuntime, localHost string, nodeID int, from, to string, raw []byte) (error, bool) {
	if rt.router.IsNodeMaintenance(nodeID) {
		return &smtp.TempError{Message: fmt.Sprintf("4.3.2 target node %d in maintenance mode", nodeID)}, true
	}
	if !rt.router.IsNodeRoutable(nodeID) {
		return &smtp.TempError{Message: fmt.Sprintf("4.3.0 target node %d circuit breaker open", nodeID)}, true
	}
	srv, ok := rt.router.Server(nodeID)
	if !ok || strings.TrimSpace(srv.InternalLMTPAddr) == "" {
		return nil, false
	}
	if strings.TrimSpace(localHost) == "" {
		localHost = "localhost"
	}
	start := time.Now()
	err := deliverViaLMTP(srv.InternalLMTPAddr, localHost, rt.secret, from, to, raw)
	if err == nil {
		rt.router.RecordNodeSuccess(nodeID, int(time.Since(start).Milliseconds()), false)
	}
	return err, true
}

func deliverBatchViaLMTPWithContext(ctx context.Context, rt *clusterRuntime, nodeID int, from string, received time.Time, items []DeliverItem) error {
	if !hasInternalLMTPAddr(rt, nodeID) {
		return deliverRemoteBatchWithContext(ctx, nodeID, from, received, items)
	}
	var fallback []DeliverItem
	for i := range items {
		useFallback, lerr := deliverBatchItemLMTPWithContext(ctx, rt, nodeID, from, &items[i])
		if useFallback {
			fallback = append(fallback, items[i])
			continue
		}
		if lerr != nil {
			return lerr
		}
	}
	if len(fallback) == 0 {
		return nil
	}
	return deliverRemoteBatchWithContext(ctx, nodeID, from, received, fallback)
}

func hasInternalLMTPAddr(rt *clusterRuntime, nodeID int) bool {
	if rt == nil || rt.router == nil || len(rt.secret) == 0 {
		return false
	}
	srv, ok := rt.router.Server(nodeID)
	return ok && strings.TrimSpace(srv.InternalLMTPAddr) != ""
}

func deliverBatchItemLMTPWithContext(ctx context.Context, rt *clusterRuntime, nodeID int, from string, item *DeliverItem) (bool, error) {
	raw, err := base64.StdEncoding.DecodeString(item.RawB64)
	if err != nil {
		return true, nil
	}
	baseCtx := observability.ExtractTraceContext(ctx, item.Traceparent, item.Tracestate)
	sp, end := newChildSpanInfo(baseCtx, "cluster.lmtp.deliver", attribute.Int("hermex.target_node", nodeID))
	defer end()
	item.Traceparent = sp.traceparent
	item.Tracestate = sp.tracestate
	wireRaw := observability.SetMessageTraceHeaders(raw, sp.traceparent, sp.tracestate)
	lerr, tried := tryClusterLMTPItem(rt, rt.hostname, nodeID, from, item.Address, wireRaw)
	if !tried || errors.Is(lerr, errLMTPFallback) {
		return true, nil
	}
	return false, lerr
}

func deliverViaLMTP(addr, helo string, secret []byte, from, to string, raw []byte) error {
	cl, err := dialLMTP(addr, helo, secret)
	if err != nil {
		return err
	}
	defer func() {
		if cErr := cl.conn.Close(); cErr != nil && !errors.Is(cErr, net.ErrClosed) {
			defaultLogger.Load().Emit(logging.Event{
				Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "cluster.lmtp.close_fail",
				User: to, Err: cErr.Error(),
			})
		}
	}()
	if err := cl.sendEnvelope(from, to); err != nil {
		return err
	}
	return cl.sendBody(raw)
}

func dialLMTP(addr, helo string, secret []byte) (*lmtpClientConn, error) {
	conn, err := net.DialTimeout("tcp", addr, lmtpDialTimeout)
	if err != nil {
		return nil, fmt.Errorf("%w: dial %s: %v", errLMTPFallback, addr, err)
	}
	if err := conn.SetDeadline(time.Now().Add(lmtpOpTimeout)); err != nil {
		closeQuietly(conn)
		return nil, fmt.Errorf("%w: deadline: %v", errLMTPFallback, err)
	}
	cl := newLMTPClientConn(conn)
	if code, _, err := cl.readReply(); err != nil || code != 220 {
		closeQuietly(conn)
		return nil, fmt.Errorf("%w: greeting code=%d err=%v", errLMTPFallback, code, err)
	}
	caps, err := cl.lhlo(helo)
	if err != nil {
		closeQuietly(conn)
		return nil, err
	}
	if err := cl.upgradeAndAuth(helo, caps, secret); err != nil {
		closeQuietly(conn)
		return nil, err
	}
	return cl, nil
}

func newLMTPClientConn(conn net.Conn) *lmtpClientConn {
	return &lmtpClientConn{
		conn: conn,
		tp:   textproto.NewReader(bufio.NewReader(conn)),
		bw:   bufio.NewWriter(conn),
	}
}

func closeQuietly(conn net.Conn) {
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		defaultLogger.Load().Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "cluster.lmtp.close_fail",
			Err: err.Error(),
		})
	}
}

func (c *lmtpClientConn) upgradeAndAuth(helo string, caps map[string]bool, secret []byte) error {
	if caps["STARTTLS"] {
		if err := c.startTLS(); err != nil {
			return err
		}
		var err error
		caps, err = c.lhlo(helo)
		if err != nil {
			return err
		}
	}
	if caps["AUTH"] && len(secret) > 0 {
		return c.authPlain(secret)
	}
	return nil
}

func (c *lmtpClientConn) startTLS() error {
	if err := c.sendLine("STARTTLS"); err != nil {
		return fmt.Errorf("%w: STARTTLS send: %v", errLMTPFallback, err)
	}
	code, _, err := c.readReply()
	if err != nil || code != 220 {
		return fmt.Errorf("%w: STARTTLS code=%d err=%v", errLMTPFallback, code, err)
	}
	tc := tls.Client(c.conn, &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 -- internal inter-pod LMTP hop authenticates with internal_pod_secret
		MinVersion:         tls.VersionTLS12,
	})
	if err := tc.Handshake(); err != nil {
		return fmt.Errorf("%w: STARTTLS handshake: %v", errLMTPFallback, err)
	}
	c.conn = tc
	c.tp = textproto.NewReader(bufio.NewReader(tc))
	c.bw = bufio.NewWriter(tc)
	return nil
}

func (c *lmtpClientConn) authPlain(secret []byte) error {
	payload := "\x00" + lmtpAuthUser + "\x00" + string(secret)
	enc := base64.StdEncoding.EncodeToString([]byte(payload))
	if err := c.sendLine("AUTH PLAIN " + enc); err != nil {
		return fmt.Errorf("%w: AUTH send: %v", errLMTPFallback, err)
	}
	code, msg, err := c.readReply()
	if err != nil || code != 235 {
		return fmt.Errorf("%w: AUTH rejected code=%d msg=%s err=%v", errLMTPFallback, code, msg, err)
	}
	return nil
}

func (c *lmtpClientConn) lhlo(helo string) (map[string]bool, error) {
	if err := c.sendLine("LHLO " + helo); err != nil {
		return nil, fmt.Errorf("%w: LHLO send: %v", errLMTPFallback, err)
	}
	code, lines, err := c.readMultiReply()
	if err != nil || code != 250 {
		return nil, fmt.Errorf("%w: LHLO code=%d err=%v", errLMTPFallback, code, err)
	}
	caps := map[string]bool{}
	for _, line := range lines {
		verb, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		if verb != "" {
			caps[strings.ToUpper(verb)] = true
		}
	}
	return caps, nil
}

func (c *lmtpClientConn) sendEnvelope(from, to string) error {
	if err := c.sendEnvelopeCmd("MAIL", "MAIL FROM:<"+from+">"); err != nil {
		return err
	}
	return c.sendEnvelopeCmd("RCPT", "RCPT TO:<"+to+">")
}

func (c *lmtpClientConn) sendEnvelopeCmd(label, cmd string) error {
	if err := c.sendLine(cmd); err != nil {
		return fmt.Errorf("%w: %s send: %v", errLMTPFallback, label, err)
	}
	code, msg, err := c.readReply()
	if err != nil || isLMTPFallbackCode(code) {
		return fmt.Errorf("%w: %s code=%d msg=%s err=%v", errLMTPFallback, label, code, msg, err)
	}
	if code < 200 || code >= 300 {
		return mapLMTPStatusError(code, msg)
	}
	return nil
}

func isLMTPFallbackCode(code int) bool {
	return code == 421 || code == 530 || code == 535
}

func (c *lmtpClientConn) sendBody(raw []byte) error {
	if err := c.sendLine("DATA"); err != nil {
		return fmt.Errorf("%w: DATA send: %v", errLMTPFallback, err)
	}
	code, msg, err := c.readReply()
	if err != nil || code != 354 {
		return fmt.Errorf("%w: DATA code=%d msg=%s err=%v", errLMTPFallback, code, msg, err)
	}
	if err := c.writeLMTPBody(raw); err != nil {
		return err
	}
	return c.finishLMTPBodyReply()
}

func (c *lmtpClientConn) writeLMTPBody(raw []byte) error {
	if _, err := c.bw.Write(dotStuffLMTP(raw)); err != nil {
		return &smtp.TempError{Message: "4.3.0 remote LMTP body write failed, retry later"}
	}
	if _, err := c.bw.WriteString(".\r\n"); err != nil {
		return &smtp.TempError{Message: "4.3.0 remote LMTP terminator write failed, retry later"}
	}
	if err := c.bw.Flush(); err != nil {
		return &smtp.TempError{Message: "4.3.0 remote LMTP flush failed, retry later"}
	}
	return nil
}

func (c *lmtpClientConn) finishLMTPBodyReply() error {
	code, msg, err := c.readReply()
	if err != nil {
		return &smtp.TempError{Message: "4.3.0 remote LMTP outcome uncertain, retry later"}
	}
	if code >= 200 && code < 300 {
		if qerr := c.sendLine("QUIT"); qerr != nil {
			defaultLogger.Load().Emit(logging.Event{
				Level: logging.LevelDebug, Subsystem: logging.MTA, Name: "cluster.lmtp.quit_fail", Err: qerr.Error(),
			})
		}
		return nil
	}
	return mapLMTPStatusError(code, msg)
}

func dotStuffLMTP(raw []byte) []byte {
	out := make([]byte, 0, len(raw)+16)
	startOfLine := true
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if startOfLine && ch == '.' {
			out = append(out, '.')
		}
		if ch == '\n' {
			if i == 0 || raw[i-1] != '\r' {
				out = append(out, '\r')
			}
			out = append(out, '\n')
			startOfLine = true
			continue
		}
		out = append(out, ch)
		startOfLine = false
	}
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		out = append(out, '\r', '\n')
	}
	return out
}

func mapLMTPStatusError(code int, msg string) error {
	if code >= 400 && code < 500 {
		return &smtp.TempError{Code: code, Message: msg}
	}
	return &smtp.PermError{Code: code, Message: msg}
}

func (c *lmtpClientConn) sendLine(line string) error {
	if _, err := c.bw.WriteString(line + "\r\n"); err != nil {
		return err
	}
	return c.bw.Flush()
}

func (c *lmtpClientConn) readReply() (int, string, error) {
	code, lines, err := c.readMultiReply()
	if err != nil {
		return 0, "", err
	}
	return code, strings.Join(lines, " "), nil
}

func (c *lmtpClientConn) readMultiReply() (int, []string, error) {
	var lines []string
	for {
		line, err := c.tp.ReadLine()
		if err != nil {
			return 0, nil, err
		}
		if len(line) < 3 {
			return 0, nil, fmt.Errorf("short LMTP reply %q", line)
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil {
			return 0, nil, fmt.Errorf("invalid LMTP reply code %q", line)
		}
		msg := ""
		if len(line) > 4 {
			msg = line[4:]
		}
		lines = append(lines, msg)
		if len(line) == 3 || line[3] == ' ' {
			return code, lines, nil
		}
	}
}
