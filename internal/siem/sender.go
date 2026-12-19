package siem

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

// SendBatch delivers a non-empty batch of audit events to sink using its configured transport.
func SendBatch(ctx context.Context, sink directory.SIEMSink, host string, events []directory.AuditEvent) error {
	if len(events) == 0 {
		return nil
	}
	if err := ValidateSinkConfig(sink); err != nil {
		return err
	}
	if sink.Kind == directory.SIEMKindSplunkHEC {
		return sendSplunkHECBatch(ctx, sink, host, events)
	}
	return sendSyslogTLSBatch(ctx, sink, host, events)
}

// SendTest dispatches one synthetic audit event to verify connectivity, TLS/mTLS, and auth.
func SendTest(ctx context.Context, sink directory.SIEMSink, host string) error {
	ev := directory.AuditEvent{
		ID:            0,
		OccurredAt:    time.Now().Unix(),
		Source:        directory.AuditSourceAdminAPI,
		Category:      "audit",
		Action:        "siem.test",
		Outcome:       directory.AuditOutcomeSuccess,
		Actor:         "system",
		ActorType:     directory.AuditActorSystem,
		TargetType:    "siem_sink",
		Target:        sink.Name,
		DetailsJSON:   `{"test":true}`,
		CorrelationID: fmt.Sprintf("siem-test-%d", time.Now().UnixNano()),
	}
	return SendBatch(ctx, sink, host, []directory.AuditEvent{ev})
}

func sendSyslogTLSBatch(ctx context.Context, sink directory.SIEMSink, host string, events []directory.AuditEvent) error {
	targetHost, _, err := net.SplitHostPort(strings.TrimSpace(sink.Endpoint))
	if err != nil {
		return err
	}
	tlsCfg, err := buildSinkTLSConfig(sink, targetHost)
	if err != nil {
		return err
	}
	dialFn := ssrfguard.GuardedDial(sink.AllowInternal)
	rawConn, err := dialFn(ctx, "tcp", strings.TrimSpace(sink.Endpoint))
	if err != nil {
		return err
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := setConnDeadlineFromCtx(ctx, tlsConn, ssrfguard.PostTimeout); err != nil {
		return errors.Join(err, tlsConn.Close())
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return errors.Join(err, tlsConn.Close())
	}
	writeErr := writeSyslogFrames(tlsConn, sink, host, events)
	closeErr := tlsConn.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func setConnDeadlineFromCtx(ctx context.Context, conn net.Conn, fallback time.Duration) error {
	if dl, ok := ctx.Deadline(); ok {
		return conn.SetDeadline(dl)
	}
	return conn.SetDeadline(time.Now().Add(fallback))
}

func writeSyslogFrames(conn net.Conn, sink directory.SIEMSink, host string, events []directory.AuditEvent) error {
	for i := range events {
		wire := FormatSyslogWireMessage(sink, events[i], host)
		frame := FrameSyslogMessage(wire, sink.Framing)
		if err := writeAllBytes(conn, frame); err != nil {
			return err
		}
	}
	return nil
}

func writeAllBytes(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func sendSplunkHECBatch(ctx context.Context, sink directory.SIEMSink, host string, events []directory.AuditEvent) error {
	u, err := url.Parse(strings.TrimSpace(sink.Endpoint))
	if err != nil {
		return err
	}
	tlsCfg, err := buildSinkTLSConfig(sink, u.Hostname())
	if err != nil {
		return err
	}
	body, err := marshalSplunkHECBatch(sink, host, events)
	if err != nil {
		return err
	}
	client := buildSplunkHTTPClient(sink.AllowInternal, tlsCfg)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sink.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Splunk "+sink.HECToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "hermEX-SIEM/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return verifySplunkHECResponse(resp)
}

func marshalSplunkHECBatch(sink directory.SIEMSink, host string, events []directory.AuditEvent) ([]byte, error) {
	var buf []byte
	for i := range events {
		line, err := FormatSplunkHECEvent(sink, events[i], host)
		if err != nil {
			return nil, err
		}
		buf = append(buf, line...)
		buf = append(buf, '\n')
	}
	return buf, nil
}

func buildSplunkHTTPClient(allowInternal bool, tlsCfg *tls.Config) *http.Client {
	return &http.Client{
		Timeout: ssrfguard.PostTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("siem: redirects are not followed")
		},
		Transport: &http.Transport{
			DialContext:         ssrfguard.GuardedDial(allowInternal),
			TLSClientConfig:     tlsCfg,
			TLSHandshakeTimeout: ssrfguard.DialTimeout,
			DisableKeepAlives:   true,
		},
	}
}

func verifySplunkHECResponse(resp *http.Response) error {
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1024))
	closeErr := resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("siem: splunk hec status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	var hecResp struct {
		Text string `json:"text"`
		Code *int   `json:"code"`
	}
	if len(bytes.TrimSpace(raw)) > 0 && json.Unmarshal(raw, &hecResp) == nil && hecResp.Code != nil && *hecResp.Code != 0 {
		return fmt.Errorf("siem: splunk hec code %d: %s", *hecResp.Code, hecResp.Text)
	}
	return nil
}
