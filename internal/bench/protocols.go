package bench

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"

	"hermex/internal/wbxml"
)

const (
	capCore = "urn:ietf:params:jmap:core"
	capMail = "urn:ietf:params:jmap:mail"
)

type opResult struct {
	bytesRead    int64
	bytesWritten int64
	err          error
}

type protoWorker interface {
	step(ctx context.Context) opResult
	close()
}

func newProtoWorker(proto string, cfg Config, workerID int) protoWorker {
	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	switch proto {
	case ProtoSMTP:
		return &smtpWorker{cfg: cfg, timeout: timeout, workerID: workerID}
	case ProtoIMAP:
		return &imapWorker{cfg: cfg, timeout: timeout, workerID: workerID}
	case ProtoJMAP:
		return &jmapWorker{cfg: cfg, client: newHTTPClient(timeout, cfg.Insecure, false)}
	case ProtoEAS:
		return &easWorker{cfg: cfg, client: newHTTPClient(timeout, cfg.Insecure, false), workerID: workerID}
	case ProtoEWS:
		return &ewsWorker{cfg: cfg, client: newHTTPClient(timeout, cfg.Insecure, false)}
	case ProtoWebmail:
		return &webmailWorker{cfg: cfg, client: newHTTPClient(timeout, cfg.Insecure, true)}
	default:
		return nil
	}
}

func newHTTPClient(timeout time.Duration, insecure, withJar bool) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: insecure, MinVersion: tls.VersionTLS12}, // #nosec G402 -- operator-controlled --insecure flag for local test certs
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     30 * time.Second,
	}
	var jar http.CookieJar
	if withJar {
		j, err := cookiejar.New(nil)
		if err == nil {
			jar = j
		}
	}
	return &http.Client{Timeout: timeout, Transport: tr, Jar: jar}
}

func dialMailConn(ctx context.Context, rawAddr string, defaultTLSPort string, insecure bool, timeout time.Duration) (net.Conn, bool, error) {
	addr, useTLS := normalizeMailAddr(rawAddr, defaultTLSPort)
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, false, err
	}
	if !useTLS {
		return conn, false, nil
	}
	host, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		host = addr
	}
	tconn := tls.Client(conn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: insecure, // #nosec G402 -- operator-controlled --insecure flag for local test certs
		MinVersion:         tls.VersionTLS12,
	})
	if err := tconn.HandshakeContext(ctx); err != nil {
		cErr := conn.Close()
		return nil, true, errors.Join(err, cErr)
	}
	return tconn, true, nil
}

func normalizeMailAddr(raw, tlsPort string) (string, bool) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "smtps://") {
		return strings.TrimPrefix(s, "smtps://"), true
	}
	if strings.HasPrefix(s, "smtp://") {
		return strings.TrimPrefix(s, "smtp://"), false
	}
	if strings.HasPrefix(s, "imaps://") {
		return strings.TrimPrefix(s, "imaps://"), true
	}
	if strings.HasPrefix(s, "imap://") {
		return strings.TrimPrefix(s, "imap://"), false
	}
	_, port, err := net.SplitHostPort(s)
	if err == nil && port == tlsPort {
		return s, true
	}
	return s, false
}

func readSMTPResp(r *bufio.Reader) (int, int64, bool, error) {
	var total int64
	hasStartTLS := false
	code := 0
	for {
		line, err := r.ReadString('\n')
		total += int64(len(line))
		if err != nil {
			return code, total, hasStartTLS, err
		}
		if len(line) < 4 {
			return 0, total, hasStartTLS, fmt.Errorf("short SMTP reply %q", strings.TrimSpace(line))
		}
		c, pErr := strconv.Atoi(line[:3])
		if pErr != nil {
			return 0, total, hasStartTLS, fmt.Errorf("invalid SMTP reply code %q", line[:3])
		}
		code = c
		if strings.Contains(strings.ToUpper(line), "STARTTLS") {
			hasStartTLS = true
		}
		if line[3] == ' ' {
			return code, total, hasStartTLS, nil
		}
	}
}

type smtpWorker struct {
	cfg      Config
	timeout  time.Duration
	workerID int
}

func (w *smtpWorker) close() {}

func (w *smtpWorker) step(ctx context.Context) opResult {
	conn, isTLS, err := dialMailConn(ctx, w.cfg.SMTPAddr, "465", w.cfg.Insecure, w.timeout)
	if err != nil {
		return opResult{err: err}
	}
	defer closeNetConn(conn)
	if dErr := conn.SetDeadline(stepDeadline(ctx, w.timeout)); dErr != nil {
		return opResult{err: dErr}
	}
	br := bufio.NewReader(conn)
	var rb, wb int64
	conn, br, rb, err = w.smtpHandshake(ctx, conn, br, isTLS, &wb)
	if err != nil {
		return opResult{bytesRead: rb, bytesWritten: wb, err: err}
	}
	n, err := w.smtpAction(conn, br, &wb)
	rb += n
	if err != nil {
		return opResult{bytesRead: rb, bytesWritten: wb, err: err}
	}
	_, n, _, qErr := smtpCmd(conn, br, "QUIT\r\n", &wb)
	rb += n
	if qErr != nil {
		return opResult{bytesRead: rb, bytesWritten: wb}
	}
	return opResult{bytesRead: rb, bytesWritten: wb}
}

func (w *smtpWorker) smtpHandshake(ctx context.Context, conn net.Conn, br *bufio.Reader, isTLS bool, wb *int64) (net.Conn, *bufio.Reader, int64, error) {
	var rb int64
	code, n, _, err := readSMTPResp(br)
	rb += n
	if err != nil || code != 220 {
		return conn, br, rb, smtpErr(code, err, "greeting")
	}
	code, n, startTLS, err := smtpCmd(conn, br, "EHLO bench.local\r\n", wb)
	rb += n
	if err != nil || code != 250 {
		return conn, br, rb, smtpErr(code, err, "EHLO")
	}
	if !isTLS && startTLS {
		conn, br, n, err = w.upgradeSMTPSTARTTLS(ctx, conn, br, wb)
		rb += n
		if err != nil {
			return conn, br, rb, err
		}
	}
	return conn, br, rb, nil
}

func (w *smtpWorker) smtpAction(conn net.Conn, br *bufio.Reader, wb *int64) (int64, error) {
	var rb int64
	if w.cfg.User != "" && w.cfg.Password != "" {
		n, err := w.smtpAuthPlain(conn, br, wb)
		rb += n
		if err != nil {
			return rb, err
		}
	}
	if w.cfg.AllowWrite {
		n, err := w.smtpSendOne(conn, br, wb)
		return rb + n, err
	}
	code, n, _, err := smtpCmd(conn, br, "NOOP\r\n", wb)
	rb += n
	if err != nil || code != 250 {
		return rb, smtpErr(code, err, "NOOP")
	}
	return rb, nil
}

func (w *smtpWorker) upgradeSMTPSTARTTLS(ctx context.Context, conn net.Conn, br *bufio.Reader, wb *int64) (net.Conn, *bufio.Reader, int64, error) {
	code, rb, _, err := smtpCmd(conn, br, "STARTTLS\r\n", wb)
	if err != nil || code != 220 {
		return conn, br, rb, smtpErr(code, err, "STARTTLS")
	}
	addr, _ := normalizeMailAddr(w.cfg.SMTPAddr, "465")
	host, _, sErr := net.SplitHostPort(addr)
	if sErr != nil {
		host = addr
	}
	tconn := tls.Client(conn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: w.cfg.Insecure, // #nosec G402 -- operator-controlled --insecure flag for local test certs
		MinVersion:         tls.VersionTLS12,
	})
	if err := tconn.HandshakeContext(ctx); err != nil {
		return conn, br, rb, err
	}
	nbr := bufio.NewReader(tconn)
	code, n, _, err := smtpCmd(tconn, nbr, "EHLO bench.local\r\n", wb)
	rb += n
	if err != nil || code != 250 {
		return tconn, nbr, rb, smtpErr(code, err, "EHLO after STARTTLS")
	}
	return tconn, nbr, rb, nil
}

func (w *smtpWorker) smtpAuthPlain(conn net.Conn, br *bufio.Reader, wb *int64) (int64, error) {
	tok := base64.StdEncoding.EncodeToString([]byte("\x00" + w.cfg.User + "\x00" + w.cfg.Password))
	code, rb, _, err := smtpCmd(conn, br, "AUTH PLAIN "+tok+"\r\n", wb)
	if err != nil || code != 235 {
		return rb, smtpErr(code, err, "AUTH PLAIN")
	}
	return rb, nil
}

func (w *smtpWorker) smtpSendOne(conn net.Conn, br *bufio.Reader, wb *int64) (int64, error) {
	var rb int64
	code, n, _, err := smtpCmd(conn, br, "MAIL FROM:<"+w.cfg.From+">\r\n", wb)
	rb += n
	if err != nil || code != 250 {
		return rb, smtpErr(code, err, "MAIL FROM")
	}
	code, n, _, err = smtpCmd(conn, br, "RCPT TO:<"+w.cfg.To+">\r\n", wb)
	rb += n
	if err != nil || code != 250 {
		return rb, smtpErr(code, err, "RCPT TO")
	}
	code, n, _, err = smtpCmd(conn, br, "DATA\r\n", wb)
	rb += n
	if err != nil || code != 354 {
		return rb, smtpErr(code, err, "DATA")
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: hermEX bench %s\r\nX-Hermex-Bench-Run: %s\r\n\r\nSynthetic benchmark payload.\r\n.\r\n",
		w.cfg.From, w.cfg.To, w.cfg.RunID, w.cfg.RunID)
	code, n, _, err = smtpCmd(conn, br, msg, wb)
	rb += n
	if err != nil || code != 250 {
		return rb, smtpErr(code, err, "DATA body")
	}
	return rb, nil
}

func smtpCmd(conn net.Conn, br *bufio.Reader, cmd string, wb *int64) (int, int64, bool, error) {
	nw, err := io.WriteString(conn, cmd)
	*wb += int64(nw)
	if err != nil {
		return 0, 0, false, err
	}
	return readSMTPResp(br)
}

func smtpErr(code int, err error, step string) error {
	if err != nil {
		return fmt.Errorf("smtp %s: %w", step, err)
	}
	return fmt.Errorf("smtp %s unexpected code %d", step, code)
}

type imapWorker struct {
	cfg      Config
	timeout  time.Duration
	workerID int
}

func (w *imapWorker) close() {}

func (w *imapWorker) step(ctx context.Context) opResult {
	conn, isTLS, err := dialMailConn(ctx, w.cfg.IMAPAddr, "993", w.cfg.Insecure, w.timeout)
	if err != nil {
		return opResult{err: err}
	}
	defer closeNetConn(conn)
	if dErr := conn.SetDeadline(stepDeadline(ctx, w.timeout)); dErr != nil {
		return opResult{err: dErr}
	}
	br := bufio.NewReader(conn)
	var rb, wb int64
	conn, br, rb, err = w.imapGreetAndTLS(ctx, conn, br, isTLS, &wb)
	if err != nil {
		return opResult{bytesRead: rb, bytesWritten: wb, err: err}
	}
	n, err := w.imapLoginAndProbe(conn, br, &wb)
	rb += n
	if err != nil {
		return opResult{bytesRead: rb, bytesWritten: wb, err: err}
	}
	ln, lErr := imapTagCmd(conn, br, "a4", "a4 LOGOUT\r\n", &wb)
	rb += ln
	if lErr != nil {
		return opResult{bytesRead: rb, bytesWritten: wb}
	}
	return opResult{bytesRead: rb, bytesWritten: wb}
}

func (w *imapWorker) imapGreetAndTLS(ctx context.Context, conn net.Conn, br *bufio.Reader, isTLS bool, wb *int64) (net.Conn, *bufio.Reader, int64, error) {
	greet, gErr := br.ReadString('\n')
	rb := int64(len(greet))
	if gErr != nil {
		return conn, br, rb, fmt.Errorf("imap greeting failed: %w", gErr)
	}
	if !strings.HasPrefix(greet, "* OK") {
		return conn, br, rb, fmt.Errorf("imap greeting rejected: %s", strings.TrimSpace(greet))
	}
	if !isTLS && strings.Contains(strings.ToUpper(greet), "STARTTLS") {
		return w.upgradeIMAPSTARTTLS(ctx, conn, br, rb, wb)
	}
	return conn, br, rb, nil
}

func (w *imapWorker) imapLoginAndProbe(conn net.Conn, br *bufio.Reader, wb *int64) (int64, error) {
	login := fmt.Sprintf("a1 LOGIN %s %s\r\n", quoteIMAP(w.cfg.User), quoteIMAP(w.cfg.Password))
	n, err := imapTagCmd(conn, br, "a1", login, wb)
	if err != nil {
		return n, err
	}
	n2, err2 := w.imapProbeFolder(conn, br, wb)
	return n + n2, err2
}

func (w *imapWorker) upgradeIMAPSTARTTLS(ctx context.Context, conn net.Conn, br *bufio.Reader, rb int64, wb *int64) (net.Conn, *bufio.Reader, int64, error) {
	n, err := imapTagCmd(conn, br, "t1", "t1 STARTTLS\r\n", wb)
	rb += n
	if err != nil {
		return conn, br, rb, err
	}
	addr, _ := normalizeMailAddr(w.cfg.IMAPAddr, "993")
	host, _, sErr := net.SplitHostPort(addr)
	if sErr != nil {
		host = addr
	}
	tconn := tls.Client(conn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: w.cfg.Insecure, // #nosec G402 -- operator-controlled --insecure flag for local test certs
		MinVersion:         tls.VersionTLS12,
	})
	if err := tconn.HandshakeContext(ctx); err != nil {
		return conn, br, rb, err
	}
	return tconn, bufio.NewReader(tconn), rb, nil
}

func (w *imapWorker) imapProbeFolder(conn net.Conn, br *bufio.Reader, wb *int64) (int64, error) {
	var rb int64
	sel := "a2 EXAMINE INBOX\r\n"
	if w.cfg.AllowWrite {
		sel = "a2 SELECT INBOX\r\n"
	}
	n, err := imapTagCmd(conn, br, "a2", sel, wb)
	rb += n
	if err != nil {
		return rb, err
	}
	n, err = imapTagCmd(conn, br, "a3", "a3 STATUS INBOX (MESSAGES RECENT UNSEEN)\r\n", wb)
	rb += n
	return rb, err
}

func imapTagCmd(conn net.Conn, br *bufio.Reader, tag, cmd string, wb *int64) (int64, error) {
	nw, err := io.WriteString(conn, cmd)
	*wb += int64(nw)
	if err != nil {
		return 0, err
	}
	var rb int64
	prefix := tag + " "
	for {
		line, rErr := br.ReadString('\n')
		rb += int64(len(line))
		if rErr != nil {
			return rb, rErr
		}
		if strings.HasPrefix(line, prefix) {
			if strings.HasPrefix(line, prefix+"OK") {
				return rb, nil
			}
			return rb, fmt.Errorf("imap %s failed: %s", tag, strings.TrimSpace(line))
		}
	}
}

func quoteIMAP(s string) string {
	esc := strings.ReplaceAll(s, "\\", "\\\\")
	esc = strings.ReplaceAll(esc, "\"", "\\\"")
	return `"` + esc + `"`
}

type jmapWorker struct {
	cfg       Config
	client    *http.Client
	accountID string
}

func (w *jmapWorker) close() {
	w.client.CloseIdleConnections()
}

func (w *jmapWorker) step(ctx context.Context) opResult {
	var rb, wb int64
	if w.accountID == "" {
		id, n, err := w.loadSession(ctx)
		rb += n
		if err != nil {
			return opResult{bytesRead: rb, err: err}
		}
		w.accountID = id
	}
	payload, err := json.Marshal(map[string]any{
		"using": []string{capCore, capMail},
		"methodCalls": []any{
			[]any{"Mailbox/get", map[string]any{"accountId": w.accountID}, "m1"},
			[]any{"Email/query", map[string]any{"accountId": w.accountID, "limit": 20}, "e1"},
		},
	})
	if err != nil {
		return opResult{bytesRead: rb, err: err}
	}
	wb += int64(len(payload))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(w.cfg.HTTPURL, "/")+"/jmap/api", bytes.NewReader(payload))
	if err != nil {
		return opResult{bytesRead: rb, bytesWritten: wb, err: err}
	}
	req.SetBasicAuth(w.cfg.User, w.cfg.Password)
	req.Header.Set("Content-Type", "application/json")
	st, body, err := doReadBody(w.client, req)
	rb += int64(len(body))
	if err != nil || st != http.StatusOK {
		return opResult{bytesRead: rb, bytesWritten: wb, err: httpErr("jmap api", st, err)}
	}
	return opResult{bytesRead: rb, bytesWritten: wb}
}

func (w *jmapWorker) loadSession(ctx context.Context) (string, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(w.cfg.HTTPURL, "/")+"/jmap/session", nil)
	if err != nil {
		return "", 0, err
	}
	req.SetBasicAuth(w.cfg.User, w.cfg.Password)
	st, body, err := doReadBody(w.client, req)
	if err != nil || st != http.StatusOK {
		return "", int64(len(body)), httpErr("jmap session", st, err)
	}
	var sess struct {
		PrimaryAccounts map[string]string `json:"primaryAccounts"`
	}
	if uErr := json.Unmarshal(body, &sess); uErr != nil {
		return "", int64(len(body)), uErr
	}
	id := sess.PrimaryAccounts[capMail]
	if id == "" {
		return "", int64(len(body)), errors.New("jmap session missing mail primaryAccount")
	}
	return id, int64(len(body)), nil
}

type easWorker struct {
	cfg       Config
	client    *http.Client
	workerID  int
	policyKey string
}

func (w *easWorker) close() {
	w.client.CloseIdleConnections()
}

func (w *easWorker) step(ctx context.Context) opResult {
	st, rb, wb, err := w.postEASFolderSync(ctx)
	if err == nil && st == 449 {
		pr, pw, pErr := w.provisionPolicyKey(ctx)
		rb += pr
		wb += pw
		if pErr != nil {
			return opResult{bytesRead: rb, bytesWritten: wb, err: pErr}
		}
		st2, rb2, wb2, err2 := w.postEASFolderSync(ctx)
		st = st2
		rb += rb2
		wb += wb2
		err = err2
	}
	if err != nil || st != http.StatusOK {
		return opResult{bytesRead: rb, bytesWritten: wb, err: httpErr("eas FolderSync", st, err)}
	}
	return opResult{bytesRead: rb, bytesWritten: wb}
}

func (w *easWorker) postEASFolderSync(ctx context.Context) (int, int64, int64, error) {
	body := wbxml.Marshal(wbxml.Elem(wbxml.FHFolderSync, wbxml.Str(wbxml.FHSyncKey, "0")))
	st, respBody, err := w.postEASCommand(ctx, "FolderSync", body)
	return st, int64(len(respBody)), int64(len(body)), err
}

func (w *easWorker) postEASCommand(ctx context.Context, cmd string, body []byte) (int, []byte, error) {
	q := url.Values{
		"Cmd":        {cmd},
		"User":       {w.cfg.User},
		"DeviceId":   {fmt.Sprintf("hermexbench%d", w.workerID)},
		"DeviceType": {"Bench"},
	}
	endpoint := strings.TrimRight(w.cfg.HTTPURL, "/") + "/Microsoft-Server-ActiveSync?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.SetBasicAuth(w.cfg.User, w.cfg.Password)
	req.Header.Set("Content-Type", "application/vnd.ms-sync.wbxml")
	req.Header.Set("MS-ASProtocolVersion", "16.1")
	if w.policyKey != "" {
		req.Header.Set("X-MS-PolicyKey", w.policyKey)
	}
	return doReadBody(w.client, req)
}

func (w *easWorker) provisionPolicyKey(ctx context.Context) (int64, int64, error) {
	phase1 := wbxml.Marshal(wbxml.Elem(
		wbxml.PVProvision,
		wbxml.Elem(wbxml.PVPolicies, wbxml.Elem(wbxml.PVPolicy, wbxml.Str(wbxml.PVPolicyType, "MS-EAS-Provisioning-WBXML"))),
	))
	st, body, err := w.postEASCommand(ctx, "Provision", phase1)
	rb, wb := int64(len(body)), int64(len(phase1))
	if err != nil || st != http.StatusOK {
		return rb, wb, httpErr("eas Provision phase1", st, err)
	}
	tempKey, err := extractEASPolicyKey(body)
	if err != nil {
		return rb, wb, err
	}
	phase2 := wbxml.Marshal(wbxml.Elem(
		wbxml.PVProvision,
		wbxml.Elem(wbxml.PVPolicies, wbxml.Elem(
			wbxml.PVPolicy,
			wbxml.Str(wbxml.PVPolicyType, "MS-EAS-Provisioning-WBXML"),
			wbxml.Str(wbxml.PVPolicyKey, tempKey),
			wbxml.Str(wbxml.PVStatus, "1"),
		)),
	))
	st2, body2, err2 := w.postEASCommand(ctx, "Provision", phase2)
	rb += int64(len(body2))
	wb += int64(len(phase2))
	if err2 != nil || st2 != http.StatusOK {
		return rb, wb, httpErr("eas Provision phase2", st2, err2)
	}
	finalKey, err := extractEASPolicyKey(body2)
	if err != nil {
		return rb, wb, err
	}
	w.policyKey = finalKey
	return rb, wb, nil
}

func extractEASPolicyKey(raw []byte) (string, error) {
	root, err := wbxml.Unmarshal(raw)
	if err != nil {
		return "", fmt.Errorf("eas Provision decode: %w", err)
	}
	pols := root.Child(wbxml.PVPolicies)
	if pols == nil {
		return "", errors.New("eas Provision missing Policies")
	}
	pol := pols.Child(wbxml.PVPolicy)
	if pol == nil {
		return "", errors.New("eas Provision missing Policy")
	}
	key := pol.ChildText(wbxml.PVPolicyKey)
	if key == "" {
		return "", errors.New("eas Provision missing PolicyKey")
	}
	return key, nil
}

type ewsWorker struct {
	cfg    Config
	client *http.Client
}

func (w *ewsWorker) close() {
	w.client.CloseIdleConnections()
}

var ewsGetFolderSOAP = []byte(`<?xml version="1.0" encoding="utf-8"?>` +
	`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" ` +
	`xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" ` +
	`xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">` +
	`<soap:Header><t:RequestServerVersion Version="Exchange2016"/></soap:Header>` +
	`<soap:Body><m:GetFolder><m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape>` +
	`<m:FolderIds><t:DistinguishedFolderId Id="inbox"/></m:FolderIds></m:GetFolder></soap:Body></soap:Envelope>`)

func (w *ewsWorker) step(ctx context.Context) opResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(w.cfg.HTTPURL, "/")+"/ews/exchange.asmx", bytes.NewReader(ewsGetFolderSOAP))
	if err != nil {
		return opResult{bytesWritten: int64(len(ewsGetFolderSOAP)), err: err}
	}
	req.SetBasicAuth(w.cfg.User, w.cfg.Password)
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	st, body, err := doReadBody(w.client, req)
	if err != nil || st != http.StatusOK {
		return opResult{bytesRead: int64(len(body)), bytesWritten: int64(len(ewsGetFolderSOAP)), err: httpErr("ews GetFolder", st, err)}
	}
	if !bytes.Contains(body, []byte("NoError")) {
		return opResult{bytesRead: int64(len(body)), bytesWritten: int64(len(ewsGetFolderSOAP)), err: errors.New("ews GetFolder did not return NoError")}
	}
	return opResult{bytesRead: int64(len(body)), bytesWritten: int64(len(ewsGetFolderSOAP))}
}

type webmailWorker struct {
	cfg       Config
	client    *http.Client
	loggedIn  bool
	csrfToken string
}

func (w *webmailWorker) close() {
	if w.loggedIn {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(w.cfg.HTTPURL, "/")+"/api/v1/auth/logout", nil)
		if err == nil {
			if w.csrfToken != "" {
				req.Header.Set("X-CSRF-Token", w.csrfToken)
			}
			if _, _, lErr := doReadBody(w.client, req); lErr != nil {
				log.Printf("bench: webmail logout failed: %v", lErr)
			}
		}
	}
	w.client.CloseIdleConnections()
}

func (w *webmailWorker) step(ctx context.Context) opResult {
	var rb, wb int64
	if !w.loggedIn {
		nr, nw, err := w.login(ctx)
		rb += nr
		wb += nw
		if err != nil {
			return opResult{bytesRead: rb, bytesWritten: wb, err: err}
		}
	}
	st, body, err := w.getPath(ctx, "/api/v1/mailboxes")
	rb += int64(len(body))
	if st == http.StatusUnauthorized {
		w.loggedIn = false
	}
	if err != nil || st != http.StatusOK {
		return opResult{bytesRead: rb, bytesWritten: wb, err: httpErr("webmail mailboxes", st, err)}
	}
	st2, body2, err2 := w.getPath(ctx, "/api/v1/mail/inbox?limit=20")
	rb += int64(len(body2))
	if st2 == http.StatusUnauthorized {
		w.loggedIn = false
	}
	if err2 != nil || st2 != http.StatusOK {
		return opResult{bytesRead: rb, bytesWritten: wb, err: httpErr("webmail inbox", st2, err2)}
	}
	return opResult{bytesRead: rb, bytesWritten: wb}
}

func (w *webmailWorker) login(ctx context.Context) (int64, int64, error) {
	payload, err := json.Marshal(map[string]string{
		"email":    w.cfg.User,
		"password": w.cfg.Password,
	})
	if err != nil {
		return 0, 0, err
	}
	u := strings.TrimRight(w.cfg.HTTPURL, "/") + "/api/v1/auth/login"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return 0, int64(len(payload)), err
	}
	req.Header.Set("Content-Type", "application/json")
	st, body, err := doReadBody(w.client, req)
	if err != nil || st != http.StatusOK {
		return int64(len(body)), int64(len(payload)), httpErr("webmail login", st, err)
	}
	w.loggedIn = true
	w.extractCSRF(u)
	return int64(len(body)), int64(len(payload)), nil
}

func (w *webmailWorker) extractCSRF(rawURL string) {
	if w.client.Jar == nil {
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	for _, c := range w.client.Jar.Cookies(u) {
		if strings.Contains(strings.ToLower(c.Name), "csrf") {
			w.csrfToken = c.Value
			return
		}
	}
}

func (w *webmailWorker) getPath(ctx context.Context, path string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(w.cfg.HTTPURL, "/")+path, nil)
	if err != nil {
		return 0, nil, err
	}
	return doReadBody(w.client, req)
}

func doReadBody(client *http.Client, req *http.Request) (status int, body []byte, err error) {
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
	}()
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, body, rErr
}

func httpErr(step string, status int, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	return fmt.Errorf("%s unexpected status %d", step, status)
}

func closeNetConn(conn net.Conn) {
	if conn == nil {
		return
	}
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("bench: close conn: %v", err)
	}
}

func stepDeadline(ctx context.Context, timeout time.Duration) time.Time {
	dl := time.Now().Add(timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		return ctxDL
	}
	return dl
}
