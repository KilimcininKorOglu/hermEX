package podbridge

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/logging"
	"hermex/internal/observability"
	"hermex/internal/serve"
)

const (
	rpcHTTPTimeout    = 30 * time.Second
	streamHTTPTimeout = 10 * time.Minute
	maxRPCRespBytes   = 32 << 20
)

// Client calls signed internal pod-bridge endpoints on remote homeserver pods.
type Client struct {
	router     *cluster.Router
	secret     []byte
	logger     *logging.Logger
	httpClient *http.Client
	streamHTTP *http.Client
}

// NewClient constructs a pod-bridge client authenticated with internal_pod_secret.
func NewClient(router *cluster.Router, secret []byte, logger *logging.Logger) *Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- inter-pod TLS uses internal self-signed certs and authenticates via HMAC+nonce
	}
	return &Client{
		router:     router,
		secret:     append([]byte(nil), secret...),
		logger:     logger,
		httpClient: &http.Client{Timeout: rpcHTTPTimeout, Transport: tr},
		streamHTTP: &http.Client{Timeout: streamHTTPTimeout, Transport: tr},
	}
}

// IsLocalNode reports whether nodeID executes on this pod rather than remotely.
func (c *Client) IsLocalNode(nodeID int) bool {
	return c == nil || c.router == nil || c.router.IsLocal(nodeID)
}

// Router returns the underlying cluster router attached to this client.
func (c *Client) Router() *cluster.Router {
	if c == nil {
		return nil
	}
	return c.router
}

// ProvisionRemoteMailbox creates a user's mailbox directory on target nodeID.
func (c *Client) ProvisionRemoteMailbox(nodeID int, maildir string) error {
	return c.postNodeJSON(context.Background(), nodeID, PathProvision, PathReq{Path: maildir}, nil)
}

// RemoveRemoteMaildir removes a deleted user's mailbox directory on target nodeID.
func (c *Client) RemoveRemoteMaildir(nodeID int, maildir string) error {
	return c.postNodeJSON(context.Background(), nodeID, PathRemoveDir, PathReq{Path: maildir}, nil)
}

// RemoveRemoteDomainHomedir removes a purged domain's homedir on target nodeID.
func (c *Client) RemoveRemoteDomainHomedir(nodeID int, homedir string) error {
	return c.postNodeJSON(context.Background(), nodeID, PathRemoveDir, PathReq{Path: homedir}, nil)
}

// GetRemoteDelegates returns PrAbDelegates from target userAddr on nodeID.
func (c *Client) GetRemoteDelegates(nodeID int, userAddr string) ([]string, error) {
	var resp DelegatesResp
	req := DelegatesReq{Target: userAddr, Op: "get"}
	if err := c.postNodeJSON(context.Background(), nodeID, PathDelegates, req, &resp); err != nil {
		return nil, err
	}
	return resp.Delegates, nil
}

// SetRemoteDelegates updates PrAbDelegates (and optionally PrAbSendOnBehalf) on nodeID.
func (c *Client) SetRemoteDelegates(nodeID int, userAddr string, delegates []string, syncSendOnBehalf bool) error {
	req := DelegatesReq{
		Target:           userAddr,
		Op:               "set",
		Delegates:        delegates,
		SyncSendOnBehalf: syncSendOnBehalf,
	}
	return c.postNodeJSON(context.Background(), nodeID, PathDelegates, req, nil)
}

// ResolveUserRemote returns (nodeID, true) when email lives on another enabled pod.
func (c *Client) ResolveUserRemote(email string) (int, bool) {
	if c == nil || c.router == nil {
		return 0, false
	}
	dec, ok := c.router.ResolveUser(email)
	if !ok || dec.Local {
		return 0, false
	}
	return dec.NodeID, true
}

// ForwardUserHTTP proxies an already-authenticated HTTP request (such as /mcp/user
// with an opaque Bearer token) to email's assigned homeserver pod, returning true
// if it handled the response (proxied or refused) and false to handle locally.
func (c *Client) ForwardUserHTTP(w http.ResponseWriter, r *http.Request, email string) bool {
	if c == nil || c.router == nil {
		return false
	}
	dec, ok := c.router.ResolveUser(email)
	if !ok || dec.Local {
		return false
	}
	u, errMsg := c.forwardTargetURL(dec)
	if errMsg != "" {
		writeJSONErr(w, http.StatusServiceUnavailable, errMsg)
		return true
	}
	c.proxyUserHTTP(w, r, dec.NodeID, u)
	return true
}

func (c *Client) forwardTargetURL(dec cluster.RouteDecision) (*url.URL, string) {
	targetURL := strings.TrimSpace(dec.Server.InternalHTTPURL)
	if dec.NodeMaintenance || dec.NodeUnhealthy || !dec.HasServer || targetURL == "" || len(c.secret) == 0 {
		return nil, "target mailbox node unavailable"
	}
	u, err := url.Parse(targetURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, "invalid target cluster node endpoint"
	}
	return u, ""
}

func (c *Client) proxyUserHTTP(w http.ResponseWriter, r *http.Request, nodeID int, u *url.URL) {
	inHop, trustedAddr, trusted := cluster.InboundHop(r, c.secret, time.Now())
	if !trusted {
		inHop = 0
		trustedAddr = serve.ClientAddr(r)
	}
	if inHop >= cluster.MaxHops {
		writeJSONErr(w, http.StatusLoopDetected, "inter-pod proxy hop limit exceeded")
		return
	}
	spanCtx, span := observability.StartTraceSpan(r.Context(), "podbridge.proxy_user")
	defer span.End()
	outReq := r.Clone(spanCtx)
	observability.InjectHTTPHeaders(spanCtx, outReq.Header)
	if err := cluster.StampOutboundHTTP(outReq, c.secret, inHop, trustedAddr, time.Now()); err != nil {
		writeJSONErr(w, http.StatusLoopDetected, err.Error())
		return
	}
	if outReq.Header.Get("X-Forwarded-Proto") == "" && r.TLS != nil {
		outReq.Header.Set("X-Forwarded-Proto", "https")
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = pr.In.Host
		},
		Transport:     c.streamHTTP.Transport,
		FlushInterval: -1,
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, pErr error) {
			if c.router != nil && nodeID >= 0 && pErr != nil {
				c.router.RecordNodeFailure(nodeID, pErr.Error())
			}
			writeJSONErr(rw, http.StatusServiceUnavailable, "target mailbox node unreachable")
		},
	}
	rp.ServeHTTP(w, outReq)
}

func writeJSONErr(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(map[string]string{"error": msg}); err != nil {
		return
	}
}

// ResolveDomainRemote returns (nodeID, true) when domain's public store is on another pod.
func (c *Client) ResolveDomainRemote(domain string) (int, bool) {
	if c == nil || c.router == nil {
		return 0, false
	}
	dec, ok := c.router.ResolveDomain(domain)
	if !ok || dec.Local {
		return 0, false
	}
	return dec.NodeID, true
}

// CheckSendAsGrant checks send-as/send-on-behalf permission on a remote target mailbox.
func (c *Client) CheckSendAsGrant(target string, callerIDs []string) (grant string, remote bool) {
	nodeID, isRemote := c.ResolveUserRemote(target)
	if !isRemote {
		return "", false
	}
	var resp SendAsGrantResp
	if err := c.postNodeJSON(context.Background(), nodeID, PathSendAsGrant, SendAsGrantReq{
		Target: target, CallerIDs: callerIDs,
	}, &resp); err != nil {
		c.warn("podbridge.sendas.fail", nodeID, target, err)
		return "none", true
	}
	return resp.Grant, true
}

// FileRemoteSentCopy files a represented Sent Items copy on the remote represented pod.
func (c *Client) FileRemoteSentCopy(from, envelopeFrom string, raw []byte, sent time.Time) (only, remote bool) {
	nodeID, isRemote := c.ResolveUserRemote(from)
	if !isRemote {
		return false, false
	}
	var resp SentCopyResp
	err := c.postNodeJSON(context.Background(), nodeID, PathSentCopy, SentCopyReq{
		From: from, EnvelopeFrom: envelopeFrom, SentUnix: sent.Unix(),
		RawB64: base64.StdEncoding.EncodeToString(raw),
	}, &resp)
	if err != nil {
		c.warn("podbridge.sentcopy.fail", nodeID, from, err)
		return false, true
	}
	return resp.Only, true
}

// QueryFreeBusy retrieves free/busy availability events from a remote user's pod.
func (c *Client) QueryFreeBusy(ctx context.Context, nodeID int, req FreeBusyReq) (FreeBusyResp, error) {
	var resp FreeBusyResp
	err := c.postNodeJSON(ctx, nodeID, PathFreeBusy, req, &resp)
	return resp, err
}

// FetchRemotePublicCalendar queries a user's filtered calendar view from a remote pod.
func (c *Client) FetchRemotePublicCalendar(ctx context.Context, nodeID int, req PublicCalendarReq) (PublicCalendarResp, error) {
	var resp PublicCalendarResp
	err := c.postNodeJSON(ctx, nodeID, PathPublicCalendar, req, &resp)
	return resp, err
}

// GetMailTips retrieves the active OOF tip for a remote recipient.
func (c *Client) GetMailTips(ctx context.Context, nodeID int, target string, now int64) (string, error) {
	resp, err := c.GetMailTipsDetail(ctx, nodeID, target, now)
	return resp.ActiveOOF, err
}

// GetMailTipsDetail retrieves OOF details and receive-quota fullness for a remote recipient.
func (c *Client) GetMailTipsDetail(ctx context.Context, nodeID int, target string, now int64) (MailTipsResp, error) {
	var resp MailTipsResp
	err := c.postNodeJSON(ctx, nodeID, PathMailTips, MailTipsReq{Target: target, NowUnix: now}, &resp)
	return resp, err
}

// GetPhoto fetches PrUserPhoto bytes from a remote user's pod.
func (c *Client) GetPhoto(ctx context.Context, nodeID int, target string) ([]byte, error) {
	var resp PhotoResp
	if err := c.postNodeJSON(ctx, nodeID, PathPhoto, TargetEmailReq{Target: target}, &resp); err != nil {
		return nil, err
	}
	if resp.PhotoB64 == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(resp.PhotoB64)
}

// SetPhoto updates or clears PrUserPhoto bytes on a remote user's pod.
func (c *Client) SetPhoto(ctx context.Context, nodeID int, target string, photo []byte) error {
	var b64 string
	if len(photo) > 0 {
		b64 = base64.StdEncoding.EncodeToString(photo)
	}
	var ack struct{}
	return c.postNodeJSON(ctx, nodeID, PathSetPhoto, SetPhotoReq{Target: target, PhotoB64: b64}, &ack)
}

// GetSmimeCert fetches a remote user's published S/MIME DER certificate bytes.
func (c *Client) GetSmimeCert(ctx context.Context, nodeID int, target string) ([]byte, error) {
	var resp CertResp
	if err := c.postNodeJSON(ctx, nodeID, PathSmimeCert, TargetEmailReq{Target: target}, &resp); err != nil {
		return nil, err
	}
	if resp.CertB64 == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(resp.CertB64)
}

// GetOpenPGPKey fetches a remote user's published OpenPGP ASCII-armored key.
func (c *Client) GetOpenPGPKey(ctx context.Context, nodeID int, target string) (string, error) {
	var resp OpenPGPKeyResp
	if err := c.postNodeJSON(ctx, nodeID, PathOpenPGPKey, TargetEmailReq{Target: target}, &resp); err != nil {
		return "", err
	}
	return resp.PublicKey, nil
}

// RecallMessage deletes an unread recalled message on a remote recipient's pod.
func (c *Client) RecallMessage(ctx context.Context, nodeID int, req RecallReq) (string, error) {
	var resp RecallResp
	if err := c.postNodeJSON(ctx, nodeID, PathRecall, req, &resp); err != nil {
		return "unavailable", err
	}
	return resp.Status, nil
}

// ReleaseQuarantine moves a quarantined message from Junk to Inbox on a remote pod.
func (c *Client) ReleaseQuarantine(ctx context.Context, nodeID int, mailbox string, uid uint32) error {
	var resp QuarantineReleaseResp
	err := c.postNodeJSON(ctx, nodeID, PathQuarantineRelease, QuarantineReleaseReq{
		Mailbox: mailbox, UID: uid,
	}, &resp)
	if err != nil {
		return err
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	return nil
}

// ProbeSharedMailbox checks shared-mailbox permissions on a remote pod.
func (c *Client) ProbeSharedMailbox(ctx context.Context, nodeID int, caller, target string) (SharedProbeResp, error) {
	var resp SharedProbeResp
	err := c.postNodeJSON(ctx, nodeID, PathSharedProbe, SharedProbeReq{Caller: caller, Target: target}, &resp)
	return resp, err
}

// PublicFolderCall invokes a domain public-folder RPC on the hosting pod.
func (c *Client) PublicFolderCall(ctx context.Context, nodeID int, req PublicFolderReq) (PublicFolderResp, error) {
	var resp PublicFolderResp
	err := c.postNodeJSON(ctx, nodeID, PathPublicFolder, req, &resp)
	return resp, err
}

// AdminStore invokes one remote Admin/CLI MailboxStore operation on nodeID.
func (c *Client) AdminStore(ctx context.Context, nodeID int, req AdminStoreReq) (AdminStoreResp, error) {
	var resp AdminStoreResp
	err := c.postNodeJSON(ctx, nodeID, PathAdminStore, req, &resp)
	return resp, err
}

// AdminQuarantine queries or mutates a user's Junk folder on a remote pod.
func (c *Client) AdminQuarantine(ctx context.Context, nodeID int, req AdminQuarantineReq) (AdminQuarantineResp, error) {
	var resp AdminQuarantineResp
	err := c.postNodeJSON(ctx, nodeID, PathAdminQuarantine, req, &resp)
	return resp, err
}

// AdminOps executes a remote maintenance operation on nodeID.
func (c *Client) AdminOps(ctx context.Context, nodeID int, req AdminOpsReq) (AdminOpsResp, error) {
	var resp AdminOpsResp
	err := c.postNodeJSON(ctx, nodeID, PathAdminOps, req, &resp)
	return resp, err
}

// CollectBayes fetches raw Bayes spam/ham counts from nodeID.
func (c *Client) CollectBayes(ctx context.Context, nodeID int) (BayesCollectResp, error) {
	var resp BayesCollectResp
	err := c.postNodeJSON(ctx, nodeID, PathAdminBayesCollect, BayesCollectReq{NodeID: nodeID}, &resp)
	return resp, err
}

// AdminEDiscoverySearch runs a single-store KQL search on a remote backend pod.
func (c *Client) AdminEDiscoverySearch(ctx context.Context, nodeID int, req EDiscoverySearchReq) (EDiscoverySearchResp, error) {
	var resp EDiscoverySearchResp
	err := c.postNodeJSON(ctx, nodeID, PathAdminEDiscoverySearch, req, &resp)
	return resp, err
}

// AdminEDiscoveryItem fetches raw RFC 5322 bytes and state metadata for one item on a remote pod.
func (c *Client) AdminEDiscoveryItem(ctx context.Context, nodeID int, req EDiscoveryItemReq) (EDiscoveryItemResp, error) {
	var resp EDiscoveryItemResp
	err := c.postNodeJSON(ctx, nodeID, PathAdminEDiscoveryItem, req, &resp)
	return resp, err
}

// AdminZAPScan runs Zero-Hour Auto Purge against a single mailbox on a remote backend pod.
func (c *Client) AdminZAPScan(ctx context.Context, nodeID int, req ZAPScanReq) (ZAPScanResp, error) {
	var resp ZAPScanResp
	err := c.postNodeJSON(ctx, nodeID, PathAdminZAPScan, req, &resp)
	return resp, err
}

// AdminZAPRollback reverses one previously remediated ZAP message on a remote backend pod.
func (c *Client) AdminZAPRollback(ctx context.Context, nodeID int, req ZAPRollbackReq) (ZAPRollbackResp, error) {
	var resp ZAPRollbackResp
	err := c.postNodeJSON(ctx, nodeID, PathAdminZAPRollback, req, &resp)
	return resp, err
}

// AdminDrainStatus queries nodeID's local relay spool counters during controlled pod drain.
func (c *Client) AdminDrainStatus(ctx context.Context, nodeID int) (DrainStatusResp, error) {
	var resp DrainStatusResp
	err := c.postNodeJSON(ctx, nodeID, PathAdminDrainStatus, struct{}{}, &resp)
	return resp, err
}

// AdminDrainFlush triggers immediate retry of deferred relay items on nodeID.
func (c *Client) AdminDrainFlush(ctx context.Context, nodeID int) (DrainFlushResp, error) {
	var resp DrainFlushResp
	err := c.postNodeJSON(ctx, nodeID, PathAdminDrainFlush, struct{}{}, &resp)
	return resp, err
}

// postNodeJSON sends a signed JSON POST to target nodeID's InternalHTTPURL and decodes out if non-nil.
func (c *Client) postNodeJSON(ctx context.Context, nodeID int, path string, in, out any) error {
	payload, err := json.Marshal(in)
	if err != nil {
		return err
	}
	start := time.Now()
	resp, err := c.doNodeRequest(ctx, c.httpClient, nodeID, path, bytes.NewReader(payload), "application/json")
	if err != nil {
		c.recordBridgeFailure(nodeID, path, err)
		return err
	}
	defer c.closeBody(resp.Body, path, nodeID)
	if resp.StatusCode != http.StatusOK {
		rErr := readRemoteHTTPError(nodeID, resp.StatusCode, resp.Body)
		if resp.StatusCode >= 500 {
			c.recordBridgeFailure(nodeID, path, rErr)
		}
		return rErr
	}
	c.recordBridgeSuccess(nodeID, path, start)
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxRPCRespBytes)).Decode(out)
}

func isAlwaysRoutableBridgePath(path string) bool {
	switch path {
	case PathAdminHealth, PathAdminDrainStatus, PathAdminDrainFlush,
		PathDAGManifest, PathDAGSyncStream, PathDAGFence, PathDAGPull,
		PathAdminMoveStage, PathAdminMoveCommit, PathAdminMoveAbort:
		return true
	default:
		return false
	}
}

func (c *Client) recordBridgeFailure(nodeID int, path string, err error) {
	if isAlwaysRoutableBridgePath(path) || c == nil || c.router == nil || errors.Is(err, errCircuitOpen) {
		return
	}
	c.router.RecordNodeFailure(nodeID, err.Error())
}

func (c *Client) recordBridgeSuccess(nodeID int, path string, start time.Time) {
	if isAlwaysRoutableBridgePath(path) || c == nil || c.router == nil {
		return
	}
	c.router.RecordNodeSuccess(nodeID, int(time.Since(start).Milliseconds()), false)
}

var errCircuitOpen = errors.New("podbridge: circuit breaker open")

func (c *Client) resolveBridgeEndpoint(nodeID int, path string) (string, error) {
	if c == nil || c.router == nil || len(c.secret) == 0 {
		return "", cluster.ErrNoInternalSecret
	}
	if !isAlwaysRoutableBridgePath(path) && !c.router.IsNodeRoutable(nodeID) {
		return "", fmt.Errorf("%w for node %d", errCircuitOpen, nodeID)
	}
	srv, ok := c.router.Server(nodeID)
	if !ok || strings.TrimSpace(srv.InternalHTTPURL) == "" {
		return "", fmt.Errorf("podbridge: server %d unavailable", nodeID)
	}
	return strings.TrimRight(srv.InternalHTTPURL, "/") + path, nil
}

func (c *Client) doNodeRequest(ctx context.Context, hc *http.Client, nodeID int, path string, body io.Reader, ctype string) (*http.Response, error) {
	endpoint, err := c.resolveBridgeEndpoint(nodeID, path)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return nil, err
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if err := c.stampRequest(req); err != nil {
		return nil, err
	}
	observability.InjectHTTPHeaders(ctx, req.Header)
	return hc.Do(req)
}

func (c *Client) stampRequest(req *http.Request) error {
	if err := cluster.StampOutboundHTTP(req, c.secret, 0, "", time.Now()); err != nil {
		return err
	}
	nonce, err := newNonce()
	if err != nil {
		return err
	}
	req.Header.Set(NonceHeader, nonce)
	return nil
}

func (c *Client) closeBody(rc io.Closer, path string, nodeID int) {
	if err := rc.Close(); err != nil {
		c.warn("podbridge.resp_close.fail", nodeID, path, err)
	}
}

func (c *Client) warn(name string, nodeID int, target string, err error) {
	if c == nil || c.logger == nil || err == nil {
		return
	}
	c.logger.Emit(logging.Event{
		Level: logging.LevelWarn, Subsystem: logging.System, Name: name, User: target,
		Fields: logging.Fields{"node_id": nodeID}, Err: err.Error(),
	})
}

func readRemoteHTTPError(nodeID, status int, body io.Reader) error {
	msg, err := io.ReadAll(io.LimitReader(body, 512))
	if err != nil {
		return fmt.Errorf("podbridge: node %d HTTP %d", nodeID, status)
	}
	return fmt.Errorf("podbridge: node %d HTTP %d: %s", nodeID, status, strings.TrimSpace(string(msg)))
}
