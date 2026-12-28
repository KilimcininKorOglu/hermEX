package mta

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
	"strings"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/podbridge"
	"hermex/internal/sieve"
	"hermex/internal/smtp"
)

const (
	// ClusterDeliverPath is the signed internal HTTP path for remote mailbox delivery.
	ClusterDeliverPath = "/_internal/cluster/deliver"
	// ClusterQuotaPath is the signed internal HTTP path for remote mailbox quota queries.
	ClusterQuotaPath = "/_internal/cluster/quota-check"

	maxClusterBodyBytes = 64 << 20
	maxQuotaBodyBytes   = 16 << 10
	clusterHTTPTimeout  = 5 * time.Second
)

type routeResolver interface {
	ResolveRoute(address string) (maildir string, homeserver int, ok bool)
}

type clusterRuntime struct {
	router   *cluster.Router
	secret   []byte
	hostname string
	logger   *logging.Logger
	client   *http.Client
}

var (
	clusterHook   atomic.Pointer[clusterRuntime]
	podBridgeHook atomic.Pointer[podbridge.Client]
)

// EnablePodBridge installs the shared pod-bridge client for cross-pod represented Sent Items copies.
func EnablePodBridge(cl *podbridge.Client) {
	podBridgeHook.Store(cl)
}

// DisablePodBridge clears the pod-bridge client for test cleanup.
func DisablePodBridge() {
	podBridgeHook.Store(nil)
}

// EnableClusterDelivery installs the shared cluster router and HMAC secret used
// by MTA delivery and quota checks across nodes.
func EnableClusterDelivery(router *cluster.Router, secret []byte, logger *logging.Logger) {
	EnableClusterDeliveryWithHostname(router, secret, "", logger)
}

// EnableClusterDeliveryWithHostname installs the shared cluster router, HMAC
// secret, and local LHLO hostname for cross-pod LMTP hops with HTTP fallback.
func EnableClusterDeliveryWithHostname(router *cluster.Router, secret []byte, hostname string, logger *logging.Logger) {
	if router == nil {
		clusterHook.Store(nil)
		return
	}
	rt := &clusterRuntime{
		router:   router,
		secret:   append([]byte(nil), secret...),
		hostname: strings.TrimSpace(hostname),
		logger:   logger,
		client: &http.Client{
			Timeout: clusterHTTPTimeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- internal inter-pod HTTP hop authenticates via signed HMAC headers
			},
		},
	}
	clusterHook.Store(rt)
}

// DisableClusterDelivery clears the package cluster runtime for test cleanup.
func DisableClusterDelivery() {
	clusterHook.Store(nil)
}

// DeliverItem describes one resolved recipient payload sent to its target pod.
type DeliverItem struct {
	Address       string `json:"address"`
	RawB64        string `json:"raw_b64"`
	StoredB64     string `json:"stored_b64,omitempty"`
	Folder        int64  `json:"folder"`
	CatchAll      bool   `json:"catch_all,omitempty"`
	TargetMailbox string `json:"target_mailbox,omitempty"`
	TargetFolder  string `json:"target_folder,omitempty"`
	TargetNode    int    `json:"target_node"`
	SpamTested    bool   `json:"spam_tested,omitempty"`
	SpamScore     int    `json:"spam_score,omitempty"`
	SpamThreshold int    `json:"spam_threshold,omitempty"`
	SpamFlag      bool   `json:"spam_flag,omitempty"`
	VirusTested   bool   `json:"virus_tested,omitempty"`
	VirusLevel    int    `json:"virus_level,omitempty"`
	TraceID       string `json:"trace_id,omitempty"`
	Traceparent   string `json:"traceparent,omitempty"`
	Tracestate    string `json:"tracestate,omitempty"`
}

// DeliverRequest batches deliveries bound for a single remote backend pod.
type DeliverRequest struct {
	From        string        `json:"from"`
	ReceivedAt  int64         `json:"received_at"`
	Traceparent string        `json:"traceparent,omitempty"`
	Tracestate  string        `json:"tracestate,omitempty"`
	Items       []DeliverItem `json:"items"`
}

// QuotaCheckRequest asks a remote backend pod whether an address is over quota.
type QuotaCheckRequest struct {
	Address    string `json:"address"`
	Kind       string `json:"kind"` // "receive" or "send"
	TargetNode int    `json:"target_node"`
}

func resolveDeliveryTarget(accounts directory.Accounts, addr string) (target, bool) {
	if accounts == nil {
		return target{}, false
	}
	if rt := clusterHook.Load(); rt != nil && rt.router != nil {
		if _, ok := accounts.(routeResolver); ok {
			if dec, found := rt.router.ResolveUser(addr); found {
				return target{
					addr:       addr,
					path:       dec.Maildir,
					homeserver: dec.NodeID,
					remote:     !dec.Local,
				}, true
			}
			if rt.router.EdgeOnly() {
				return target{}, false
			}
		}
	}
	path, ok := accounts.Resolve(addr)
	if !ok {
		return target{}, false
	}
	return target{addr: addr, path: path}, true
}

type catchAllAddressGetter interface {
	GetDomainCatchAll(domain string) (address string, found bool, err error)
}

func resolveCatchAllTarget(accounts directory.Accounts, addr string) (target, bool) {
	if g, ok := accounts.(catchAllAddressGetter); ok {
		if catchAddr, found, err := g.GetDomainCatchAll(domainPart(addr)); err == nil && found && catchAddr != "" {
			if resolved, okRes := resolveDeliveryTarget(accounts, catchAddr); okRes {
				resolved.addr = addr
				resolved.catchAll = true
				return resolved, true
			}
		}
	}
	catch, ok := accounts.(directory.CatchAllResolver)
	if !ok {
		return target{}, false
	}
	path, ok := catch.ResolveCatchAll(addr)
	if !ok {
		return target{}, false
	}
	return target{addr: addr, path: path, catchAll: true}, true
}

func appendRemoteBatch(batches map[int][]DeliverItem, t target, raw, stored []byte, folder int64) {
	appendRemoteBatchWithMeta(batches, t, raw, stored, folder, deliveryMeta{})
}

func appendRemoteBatchWithMeta(batches map[int][]DeliverItem, t target, raw, stored []byte, folder int64, meta deliveryMeta) {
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
	batches[t.homeserver] = append(batches[t.homeserver], item)
}

func flushRemoteBatches(batches map[int][]DeliverItem, from string, received time.Time) error {
	return flushRemoteBatchesWithContext(context.Background(), batches, from, received)
}

func flushRemoteBatchesWithContext(ctx context.Context, batches map[int][]DeliverItem, from string, received time.Time) error {
	rt := clusterHook.Load()
	for nodeID, items := range batches {
		if err := deliverBatchViaLMTPWithContext(ctx, rt, nodeID, from, received, items); err != nil {
			return err
		}
	}
	return nil
}

func overReceiveQuotaFor(t target) error {
	if !t.remote {
		return overReceiveQuota(t.path)
	}
	over := checkRemoteQuota(t.homeserver, t.addr, "receive")
	if over {
		return &smtp.PermError{Message: "5.2.2 mailbox is full (over receive quota)"}
	}
	return nil
}

func postClusterJSON(nodeID int, path string, body any) (*http.Response, *clusterRuntime, error) {
	return postClusterJSONWithContext(context.Background(), nodeID, path, body)
}

func postClusterJSONWithContext(ctx context.Context, nodeID int, path string, body any) (*http.Response, *clusterRuntime, error) {
	rt, req, err := buildClusterPostReqWithContext(ctx, nodeID, path, body)
	if err != nil {
		return nil, rt, err
	}
	start := time.Now()
	resp, err := rt.client.Do(req)
	recordClusterPostHealth(rt, nodeID, start, resp, err)
	return resp, rt, err
}

func buildClusterPostReqWithContext(ctx context.Context, nodeID int, path string, body any) (*clusterRuntime, *http.Request, error) {
	rt, baseURL, err := resolveClusterPostTarget(nodeID)
	if err != nil {
		return rt, nil, err
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+path, bytes.NewReader(payload))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if err := cluster.StampOutboundHTTP(req, rt.secret, 0, "", time.Now()); err != nil {
		return nil, nil, err
	}
	observability.InjectHTTPHeaders(ctx, req.Header)
	return rt, req, nil
}

func resolveClusterPostTarget(nodeID int) (*clusterRuntime, string, error) {
	rt := clusterHook.Load()
	if rt == nil || rt.router == nil || len(rt.secret) == 0 {
		return nil, "", errors.New("cluster delivery runtime or secret unavailable")
	}
	if rt.router.IsNodeMaintenance(nodeID) {
		return rt, "", &smtp.TempError{Message: fmt.Sprintf("4.3.2 target node %d in maintenance mode", nodeID)}
	}
	if !rt.router.IsNodeRoutable(nodeID) {
		return rt, "", &smtp.TempError{Message: fmt.Sprintf("4.3.0 target node %d circuit breaker open", nodeID)}
	}
	srv, ok := rt.router.Server(nodeID)
	if !ok || strings.TrimSpace(srv.InternalHTTPURL) == "" {
		return nil, "", fmt.Errorf("target server %d unavailable", nodeID)
	}
	return rt, strings.TrimRight(srv.InternalHTTPURL, "/"), nil
}

func recordClusterPostHealth(rt *clusterRuntime, nodeID int, start time.Time, resp *http.Response, err error) {
	if err != nil {
		rt.router.RecordNodeFailure(nodeID, err.Error())
		return
	}
	if resp.StatusCode >= http.StatusInternalServerError {
		rt.router.RecordNodeFailure(nodeID, fmt.Sprintf("cluster HTTP %d", resp.StatusCode))
		return
	}
	if resp.StatusCode == http.StatusOK {
		rt.router.RecordNodeSuccess(nodeID, int(time.Since(start).Milliseconds()), false)
	}
}

func closeClusterResp(rt *clusterRuntime, name, user string, nodeID int, body io.Closer) {
	if cerr := body.Close(); cerr != nil {
		var logger *logging.Logger
		if rt != nil {
			logger = rt.logger
		}
		logClusterWarn(logger, name, user, nodeID, cerr)
	}
}

func checkRemoteQuota(nodeID int, addr, kind string) bool {
	resp, rt, err := postClusterJSON(nodeID, ClusterQuotaPath, QuotaCheckRequest{
		Address: addr, Kind: kind, TargetNode: nodeID,
	})
	if err != nil {
		if rt != nil {
			logClusterWarn(rt.logger, "cluster.quota.fail", addr, nodeID, err)
		}
		return false
	}
	defer closeClusterResp(rt, "cluster.quota.close_fail", addr, nodeID, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var res struct {
		Over bool `json:"over"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxQuotaBodyBytes)).Decode(&res); err != nil {
		return false
	}
	return res.Over
}

func deliverRemoteBatchWithContext(ctx context.Context, nodeID int, from string, received time.Time, items []DeliverItem) error {
	spanCtx, span := observability.StartTraceSpan(ctx, "cluster.http.deliver", attribute.Int("hermex.target_node", nodeID))
	defer span.End()
	tp, ts := observability.FormatTraceContext(spanCtx)
	for i := range items {
		if items[i].Traceparent == "" {
			items[i].Traceparent = tp
			items[i].Tracestate = ts
		}
	}
	resp, rt, err := postClusterJSONWithContext(spanCtx, nodeID, ClusterDeliverPath, DeliverRequest{
		From: from, ReceivedAt: received.Unix(), Traceparent: tp, Tracestate: ts, Items: items,
	})
	observability.EndSpan(span, err)
	if err != nil {
		return err
	}
	defer closeClusterResp(rt, "cluster.deliver.close_fail", from, nodeID, resp.Body)
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	msg, rErr := io.ReadAll(io.LimitReader(resp.Body, 512))
	if rErr != nil {
		return fmt.Errorf("remote node %d returned HTTP %d", nodeID, resp.StatusCode)
	}
	return fmt.Errorf("remote node %d returned HTTP %d: %s", nodeID, resp.StatusCode, strings.TrimSpace(string(msg)))
}

func logClusterWarn(logger *logging.Logger, name, user string, nodeID int, err error) {
	if logger == nil {
		return
	}
	logger.Emit(logging.Event{
		Level: logging.LevelWarn, Subsystem: logging.MTA, Name: name, User: user,
		Fields: logging.Fields{"node_id": nodeID}, Err: err.Error(),
	})
}

// NewClusterHandler serves signed internal cross-pod delivery and quota requests.
func NewClusterHandler(accounts directory.Accounts, router *cluster.Router, secret []byte, logger *logging.Logger) http.Handler {
	h := &clusterHandler{accounts: accounts, router: router, secret: append([]byte(nil), secret...), logger: logger}
	mux := http.NewServeMux()
	mux.HandleFunc(ClusterDeliverPath, h.handleDeliver)
	mux.HandleFunc(ClusterQuotaPath, h.handleQuotaCheck)
	return mux
}

type clusterHandler struct {
	accounts directory.Accounts
	router   *cluster.Router
	secret   []byte
	logger   *logging.Logger
}

func (h *clusterHandler) authorize(w http.ResponseWriter, r *http.Request) (int, bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return 0, false
	}
	hop, _, trusted := cluster.InboundHop(r, h.secret, time.Now())
	if !trusted || hop > cluster.MaxHops {
		http.Error(w, "forbidden", http.StatusForbidden)
		return 0, false
	}
	return hop, true
}

func (h *clusterHandler) handleDeliver(w http.ResponseWriter, r *http.Request) {
	hop, ok := h.authorize(w, r)
	if !ok {
		return
	}
	ctx := observability.ExtractHTTPHeaders(r.Context(), r.Header)
	ctx, span := observability.StartTraceSpan(ctx, "cluster.deliver")
	defer span.End()
	var req DeliverRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxClusterBodyBytes))
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "invalid delivery payload", http.StatusBadRequest)
		return
	}
	received := time.Unix(req.ReceivedAt, 0)
	if req.ReceivedAt == 0 {
		received = time.Now()
	}
	for idx := range req.Items {
		if status, err := h.deliverOneWithContext(ctx, req.From, req.Traceparent, req.Tracestate, received, req.Items[idx]); err != nil {
			h.logFail("cluster.deliver.fail", req.Items[idx].Address, hop, err)
			http.Error(w, err.Error(), status)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]int{"delivered": len(req.Items)}); err != nil {
		h.logFail("cluster.deliver.encode_fail", "", hop, err)
	}
}

type lockChecker interface {
	IsMailboxLocked(email string) (bool, error)
}

func isMailboxMoveLocked(accounts directory.Accounts, addr string) bool {
	lc, ok := accounts.(lockChecker)
	if !ok {
		return false
	}
	locked, err := lc.IsMailboxLocked(addr)
	return err == nil && locked
}

func (h *clusterHandler) deliverOneWithContext(ctx context.Context, from, reqTP, reqTS string, received time.Time, item DeliverItem) (int, error) {
	if isMailboxMoveLocked(h.accounts, item.Address) {
		return http.StatusServiceUnavailable, errors.New("mailbox move in progress")
	}
	lookupAddr := item.Address
	if item.TargetMailbox != "" {
		lookupAddr = item.TargetMailbox
	}
	path, status, err := h.resolveLocalPath(lookupAddr, item.CatchAll, item.TargetNode)
	if err != nil {
		return status, err
	}
	raw, stored, status, err := decodeClusterDeliverBytes(from, item)
	if err != nil {
		return status, err
	}
	itemCtx, itemSpan, parentSID := startClusterItemSpan(ctx, reqTP, reqTS, item)
	defer itemSpan.End()
	cleanedRaw := observability.StripMessageTraceHeaders(raw)
	cleanedStored := observability.StripMessageTraceHeaders(stored)
	meta := buildClusterDeliveryMeta(item)
	dErr := fileDeliveryWithMeta(h.accounts, from, item.Address, path, cleanedRaw, cleanedStored, received, item.Folder, meta)
	observability.EndSpan(itemSpan, dErr)
	msgMeta := extractTraceMessageMeta(cleanedRaw)
	traceClusterReceiveDelivery(item.TraceID, observability.TraceIDFromContext(itemCtx), msgMeta.msgID, item.Address, item.Folder, dErr, received, observability.SpanIDFromContext(itemCtx), parentSID)
	if dErr != nil {
		return http.StatusServiceUnavailable, dErr
	}
	return http.StatusOK, nil
}

func decodeClusterDeliverBytes(from string, item DeliverItem) (raw, stored []byte, status int, err error) {
	raw, err = base64.StdEncoding.DecodeString(item.RawB64)
	if err != nil {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("invalid raw_b64: %w", err)
	}
	stored = withReturnPath(raw, from)
	if item.StoredB64 != "" {
		stored, err = base64.StdEncoding.DecodeString(item.StoredB64)
		if err != nil {
			return nil, nil, http.StatusBadRequest, fmt.Errorf("invalid stored_b64: %w", err)
		}
	}
	return raw, stored, http.StatusOK, nil
}

func startClusterItemSpan(ctx context.Context, reqTP, reqTS string, item DeliverItem) (context.Context, trace.Span, string) {
	tp, ts := item.Traceparent, item.Tracestate
	if tp == "" {
		tp, ts = reqTP, reqTS
	}
	baseCtx := observability.ExtractTraceContext(ctx, tp, ts)
	parentSID := observability.ParseTraceparentSpanID(tp)
	if parentSID == "" {
		parentSID = observability.SpanIDFromContext(baseCtx)
	}
	itemCtx, span := observability.StartTraceSpan(baseCtx, "cluster.deliver.item", attribute.Int("hermex.target_node", item.TargetNode))
	return itemCtx, span, parentSID
}

func buildClusterDeliveryMeta(item DeliverItem) deliveryMeta {
	return deliveryMeta{
		spam: sieve.SpamInfo{
			Tested:    item.SpamTested,
			Score:     item.SpamScore,
			Threshold: item.SpamThreshold,
			Spam:      item.SpamFlag,
		},
		virus: sieve.VirusInfo{
			Tested: item.VirusTested,
			Level:  item.VirusLevel,
		},
		targetFolder: item.TargetFolder,
	}
}

func (h *clusterHandler) handleQuotaCheck(w http.ResponseWriter, r *http.Request) {
	hop, ok := h.authorize(w, r)
	if !ok {
		return
	}
	ctx := observability.ExtractHTTPHeaders(r.Context(), r.Header)
	_, span := observability.StartTraceSpan(ctx, "cluster.quota_check")
	defer span.End()
	var req QuotaCheckRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxQuotaBodyBytes)).Decode(&req); err != nil {
		http.Error(w, "invalid quota request", http.StatusBadRequest)
		return
	}
	path, status, err := h.resolveLocalPath(req.Address, false, req.TargetNode)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	over, qErr := queryLocalQuota(path, req.Kind)
	if qErr != nil {
		h.logFail("cluster.quota.err", req.Address, hop, qErr)
		http.Error(w, "quota check failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]bool{"over": over}); err != nil {
		h.logFail("cluster.quota.encode_fail", req.Address, hop, err)
	}
}

func queryLocalQuota(path, kind string) (bool, error) {
	st, err := objectstore.OpenExisting(path)
	if err != nil {
		if errors.Is(err, objectstore.ErrNotProvisioned) {
			return false, nil
		}
		return false, err
	}
	defer func() {
		if cerr := closeMailbox(st); cerr != nil {
			logStoreCloseFailure("cluster-quota", path, cerr)
		}
	}()
	if kind == "send" {
		return sendQuotaExceeded(st), nil
	}
	return st.OverReceiveQuota()
}

func (h *clusterHandler) resolveLocalPath(addr string, catchAll bool, targetNode int) (string, int, error) {
	if h.router != nil && !h.router.IsLocal(targetNode) {
		return "", http.StatusConflict, fmt.Errorf("target node %d is not local to node %d", targetNode, h.router.LocalNodeID())
	}
	if path, code, err := h.lookupDirectPath(addr); code != http.StatusNotFound {
		return path, code, err
	}
	if catchAll {
		if t, ok := resolveCatchAllTarget(h.accounts, addr); ok && !t.remote {
			return t.path, http.StatusOK, nil
		}
	}
	return "", http.StatusNotFound, fmt.Errorf("recipient %q not local", addr)
}

func (h *clusterHandler) lookupDirectPath(addr string) (string, int, error) {
	rr, ok := h.accounts.(routeResolver)
	if !ok {
		if path, found := h.accounts.Resolve(addr); found {
			return path, http.StatusOK, nil
		}
		return "", http.StatusNotFound, nil
	}
	path, hs, found := rr.ResolveRoute(addr)
	if !found {
		return "", http.StatusNotFound, nil
	}
	if h.router != nil && !h.router.IsLocal(hs) {
		return "", http.StatusConflict, fmt.Errorf("recipient homed on node %d", hs)
	}
	return path, http.StatusOK, nil
}

func (h *clusterHandler) logFail(name, addr string, hop int, err error) {
	if h.logger == nil {
		return
	}
	h.logger.Emit(logging.Event{
		Level: logging.LevelWarn, Subsystem: logging.MTA, Name: name, User: addr,
		Fields: logging.Fields{"hop": hop}, Err: err.Error(),
	})
}
