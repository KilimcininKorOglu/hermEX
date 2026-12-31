package podbridge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/publicfolder"
)

const maxPodRPCBodyBytes = 64 << 20

// DeviceStore executes ActiveSync device actions on an open store without
// introducing a package cycle between podbridge and activesync.
type DeviceStore interface {
	List(st *objectstore.Store) ([]DeviceInfo, error)
	Resync(st *objectstore.Store, deviceID string) error
	Delete(st *objectstore.Store, deviceID string) error
	RequestWipe(st *objectstore.Store, deviceID string, accountOnly bool) error
	CancelWipe(st *objectstore.Store, deviceID string) error
}

// FreeBusyFunc queries calendar availability blocks inside an open store.
type FreeBusyFunc func(st *objectstore.Store, start, end time.Time, detailed bool) ([]FreeBusyEvent, error)

// PublicCalendarFunc renders filtered public calendar items from an open store.
type PublicCalendarFunc func(st *objectstore.Store, req PublicCalendarReq) (PublicCalendarResp, error)

// HealthProbeFunc probes all local daemons running on a pod.
type HealthProbeFunc func(ctx context.Context) ([]HealthProbeItem, error)

// ReloadConfigFunc reloads safe config.json fields on the pod receiving the RPC.
type ReloadConfigFunc func(ctx context.Context, reason string) (ReloadResp, error)

// MetricsScrapeFunc scrapes all local daemon /metrics endpoints running on a pod.
type MetricsScrapeFunc func(ctx context.Context) ([]NamedMetricStream, error)

// DrainStatusFunc returns local relay queue totals for pod drain checks.
type DrainStatusFunc func(ctx context.Context) (total, pending, deferred int, err error)

// DrainFlushFunc nudges deferred local relay queue entries for immediate retry.
type DrainFlushFunc func(ctx context.Context) (flushed int, err error)

// ModerationDeliverFunc delivers an approved moderation payload locally.
type ModerationDeliverFunc func(from, rcptAddr string, raw []byte) error

// DAGSyncHookFunc synchronizes StoreKey from the local active store to targetNode.
type DAGSyncHookFunc func(ctx context.Context, storeKey string, targetNode int, forceSeed bool) (syncedCN uint64, bytesTransferred uint64, err error)

// PathRoots configures valid base directories under which store operations may act.
type PathRoots interface {
	MailboxRoots() []string
	HomedirFor(domain string) string
}

// HandlerConfig supplies dependencies for podbridge.Handler.
type HandlerConfig struct {
	Accounts          directory.Accounts
	Dir               *directory.SQLDirectory
	Router            *cluster.Router
	Paths             PathRoots
	Pub               *publicfolder.Service
	Secret            []byte
	Logger            *logging.Logger
	NodeID            int
	Devices           DeviceStore
	FreeBusy          FreeBusyFunc
	PublicCalendar    PublicCalendarFunc
	ModerationDeliver ModerationDeliverFunc
	HealthProbe       HealthProbeFunc
	ReloadConfig      ReloadConfigFunc
	MetricsScrape     MetricsScrapeFunc
	DrainStatus       DrainStatusFunc
	DrainFlush        DrainFlushFunc
	DAGSyncHook       DAGSyncHookFunc
	ExtraRoots        []string
	DataDir           string
	ClamdAddr         string
	StorePathRewrite  func(string) string
	// SentCopyMaxBytes bounds base64 raw mail stored remotely via sentcopy.
	SentCopyMaxBytes int64
}

// Handler serves signed internal pod-bridge HTTP RPC endpoints.
type Handler struct {
	cfg     HandlerConfig
	nonces  *nonceCache
	storeOp map[string]func(*objectstore.Store, AdminStoreReq) (AdminStoreResp, error)
	pubOp   map[string]func(PublicFolderReq) (PublicFolderResp, int, error)
	mux     *http.ServeMux
}

// NewHandler constructs an HTTP handler validating HMAC hop headers and nonces.
func NewHandler(cfg HandlerConfig) http.Handler {
	h := &Handler{cfg: cfg, nonces: newNonceCache()}
	h.storeOp = h.buildStoreDispatch()
	h.pubOp = h.buildPublicDispatch()
	h.mux = h.buildMux()
	return h
}

func (h *Handler) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc(PathProvision, h.handleProvision)
	mux.HandleFunc(PathRemoveDir, h.handleRemoveDir)
	mux.HandleFunc(PathSendAsGrant, h.handleSendAsGrant)
	mux.HandleFunc(PathSentCopy, h.handleSentCopy)
	mux.HandleFunc(PathFreeBusy, h.handleFreeBusy)
	mux.HandleFunc(PathPublicCalendar, h.handlePublicCalendar)
	mux.HandleFunc(PathMailTips, h.handleMailTips)
	mux.HandleFunc(PathPhoto, h.handlePhoto)
	mux.HandleFunc(PathSetPhoto, h.handleSetPhoto)
	mux.HandleFunc(PathSmimeCert, h.handleSmimeCert)
	mux.HandleFunc(PathOpenPGPKey, h.handleOpenPGPKey)
	mux.HandleFunc(PathRecall, h.handleRecall)
	mux.HandleFunc(PathQuarantineRelease, h.handleQuarantineRelease)
	mux.HandleFunc(PathSharedProbe, h.handleSharedProbe)
	mux.HandleFunc(PathDelegates, h.handleDelegates)
	mux.HandleFunc(PathPublicFolder, h.handlePublicFolder)
	mux.HandleFunc(PathAdminStore, h.handleAdminStore)
	mux.HandleFunc(PathAdminQuarantine, h.handleAdminQuarantine)
	mux.HandleFunc(PathAdminExport, h.handleAdminExport)
	mux.HandleFunc(PathAdminImport, h.handleAdminImport)
	mux.HandleFunc(PathAdminOps, h.handleAdminOps)
	mux.HandleFunc(PathAdminBackupStream, h.handleAdminBackupStream)
	mux.HandleFunc(PathAdminBayesCollect, h.handleAdminBayesCollect)
	mux.HandleFunc(PathAdminHealth, h.handleAdminHealth)
	mux.HandleFunc(PathAdminReload, h.handleAdminReload)
	mux.HandleFunc(PathAdminDrainStatus, h.handleAdminDrainStatus)
	mux.HandleFunc(PathAdminDrainFlush, h.handleAdminDrainFlush)
	mux.HandleFunc(PathAdminMetrics, h.handleAdminMetrics)
	mux.HandleFunc(PathAdminMoveStage, h.handleAdminMoveStage)
	mux.HandleFunc(PathAdminMoveCommit, h.handleAdminMoveCommit)
	mux.HandleFunc(PathAdminMoveAbort, h.handleAdminMoveAbort)
	mux.HandleFunc(PathAdminEDiscoverySearch, h.handleAdminEDiscoverySearch)
	mux.HandleFunc(PathAdminEDiscoveryItem, h.handleAdminEDiscoveryItem)
	mux.HandleFunc(PathAdminEDiscoveryArtifact, h.handleAdminEDiscoveryArtifact)
	mux.HandleFunc(PathDAGManifest, h.handleDAGManifest)
	mux.HandleFunc(PathDAGSyncStream, h.handleDAGSyncStream)
	mux.HandleFunc(PathDAGFence, h.handleDAGFence)
	mux.HandleFunc(PathDAGPull, h.handleDAGPull)
	mux.HandleFunc(PathAdminZAPScan, h.handleAdminZAPScan)
	mux.HandleFunc(PathAdminZAPRollback, h.handleAdminZAPRollback)
	mux.HandleFunc(PathAdminContactDedup, h.handleAdminContactDedup)
	mux.HandleFunc(PathAdminMigrationSnapshot, h.handleAdminMigrationSnapshot)
	mux.HandleFunc(PathRoomKiosk, h.handleRoomKiosk)
	return mux
}

// ServeHTTP enforces method, signed HMAC hop auth, and single-use nonce replay checks.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.authorize(w, r) {
		return
	}
	ctx := observability.ExtractHTTPHeaders(r.Context(), r.Header)
	ctx, span := observability.StartTraceSpan(ctx, "podbridge "+r.URL.Path)
	defer span.End()
	h.mux.ServeHTTP(w, r.WithContext(ctx))
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	now := time.Now()
	hop, _, trusted := cluster.InboundHop(r, h.cfg.Secret, now)
	if !trusted || hop > cluster.MaxHops {
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	if !h.nonces.Accept(r.Header.Get(NonceHeader), now) {
		http.Error(w, "forbidden: replay or missing nonce", http.StatusForbidden)
		return false
	}
	return true
}

func decodeJSONReq(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPodRPCBodyBytes))
	if err := dec.Decode(dst); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSONResp(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (h *Handler) allowedRoots() []string {
	var roots []string
	if h.cfg.Paths != nil {
		for _, r := range h.cfg.Paths.MailboxRoots() {
			if c := filepath.Clean(r); c != "" && filepath.IsAbs(c) {
				roots = append(roots, c)
			}
		}
		if domBase := filepath.Dir(h.cfg.Paths.HomedirFor("example.com")); domBase != "" && filepath.IsAbs(domBase) {
			roots = append(roots, filepath.Clean(domBase))
		}
	}
	for _, r := range h.cfg.ExtraRoots {
		if c := filepath.Clean(r); c != "" && filepath.IsAbs(c) {
			roots = append(roots, c)
		}
	}
	return roots
}

func (h *Handler) validStorePath(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !filepath.IsAbs(trimmed) || strings.Contains(trimmed, "..") {
		return "", false
	}
	clean := filepath.Clean(trimmed)
	roots := h.allowedRoots()
	if len(roots) == 0 {
		return "", false
	}
	for _, root := range roots {
		rel, err := filepath.Rel(root, clean)
		if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return h.rewriteStorePath(clean), true
		}
	}
	return "", false
}

func (h *Handler) rewriteStorePath(clean string) string {
	if h.cfg.StorePathRewrite != nil {
		return h.cfg.StorePathRewrite(clean)
	}
	return clean
}

func (h *Handler) resolveLocalUserPath(addr string) (string, int, error) {
	if h.cfg.Accounts == nil {
		return "", http.StatusServiceUnavailable, errors.New("accounts directory unavailable")
	}
	type routeResolver interface {
		ResolveRoute(string) (string, int, bool)
	}
	if rr, ok := h.cfg.Accounts.(routeResolver); ok {
		path, hs, found := rr.ResolveRoute(addr)
		if !found {
			return "", http.StatusNotFound, errors.New("account not found")
		}
		if hs != h.cfg.NodeID {
			return "", http.StatusConflict, errors.New("account homed on different node")
		}
		return path, http.StatusOK, nil
	}
	path, ok := h.cfg.Accounts.Resolve(addr)
	if !ok {
		return "", http.StatusNotFound, errors.New("account not found")
	}
	return path, http.StatusOK, nil
}

func (h *Handler) handleProvision(w http.ResponseWriter, r *http.Request) {
	var req PathReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	clean, ok := h.validStorePath(req.Path)
	if !ok {
		http.Error(w, "invalid store path", http.StatusForbidden)
		return
	}
	st, err := objectstore.Open(clean)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := st.Close(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	objectstore.FixStoreOwnership(clean)
	writeJSONResp(w, map[string]bool{"ok": true})
}

func (h *Handler) handleRemoveDir(w http.ResponseWriter, r *http.Request) {
	var req PathReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	clean, ok := h.validStorePath(req.Path)
	if !ok {
		http.Error(w, "invalid store path", http.StatusForbidden)
		return
	}
	if err := os.RemoveAll(clean); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResp(w, map[string]bool{"ok": true})
}

func (h *Handler) openExistingUserStore(w http.ResponseWriter, addr string) (*objectstore.Store, bool) {
	path, status, err := h.resolveLocalUserPath(addr)
	if err != nil {
		http.Error(w, err.Error(), status)
		return nil, false
	}
	st, err := objectstore.OpenExisting(path)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return nil, false
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return nil, false
	}
	return st, true
}

func (h *Handler) closeLogged(st io.Closer, name, user string) {
	if err := st.Close(); err != nil && h.cfg.Logger != nil {
		h.cfg.Logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.System, Name: name, User: user, Err: err.Error(),
		})
	}
}

func (h *Handler) handleSendAsGrant(w http.ResponseWriter, r *http.Request) {
	var req SendAsGrantReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	st, ok := h.openExistingUserStore(w, req.Target)
	if !ok {
		if w.Header().Get("Content-Type") == "" {
			writeJSONResp(w, SendAsGrantResp{Grant: "none"})
		}
		return
	}
	defer h.closeLogged(st, "podbridge.sendas.close", req.Target)
	writeJSONResp(w, SendAsGrantResp{Grant: resolveStoreSendGrant(st, req.CallerIDs)})
}

func resolveStoreSendGrant(st *objectstore.Store, callerIDs []string) string {
	sendAs, err := st.GetSendAs()
	if err == nil && anyFoldMatch(sendAs, callerIDs) {
		return "send-as"
	}
	onBehalf, err := st.GetSendOnBehalf()
	if err == nil && anyFoldMatch(onBehalf, callerIDs) {
		return "on-behalf"
	}
	return "none"
}

func anyFoldMatch(list, ids []string) bool {
	for _, a := range list {
		normA := strings.ToLower(strings.TrimSpace(a))
		if normA == "" {
			continue
		}
		if slices.ContainsFunc(ids, func(id string) bool {
			return strings.EqualFold(strings.TrimSpace(id), normA)
		}) {
			return true
		}
	}
	return false
}

func (h *Handler) handleSentCopy(w http.ResponseWriter, r *http.Request) {
	var req SentCopyReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(req.RawB64)
	if err != nil {
		http.Error(w, "invalid raw_b64", http.StatusBadRequest)
		return
	}
	st, ok := h.openExistingUserStore(w, req.From)
	if !ok {
		return
	}
	defer h.closeLogged(st, "podbridge.sentcopy.close", req.From)
	only, err := writeSentCopyIfEnabled(st, raw, req.SentUnix)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResp(w, SentCopyResp{Only: only})
}

func writeSentCopyIfEnabled(st *objectstore.Store, raw []byte, sentUnix int64) (bool, error) {
	cfg, err := st.GetSentCopyConfig()
	if err != nil {
		return false, nil
	}
	onBehalf := hasSenderHeader(raw)
	if (onBehalf && !cfg.ForSendOnBehalf) || (!onBehalf && !cfg.ForSendAs) {
		return false, nil
	}
	sent := time.Now()
	if sentUnix != 0 {
		sent = time.Unix(sentUnix, 0)
	}
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDSentItems), raw, sent, objectstore.FlagSeen); err != nil {
		return false, err
	}
	return cfg.Exclusive, nil
}

func hasSenderHeader(raw []byte) bool {
	s := string(raw)
	for line := range strings.SplitSeq(s, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(line), "sender:") && strings.Contains(line, "@") {
			return true
		}
	}
	return false
}
