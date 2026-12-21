package federation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/ssrfguard"
)

const (
	freeBusyPerms       = mapi.FrightsFreeBusySimple | mapi.FrightsFreeBusyDetailed | mapi.FrightsReadAny
	freeBusyDetailPerms = mapi.FrightsFreeBusyDetailed | mapi.FrightsReadAny
	maxInboundBodyBytes = 64 << 10
	jwksCacheTTL        = 5 * time.Minute
	maxJWKSCacheEntries = 256
)

// FederationDirectory is the directory slice required by Service.
type FederationDirectory interface {
	GetFederationSettings() (directory.FederationSettings, error)
	GetFederationRelationship(id int64) (directory.FederationRelationship, bool, error)
	MatchOutboundFederation(sourceDomain, partnerDomain string) (directory.FederationRelationship, bool, error)
	MatchInboundFederation(targetDomain, partnerDomain string) (directory.FederationRelationship, bool, error)
	RecordFederationLog(entry directory.FederationLog) error
}

// CalendarReader reads busy blocks and working hours from an open mailbox store.
type CalendarReader func(st *objectstore.Store, start, end time.Time, detailed bool) ([]Event, *WorkingHours, error)

type cachedJWKS struct {
	keys    map[string]ed25519.PublicKey
	expires time.Time
}

// Service implements cross-organization Free/Busy federation across local
// multi-org tenants, remote hermEX instances, and Exchange EWS partners.
type Service struct {
	Dir          FederationDirectory
	Accounts     directory.Accounts
	Bridge       *podbridge.Client
	ReadCalendar CalendarReader
	Logger       *logging.Logger
	Replay       *ReplayCache
	HTTPClient   func(allowInternal bool) *http.Client

	jwksMu    sync.Mutex
	jwksCache map[string]cachedJWKS
}

// NewService constructs a federation engine with replay protection enabled.
func NewService(dir FederationDirectory, accounts directory.Accounts, readCal CalendarReader) *Service {
	return &Service{
		Dir:          dir,
		Accounts:     accounts,
		ReadCalendar: readCal,
		Replay:       NewReplayCache(),
		jwksCache:    make(map[string]cachedJWKS),
	}
}

func (s *Service) httpClient(allowInternal bool) *http.Client {
	if s.HTTPClient != nil {
		return s.HTTPClient(allowInternal)
	}
	return ssrfguard.Client(allowInternal)
}

func (s *Service) logEvent(entry directory.FederationLog) {
	if s == nil || s.Dir == nil {
		return
	}
	if err := s.Dir.RecordFederationLog(entry); err != nil && s.Logger != nil {
		s.Logger.Emit(logging.Event{
			Level:     logging.LevelWarn,
			Subsystem: logging.EWS,
			Name:      "federation.log.fail",
			Err:       err.Error(),
		})
	}
}

// EmailDomain extracts a lowercased domain part from an email address.
func EmailDomain(addr string) string {
	addr = strings.ToLower(strings.TrimSpace(addr))
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return ""
	}
	return strings.TrimSuffix(addr[at+1:], ".")
}

// QueryOutbound resolves a cross-organization availability query according to
// global federation settings and the matching partner trust relationship.
func (s *Service) QueryOutbound(ctx context.Context, req QueryRequest) QueryResult {
	if s == nil || s.Dir == nil {
		return QueryResult{Status: "denied", Reason: "federation disabled"}
	}
	st, err := s.Dir.GetFederationSettings()
	if err != nil || !st.Enabled {
		return QueryResult{Status: "denied", Reason: "federation disabled"}
	}
	srcDom, dstDom := EmailDomain(req.Caller), EmailDomain(req.Target)
	if !validFedQuery(req, srcDom, dstDom, st.MaxWindowDays) {
		return QueryResult{Status: "denied", Reason: "invalid federation window or address"}
	}
	rel, found, err := s.Dir.MatchOutboundFederation(srcDom, dstDom)
	if err != nil || !found {
		s.logEvent(newFedLog(0, "outbound", req, srcDom, dstDom, DetailNone, "denied", "no trust relationship"))
		return QueryResult{Status: "denied", Reason: "no trust relationship"}
	}
	res := s.dispatchOutbound(ctx, st, rel, req, srcDom, dstDom)
	s.logEvent(newFedLog(rel.ID, "outbound", req, srcDom, dstDom, res.DetailLevel, res.Status, res.Reason))
	return res
}

func validFedQuery(req QueryRequest, srcDom, dstDom string, maxDays int) bool {
	if srcDom == "" || dstDom == "" || srcDom == dstDom {
		return false
	}
	if !req.End.After(req.Start) {
		return false
	}
	if maxDays <= 0 {
		maxDays = 42
	}
	return req.End.Sub(req.Start) <= time.Duration(maxDays)*24*time.Hour
}

func (s *Service) dispatchOutbound(ctx context.Context, st directory.FederationSettings, rel directory.FederationRelationship, req QueryRequest, srcDom, dstDom string) QueryResult {
	if rel.OutboundDetail == DetailNone {
		return QueryResult{Status: "denied", DetailLevel: DetailNone, Reason: "outbound sharing disabled"}
	}
	switch rel.TargetType {
	case directory.FederationTargetLocal:
		return s.queryLocalCrossOrg(rel, req, srcDom, dstDom)
	case directory.FederationTargetHermex:
		return s.queryRemoteHermex(ctx, st, rel, req, srcDom, dstDom)
	case directory.FederationTargetExchangeEWS:
		return QueryExchangeEWS(ctx, s.httpClient(st.AllowInternal), st.AllowInternal, rel, req)
	default:
		return QueryResult{Status: "error", Reason: "unsupported target_type"}
	}
}

func (s *Service) queryLocalCrossOrg(rel directory.FederationRelationship, req QueryRequest, srcDom, dstDom string) QueryResult {
	inRel, found, err := s.Dir.MatchInboundFederation(dstDom, srcDom)
	if err != nil || !found {
		return QueryResult{Status: "denied", DetailLevel: DetailNone, Reason: "partner domain has not approved inbound sharing"}
	}
	detail := MinDetailLevel(rel.OutboundDetail, inRel.InboundDetail)
	if detail == DetailNone {
		return QueryResult{Status: "denied", DetailLevel: DetailNone, Reason: "inbound sharing disabled"}
	}
	return s.readTargetAvailability(req.Caller, req.Target, req.Start, req.End, detail)
}

func (s *Service) readTargetAvailability(caller, target string, start, end time.Time, detail string) QueryResult {
	if s.Accounts == nil || s.ReadCalendar == nil {
		return QueryResult{Status: "error", Reason: "calendar reader unavailable"}
	}
	if res, remote := s.tryRemotePodAvailability(caller, target, start, end, detail); remote {
		return res
	}
	st, errRes, ok := s.openTargetCalendar(caller, target, detail)
	if !ok {
		return errRes
	}
	defer closeFedStore(st, s.Logger)
	return s.readOpenCalendar(st, caller, start, end, detail)
}

func (s *Service) tryRemotePodAvailability(caller, target string, start, end time.Time, detail string) (QueryResult, bool) {
	if s.Bridge == nil {
		return QueryResult{}, false
	}
	nodeID, remote := s.Bridge.ResolveUserRemote(target)
	if !remote {
		return QueryResult{}, false
	}
	return s.readRemotePodAvailability(nodeID, caller, target, start, end, detail), true
}

func (s *Service) openTargetCalendar(caller, target, detail string) (*objectstore.Store, QueryResult, bool) {
	targetPath, ok := s.Accounts.Resolve(target)
	if !ok {
		return nil, QueryResult{Status: "not_found", DetailLevel: detail, Reason: "target mailbox not found"}, false
	}
	st, err := objectstore.OpenExisting(targetPath)
	if err != nil {
		return nil, QueryResult{Status: "denied", DetailLevel: detail, Reason: "mailbox unavailable"}, false
	}
	perm, err := st.ResolvePermission(int64(mapi.PrivateFIDCalendar), caller)
	if err != nil || perm&freeBusyPerms == 0 {
		closeFedStore(st, s.Logger)
		return nil, QueryResult{Status: "denied", DetailLevel: detail, Reason: "calendar permission denied"}, false
	}
	return st, QueryResult{}, true
}

func (s *Service) readOpenCalendar(st *objectstore.Store, caller string, start, end time.Time, detail string) QueryResult {
	perm, err := st.ResolvePermission(int64(mapi.PrivateFIDCalendar), caller)
	if err != nil {
		return QueryResult{Status: "denied", DetailLevel: detail, Reason: "calendar permission denied"}
	}
	wantDetails := detail == DetailLimitedDetails && (perm&freeBusyDetailPerms != 0)
	events, wh, err := s.ReadCalendar(st, start, end, wantDetails)
	if err != nil {
		return QueryResult{Status: "error", DetailLevel: detail, Reason: "calendar read failed"}
	}
	effective := DetailAvailabilityOnly
	if wantDetails {
		effective = detail
	}
	return QueryResult{
		Allowed:      true,
		Federated:    true,
		Status:       "ok",
		DetailLevel:  effective,
		Events:       MaskEvents(events, effective),
		WorkingHours: wh,
	}
}

func (s *Service) readRemotePodAvailability(nodeID int, caller, target string, start, end time.Time, detail string) QueryResult {
	resp, err := s.Bridge.QueryFreeBusy(context.Background(), nodeID, podbridge.FreeBusyReq{
		Caller:   caller,
		Target:   target,
		Start:    start,
		End:      end,
		Detailed: detail == DetailLimitedDetails,
	})
	if err != nil {
		return QueryResult{Status: "error", DetailLevel: detail, Reason: "remote pod unreachable"}
	}
	if !resp.Allowed {
		return QueryResult{Status: "denied", DetailLevel: detail, Reason: resp.Error}
	}
	events := convertBridgeEvents(resp.Events)
	var wh *WorkingHours
	if resp.WorkingHours != nil {
		wh = &WorkingHours{
			Timezone:    resp.WorkingHours.Timezone,
			StartMinute: resp.WorkingHours.StartMinute,
			EndMinute:   resp.WorkingHours.EndMinute,
			WorkDays:    append([]int(nil), resp.WorkingHours.WorkDays...),
		}
	}
	return QueryResult{
		Allowed:      true,
		Federated:    true,
		Status:       "ok",
		DetailLevel:  detail,
		Events:       MaskEvents(events, detail),
		WorkingHours: wh,
	}
}

func convertBridgeEvents(in []podbridge.FreeBusyEvent) []Event {
	out := make([]Event, 0, len(in))
	for _, ev := range in {
		item := Event{
			StartTime: ev.StartTime,
			EndTime:   ev.EndTime,
			BusyType:  ev.BusyType,
			Status:    ev.Status,
		}
		if ev.Details != nil {
			item.Subject = ev.Details.Subject
			item.Location = ev.Details.Location
			item.IsPrivate = ev.Details.IsPrivate
		}
		out = append(out, item)
	}
	return out
}

type remoteQueryPayload struct {
	Target   string `json:"target"`
	Start    string `json:"start"`
	End      string `json:"end"`
	Protocol string `json:"protocol"`
}

func (s *Service) queryRemoteHermex(ctx context.Context, st directory.FederationSettings, rel directory.FederationRelationship, req QueryRequest, srcDom, dstDom string) QueryResult {
	if err := ssrfguard.ValidateURL(rel.TargetEndpoint, st.AllowInternal); err != nil {
		return QueryResult{Status: "error", Reason: err.Error()}
	}
	tok, err := s.signOutboundToken(st, rel, req, srcDom, dstDom)
	if err != nil {
		return QueryResult{Status: "error", Reason: err.Error()}
	}
	body, err := json.Marshal(remoteQueryPayload{
		Target:   req.Target,
		Start:    req.Start.UTC().Format(time.RFC3339),
		End:      req.End.UTC().Format(time.RFC3339),
		Protocol: req.Protocol,
	})
	if err != nil {
		return QueryResult{Status: "error", Reason: err.Error()}
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, rel.TargetEndpoint, bytes.NewReader(body))
	if err != nil {
		return QueryResult{Status: "error", Reason: err.Error()}
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+tok)
	resp, err := s.httpClient(st.AllowInternal).Do(httpReq)
	if err != nil {
		return QueryResult{Status: "error", Reason: "partner endpoint unreachable"}
	}
	raw, readErr := readLimitedBody(resp.Body)
	if closeErr := resp.Body.Close(); closeErr != nil && readErr == nil {
		readErr = closeErr
	}
	if readErr != nil {
		return QueryResult{Status: "error", Reason: "partner response read failed"}
	}
	return parseRemoteHermexResponse(resp.StatusCode, raw, rel.OutboundDetail)
}

func (s *Service) signOutboundToken(st directory.FederationSettings, rel directory.FederationRelationship, req QueryRequest, srcDom, dstDom string) (string, error) {
	jti, err := NewJTI()
	if err != nil {
		return "", err
	}
	now := NowUnix()
	ttl := int64(st.TokenTTLSeconds)
	if ttl < 15 {
		ttl = 120
	}
	claims := TokenClaims{
		Issuer:   srcDom,
		Audience: dstDom,
		Subject:  strings.ToLower(strings.TrimSpace(req.Caller)),
		Target:   strings.ToLower(strings.TrimSpace(req.Target)),
		Detail:   rel.OutboundDetail,
		JTI:      jti,
		IssuedAt: now,
		Expires:  now + ttl,
	}
	switch rel.AuthMode {
	case directory.FederationAuthHMAC:
		return SignHMAC(claims, rel.SharedSecret)
	case directory.FederationAuthEd25519:
		return SignEd25519(claims, st.Ed25519KID, st.Ed25519PrivPEM)
	default:
		return "", errors.New("unsupported hermex auth_mode")
	}
}

func parseRemoteHermexResponse(status int, raw []byte, outboundDetail string) QueryResult {
	var parsed QueryResult
	if err := json.Unmarshal(raw, &parsed); err != nil {
		if status != http.StatusOK {
			return QueryResult{Status: "denied", Reason: fmt.Sprintf("partner status %d", status)}
		}
		return QueryResult{Status: "error", Reason: "invalid partner json"}
	}
	if status != http.StatusOK || !parsed.Allowed {
		if parsed.Status == "" {
			parsed.Status = "denied"
		}
		parsed.Allowed = false
		return parsed
	}
	detail := MinDetailLevel(outboundDetail, parsed.DetailLevel)
	if detail == DetailNone {
		detail = DetailAvailabilityOnly
	}
	parsed.Federated = true
	parsed.DetailLevel = detail
	parsed.Events = MaskEvents(parsed.Events, detail)
	return parsed
}

// HandleDiscoveryHTTP serves GET /.well-known/hermex-federation with the server's
// public Ed25519 JWK and inbound federation endpoint path.
func (s *Service) HandleDiscoveryHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s == nil || s.Dir == nil {
		writeFedJSON(w, http.StatusOK, map[string]any{"enabled": false, "keys": []any{}})
		return
	}
	st, err := s.Dir.GetFederationSettings()
	if err != nil {
		writeFedJSON(w, http.StatusInternalServerError, map[string]any{"error": "settings unavailable"})
		return
	}
	keys := make([]map[string]string, 0, 1)
	if st.Ed25519PublicPEM != "" && st.Ed25519KID != "" {
		if jwk, jErr := PublicJWK(st.Ed25519KID, st.Ed25519PublicPEM); jErr == nil {
			keys = append(keys, jwk)
		}
	}
	writeFedJSON(w, http.StatusOK, map[string]any{
		"enabled":  st.Enabled,
		"endpoint": "/ews/federation/freebusy",
		"jwks":     map[string]any{"keys": keys},
		"keys":     keys,
	})
}

// HandleInboundHTTP serves POST /ews/federation/freebusy for remote hermEX peers.
func (s *Service) HandleInboundHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st, ok := s.loadEnabledInboundSettings(w)
	if !ok {
		return
	}
	tok, ok := ExtractBearer(r.Header.Get("Authorization"))
	if !ok {
		writeFedJSON(w, http.StatusUnauthorized, QueryResult{Status: "denied", Reason: "missing bearer token"})
		return
	}
	s.handleInboundAuthorized(w, r, st, tok)
}

func (s *Service) loadEnabledInboundSettings(w http.ResponseWriter) (directory.FederationSettings, bool) {
	if s == nil || s.Dir == nil {
		writeFedJSON(w, http.StatusForbidden, QueryResult{Status: "denied", Reason: "federation disabled"})
		return directory.FederationSettings{}, false
	}
	st, err := s.Dir.GetFederationSettings()
	if err != nil || !st.Enabled {
		writeFedJSON(w, http.StatusForbidden, QueryResult{Status: "denied", Reason: "federation disabled"})
		return directory.FederationSettings{}, false
	}
	return st, true
}

func (s *Service) handleInboundAuthorized(w http.ResponseWriter, r *http.Request, st directory.FederationSettings, tok string) {
	claims, rel, status, reason := s.verifyInboundToken(r.Context(), st, tok)
	if status != http.StatusOK {
		writeFedJSON(w, status, QueryResult{Status: "denied", Reason: reason})
		return
	}
	req, err := parseInboundRequest(r, claims, st.MaxWindowDays)
	if err != nil {
		s.logEvent(newFedLog(rel.ID, "inbound", req, claims.Issuer, claims.Audience, rel.InboundDetail, "denied", err.Error()))
		writeFedJSON(w, http.StatusBadRequest, QueryResult{Status: "denied", Reason: err.Error()})
		return
	}
	res := s.evaluateInboundQuery(rel, claims, req)
	s.logEvent(newFedLog(rel.ID, "inbound", req, claims.Issuer, claims.Audience, res.DetailLevel, res.Status, res.Reason))
	httpStatus := http.StatusOK
	if !res.Allowed && res.Status == "denied" {
		httpStatus = http.StatusForbidden
	}
	writeFedJSON(w, httpStatus, res)
}

func (s *Service) verifyInboundToken(ctx context.Context, st directory.FederationSettings, tok string) (TokenClaims, directory.FederationRelationship, int, string) {
	hint, kid, err := peekTokenRouting(tok)
	if err != nil {
		return TokenClaims{}, directory.FederationRelationship{}, http.StatusUnauthorized, "malformed token"
	}
	rel, found, err := s.Dir.MatchInboundFederation(hint.Audience, hint.Issuer)
	if err != nil || !found {
		return TokenClaims{}, directory.FederationRelationship{}, http.StatusForbidden, "partner domain not trusted"
	}
	now := NowUnix()
	verified, err := s.verifyAgainstRelationship(ctx, st, rel, tok, kid, hint.Audience, hint.Issuer, now)
	if err != nil {
		return TokenClaims{}, rel, http.StatusUnauthorized, "invalid token signature or claims"
	}
	if EmailDomain(verified.Subject) != strings.ToLower(rel.PartnerDomain) || EmailDomain(verified.Target) != strings.ToLower(rel.SourceDomain) {
		return TokenClaims{}, rel, http.StatusForbidden, "token domain mismatch"
	}
	if s.Replay == nil || !s.Replay.Claim(verified.JTI, verified.Expires, now) {
		return TokenClaims{}, rel, http.StatusUnauthorized, "token replay rejected"
	}
	return verified, rel, http.StatusOK, ""
}

func peekTokenRouting(tok string) (TokenClaims, string, error) {
	h, _, _, payload, err := parseJWT(tok)
	if err != nil {
		return TokenClaims{}, "", err
	}
	var c TokenClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return TokenClaims{}, "", err
	}
	return c, h.KID, nil
}

func (s *Service) verifyAgainstRelationship(ctx context.Context, st directory.FederationSettings, rel directory.FederationRelationship, tok, kid, aud, iss string, now int64) (TokenClaims, error) {
	skew := int64(st.ClockSkewSeconds)
	switch rel.AuthMode {
	case directory.FederationAuthHMAC:
		return VerifyHMAC(tok, rel.SharedSecret, rel.PrevSharedSecret, aud, iss, now, skew)
	case directory.FederationAuthEd25519:
		pub, err := s.resolvePartnerKey(ctx, st, rel, kid)
		if err != nil {
			return TokenClaims{}, err
		}
		return VerifyEd25519(tok, pub, aud, iss, now, skew)
	default:
		return TokenClaims{}, errors.New("relationship does not accept jwt")
	}
}

func (s *Service) resolvePartnerKey(ctx context.Context, st directory.FederationSettings, rel directory.FederationRelationship, kid string) (ed25519.PublicKey, error) {
	if rel.PartnerPublicKeyPEM != "" {
		return ParseEd25519PublicPEM(rel.PartnerPublicKeyPEM)
	}
	if rel.PartnerJWKSURL == "" {
		return nil, errors.New("no partner public key configured")
	}
	keys, err := s.fetchJWKS(ctx, st.AllowInternal, rel.PartnerJWKSURL)
	if err != nil {
		return nil, err
	}
	if kid != "" {
		if pub, ok := keys[kid]; ok {
			return pub, nil
		}
		return nil, errors.New("partner jwk kid not found")
	}
	for _, pub := range keys {
		return pub, nil
	}
	return nil, errors.New("partner jwks empty")
}

func (s *Service) fetchJWKS(ctx context.Context, allowInternal bool, rawURL string) (map[string]ed25519.PublicKey, error) {
	if err := ssrfguard.ValidateURL(rawURL, allowInternal); err != nil {
		return nil, err
	}
	if keys, ok := s.getCachedJWKS(rawURL); ok {
		return keys, nil
	}
	raw, err := s.doJWKSGet(ctx, allowInternal, rawURL)
	if err != nil {
		return nil, err
	}
	keys, err := parseJWKSKeys(raw)
	if err != nil {
		return nil, err
	}
	s.storeJWKS(rawURL, keys)
	return keys, nil
}

func (s *Service) getCachedJWKS(rawURL string) (map[string]ed25519.PublicKey, bool) {
	s.jwksMu.Lock()
	defer s.jwksMu.Unlock()
	ent, ok := s.jwksCache[rawURL]
	if ok && time.Now().Before(ent.expires) {
		return ent.keys, true
	}
	return nil, false
}

func (s *Service) doJWKSGet(ctx context.Context, allowInternal bool, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.httpClient(allowInternal).Do(req)
	if err != nil {
		return nil, err
	}
	raw, readErr := readLimitedBody(resp.Body)
	if closeErr := resp.Body.Close(); closeErr != nil && readErr == nil {
		readErr = closeErr
	}
	if readErr != nil || resp.StatusCode != http.StatusOK {
		return nil, errors.New("partner jwks fetch failed")
	}
	return raw, nil
}

func parseJWKSKeys(raw []byte) (map[string]ed25519.PublicKey, error) {
	var doc struct {
		Keys []map[string]string `json:"keys"`
		JWKS struct {
			Keys []map[string]string `json:"keys"`
		} `json:"jwks"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	list := doc.Keys
	if len(list) == 0 {
		list = doc.JWKS.Keys
	}
	out := make(map[string]ed25519.PublicKey, len(list))
	for _, k := range list {
		if k["kty"] != "OKP" || k["crv"] != "Ed25519" || k["x"] == "" {
			continue
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k["x"])
		if err != nil || len(xBytes) != ed25519.PublicKeySize {
			continue
		}
		out[k["kid"]] = ed25519.PublicKey(xBytes)
	}
	if len(out) == 0 {
		return nil, errors.New("no ed25519 keys in jwks")
	}
	return out, nil
}

func (s *Service) storeJWKS(rawURL string, keys map[string]ed25519.PublicKey) {
	s.jwksMu.Lock()
	defer s.jwksMu.Unlock()
	if len(s.jwksCache) >= maxJWKSCacheEntries {
		clear(s.jwksCache)
	}
	s.jwksCache[rawURL] = cachedJWKS{keys: keys, expires: time.Now().Add(jwksCacheTTL)}
}

func parseInboundRequest(r *http.Request, claims TokenClaims, maxDays int) (QueryRequest, error) {
	raw, err := readLimitedBody(http.MaxBytesReader(nil, r.Body, maxInboundBodyBytes))
	if err != nil {
		return QueryRequest{}, errors.New("invalid request body")
	}
	var p remoteQueryPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return QueryRequest{}, errors.New("invalid request json")
	}
	if !strings.EqualFold(strings.TrimSpace(p.Target), claims.Target) {
		return QueryRequest{}, errors.New("target does not match token claim")
	}
	start, err1 := time.Parse(time.RFC3339, p.Start)
	end, err2 := time.Parse(time.RFC3339, p.End)
	if err1 != nil || err2 != nil || !end.After(start) {
		return QueryRequest{}, errors.New("invalid availability window")
	}
	if maxDays <= 0 {
		maxDays = 42
	}
	if end.Sub(start) > time.Duration(maxDays)*24*time.Hour {
		return QueryRequest{}, errors.New("availability window exceeds limit")
	}
	return QueryRequest{Caller: claims.Subject, Target: claims.Target, Start: start, End: end, Protocol: "federation"}, nil
}

func (s *Service) evaluateInboundQuery(rel directory.FederationRelationship, claims TokenClaims, req QueryRequest) QueryResult {
	detail := rel.InboundDetail
	if claims.Detail != "" {
		detail = MinDetailLevel(detail, claims.Detail)
	}
	if detail == DetailNone {
		return QueryResult{Status: "denied", DetailLevel: DetailNone, Reason: "inbound sharing disabled"}
	}
	return s.readTargetAvailability(req.Caller, req.Target, req.Start, req.End, detail)
}

// TestRelationship executes a non-mutating diagnostic probe for a relationship.
func (s *Service) TestRelationship(ctx context.Context, id int64) QueryResult {
	if s == nil || s.Dir == nil {
		return QueryResult{Status: "error", Reason: "federation unavailable"}
	}
	st, err := s.Dir.GetFederationSettings()
	if err != nil {
		return QueryResult{Status: "error", Reason: "settings unavailable"}
	}
	rel, found, err := s.Dir.GetFederationRelationship(id)
	if err != nil || !found {
		return QueryResult{Status: "not_found", Reason: "relationship not found"}
	}
	now := time.Now().UTC().Truncate(time.Hour)
	req := QueryRequest{
		Caller:   "postmaster@" + rel.SourceDomain,
		Target:   "postmaster@" + rel.PartnerDomain,
		Start:    now,
		End:      now.Add(time.Hour),
		Protocol: "test",
	}
	res := s.dispatchOutbound(ctx, st, rel, req, rel.SourceDomain, rel.PartnerDomain)
	s.logEvent(newFedLog(rel.ID, "test", req, rel.SourceDomain, rel.PartnerDomain, res.DetailLevel, res.Status, res.Reason))
	return res
}

func newFedLog(relID int64, dir string, req QueryRequest, srcDom, dstDom, detail, outcome, reason string) directory.FederationLog {
	return directory.FederationLog{
		RelationshipID: relID,
		Direction:      dir,
		Protocol:       req.Protocol,
		Caller:         req.Caller,
		Target:         req.Target,
		SourceDomain:   srcDom,
		PartnerDomain:  dstDom,
		DetailLevel:    detail,
		Outcome:        outcome,
		Reason:         reason,
	}
}

func closeFedStore(st *objectstore.Store, logger *logging.Logger) {
	if err := st.Close(); err != nil && logger != nil {
		logger.Emit(logging.Event{
			Level:     logging.LevelWarn,
			Subsystem: logging.EWS,
			Name:      "federation.store.close",
			Err:       err.Error(),
		})
	}
}

func writeFedJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return
	}
}
