package ldapserver

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

const (
	resSuccess                 = 0
	resOperationsError         = 1
	resProtocolError           = 2
	resTimeLimitExceeded       = 3
	resSizeLimitExceeded       = 4
	resAuthMethodNotSupported  = 7
	resUnavailableCriticalExt  = 12
	resConfidentialityRequired = 13
	resInvalidDNSyntax         = 34
	resInvalidCredentials      = 49
	resInsufficientAccess      = 50
	resUnwillingToPerform      = 53
)

func (sess *session) dispatchMessage(msg berNode) bool {
	if msg.tag != tagSequence || len(msg.items) < 2 {
		return true
	}
	msgID, err := msg.items[0].asInt()
	if err != nil {
		return true
	}
	ctrls, err := parseLDAPControls(msg)
	if err != nil {
		return sess.sendResult(msgID, appExtendedResponse, resProtocolError, "", "malformed LDAP control") != nil
	}
	return sess.routeOp(msgID, msg.items[1], ctrls)
}

func (sess *session) routeOp(msgID int64, op berNode, ctrls []ldapControl) bool {
	switch op.tag {
	case appBindRequest:
		return sess.handleBind(msgID, op) != nil
	case appUnbindRequest:
		return true
	case appSearchRequest:
		return sess.handleSearch(msgID, op, ctrls) != nil
	case appAbandonRequest:
		return false
	case appExtendedRequest:
		return sess.handleExtended(msgID, op) != nil
	default:
		return sess.refuseWriteOp(msgID, op.tag) != nil
	}
}

func (sess *session) refuseWriteOp(msgID int64, reqTag byte) error {
	respTag, ok := writeResponseTag(reqTag)
	if !ok {
		return sess.sendResult(msgID, appExtendedResponse, resProtocolError, "", "unsupported LDAP operation")
	}
	return sess.sendResult(msgID, respTag, resUnwillingToPerform, "", "read-only LDAP directory")
}

func writeResponseTag(reqTag byte) (byte, bool) {
	switch reqTag {
	case appModifyRequest:
		return appModifyResponse, true
	case appAddRequest:
		return appAddResponse, true
	case appDelRequest:
		return appDelResponse, true
	case appModifyDNRequest:
		return appModifyDNResponse, true
	case appCompareRequest:
		return appCompareResponse, true
	default:
		return 0, false
	}
}

func (sess *session) handleBind(msgID int64, op berNode) error {
	if len(op.items) < 3 {
		return sess.sendResult(msgID, appBindResponse, resProtocolError, "", "malformed bind request")
	}
	version, err := op.items[0].asInt()
	if err != nil || version != 3 {
		return sess.sendResult(msgID, appBindResponse, resProtocolError, "", "only LDAPv3 is supported")
	}
	dn, err := op.items[1].asString()
	if err != nil {
		return sess.sendResult(msgID, appBindResponse, resInvalidDNSyntax, "", "invalid bind DN")
	}
	authNode := op.items[2]
	if authNode.tag != 0x80 {
		return sess.sendResult(msgID, appBindResponse, resAuthMethodNotSupported, "", "only simple bind is supported")
	}
	return sess.processSimpleBind(msgID, strings.TrimSpace(dn), string(authNode.value))
}

func (sess *session) processSimpleBind(msgID int64, dn, password string) error {
	if dn == "" && password == "" {
		sess.bound = false
		sess.bindDN = ""
		sess.scope = directory.LDAPServiceBind{}
		return sess.sendResult(msgID, appBindResponse, resSuccess, "", "")
	}
	cfg, err := sess.srv.effectiveSettings()
	if err != nil || !cfg.Enabled {
		return sess.sendResult(msgID, appBindResponse, resUnwillingToPerform, "", "LDAP server is disabled")
	}
	if cfg.RequireTLS && !sess.isTLS {
		return sess.sendResult(msgID, appBindResponse, resConfidentialityRequired, "", "TLS is required before bind")
	}
	if !sess.authAllowed(dn) {
		sess.srv.emit(logging.LevelWarn, "bind.ratelimited", remoteAddrStr(sess.nc), dn, nil, "")
		return sess.sendResult(msgID, appBindResponse, resInvalidCredentials, "", "too many failed attempts")
	}
	if sess.tryBind(cfg, dn, password) {
		sess.recordAuthSuccess(dn)
		sess.srv.emit(logging.LevelInfo, "bind.ok", remoteAddrStr(sess.nc), sess.bindDN, nil, "")
		return sess.sendResult(msgID, appBindResponse, resSuccess, "", "")
	}
	sess.recordAuthFailure(dn)
	sess.srv.emit(logging.LevelWarn, "bind.fail", remoteAddrStr(sess.nc), dn, nil, "")
	return sess.sendResult(msgID, appBindResponse, resInvalidCredentials, "", "invalid credentials")
}

func (sess *session) tryBind(cfg directory.LDAPServerSettings, dn, password string) bool {
	if dn == "" || password == "" {
		return false
	}
	bind, ok, err := sess.srv.Dir.AuthenticateLDAPServiceBind(dn, password)
	if err != nil {
		sess.srv.emit(logging.LevelError, "bind.error", remoteAddrStr(sess.nc), dn, err, "")
		return false
	}
	if ok {
		sess.bound = true
		sess.bindDN = bind.BindDN
		sess.scope = bind
		return true
	}
	if !cfg.AllowUserBind || sess.srv.Auth == nil {
		return false
	}
	return sess.tryUserBind(dn, password)
}

func (sess *session) tryUserBind(dn, password string) bool {
	email := extractBindEmail(dn)
	if email == "" {
		return false
	}
	_, ok := directory.AuthenticateClientContext(sess.srv.Auth, email, password, "ldap", remoteAddrStr(sess.nc))
	if !ok {
		return false
	}
	scope, found, err := sess.srv.Dir.LDAPUserBindScope(email)
	if err != nil || !found {
		return false
	}
	sess.bound = true
	sess.bindDN = scope.BindDN
	sess.scope = scope
	return true
}

func extractBindEmail(dn string) string {
	trimmed := strings.TrimSpace(dn)
	if strings.Contains(trimmed, "@") && !strings.Contains(trimmed, "=") {
		return strings.ToLower(trimmed)
	}
	first, _, hasComma := strings.Cut(trimmed, ",")
	if !hasComma {
		first = trimmed
	}
	k, v, hasEq := strings.Cut(first, "=")
	if !hasEq {
		return ""
	}
	if strings.EqualFold(strings.TrimSpace(k), "mail") && strings.Contains(v, "@") {
		return strings.ToLower(strings.TrimSpace(v))
	}
	return ""
}

func (sess *session) handleExtended(msgID int64, op berNode) error {
	if len(op.items) < 1 {
		return sess.sendResult(msgID, appExtendedResponse, resProtocolError, "", "missing extended request OID")
	}
	oid, err := op.items[0].asString()
	if err != nil {
		return sess.sendResult(msgID, appExtendedResponse, resProtocolError, "", "invalid extended request OID")
	}
	switch oid {
	case oidStartTLS:
		return sess.handleStartTLS(msgID)
	case oidWhoAmI:
		authz := ""
		if sess.bound {
			authz = "dn:" + sess.bindDN
		}
		extra := encodeBER(0x8B, []byte(authz))
		return sess.sendResult(msgID, appExtendedResponse, resSuccess, "", "", extra)
	default:
		return sess.sendResult(msgID, appExtendedResponse, resProtocolError, "", "unsupported extended operation")
	}
}

func (sess *session) handleStartTLS(msgID int64) error {
	if sess.isTLS || sess.srv.TLSConfig == nil {
		return sess.sendResult(msgID, appExtendedResponse, resOperationsError, "", "StartTLS unavailable")
	}
	extra := encodeBER(0x8A, []byte(oidStartTLS))
	if err := sess.sendResult(msgID, appExtendedResponse, resSuccess, "", "", extra); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultTLSDeadline)
	defer cancel()
	tlsConn := tls.Server(sess.nc, sess.srv.TLSConfig)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		sess.srv.emit(logging.LevelWarn, "starttls.fail", remoteAddrStr(sess.nc), "", err, "")
		return err
	}
	sess.nc = tlsConn
	sess.r = bufio.NewReaderSize(tlsConn, 16*1024)
	sess.isTLS = true
	return nil
}

type searchParams struct {
	baseDN    string
	scope     int64
	sizeLimit int64
	timeLimit int64
	typesOnly bool
	filter    ldapFilter
	filterKey string
	attrs     []string
}

func parseSearchParams(op berNode) (searchParams, error) {
	var p searchParams
	if len(op.items) < 8 {
		return p, errBERTruncated
	}
	var err error
	if p.baseDN, err = op.items[0].asString(); err != nil {
		return p, err
	}
	if p.scope, err = op.items[1].asInt(); err != nil {
		return p, err
	}
	if p.sizeLimit, err = op.items[3].asInt(); err != nil {
		return p, err
	}
	if p.timeLimit, err = op.items[4].asInt(); err != nil {
		return p, err
	}
	if p.typesOnly, err = op.items[5].asBool(); err != nil {
		return p, err
	}
	if p.filter, err = parseFilter(op.items[6], 0); err != nil {
		return p, err
	}
	p.filterKey = fmt.Sprintf("%02x:%s", op.items[6].tag, hex.EncodeToString(op.items[6].value))
	for _, a := range op.items[7].items {
		name, aerr := a.asString()
		if aerr != nil {
			return p, aerr
		}
		p.attrs = append(p.attrs, name)
	}
	return p, nil
}

func (sess *session) handleSearch(msgID int64, op berNode, ctrls []ldapControl) error {
	p, err := parseSearchParams(op)
	if err != nil {
		return sess.sendResult(msgID, appSearchResultDone, resProtocolError, "", "invalid search request")
	}
	paged, code, diag := resolveSearchControls(ctrls, p.sizeLimit)
	if code != resSuccess {
		return sess.sendResult(msgID, appSearchResultDone, code, "", diag)
	}
	return sess.routeSearchTarget(msgID, p, paged)
}

func resolveSearchControls(ctrls []ldapControl, sizeLimit int64) (*pagedRequest, int, string) {
	paged, unknownCritical, err := extractSearchControls(ctrls)
	if err != nil {
		return nil, resProtocolError, "invalid pagedResults control"
	}
	if unknownCritical {
		return nil, resUnavailableCriticalExt, "unsupported critical extension"
	}
	// RFC 2696 §3: ignore pagedResults when requested pageSize >= explicit client sizeLimit.
	if paged != nil && paged.pageSize > 0 && sizeLimit > 0 && paged.pageSize >= sizeLimit {
		return nil, resSuccess, ""
	}
	return paged, resSuccess, ""
}

func (sess *session) routeSearchTarget(msgID int64, p searchParams, paged *pagedRequest) error {
	if p.baseDN == "" && p.scope == 0 {
		return sess.sendRootDSE(msgID, p, paged)
	}
	if strings.EqualFold(p.baseDN, "cn=subschema") && p.scope == 0 {
		return sess.sendSingleObject(msgID, buildSubschema(), p, paged)
	}
	return sess.executeDirectorySearch(msgID, p, paged)
}

func (sess *session) sendRootDSE(msgID int64, p searchParams, paged *pagedRequest) error {
	var contexts []string
	if sess.bound && sess.srv.Dir != nil {
		loaded, err := sess.srv.Dir.ListLDAPNamingContexts(sess.scope)
		if err == nil {
			contexts = loaded
		}
	}
	return sess.sendSingleObject(msgID, buildRootDSE(contexts), p, paged)
}

func (sess *session) sendSingleObject(msgID int64, obj ldapObject, p searchParams, paged *pagedRequest) error {
	matched := 0
	if p.filter.matches(obj.index) {
		matched = 1
		if paged == nil || paged.pageSize > 0 {
			if err := sess.writeBytes(encodeSearchEntry(msgID, obj, p.attrs, p.typesOnly)); err != nil {
				return err
			}
		}
	}
	var respCtrl []byte
	if paged != nil {
		respCtrl = encodePagedResponseControl(matched, "")
	}
	return sess.sendResultWithControls(msgID, appSearchResultDone, resSuccess, "", "", respCtrl)
}

func (sess *session) executeDirectorySearch(msgID int64, p searchParams, paged *pagedRequest) error {
	cfg, err := sess.srv.effectiveSettings()
	if err != nil || !cfg.Enabled {
		return sess.sendResult(msgID, appSearchResultDone, resUnwillingToPerform, "", "LDAP server is disabled")
	}
	if cfg.RequireTLS && !sess.isTLS {
		return sess.sendResult(msgID, appSearchResultDone, resConfidentialityRequired, "", "TLS is required before search")
	}
	scope, allowed := sess.searchScope(cfg)
	if !allowed {
		return sess.sendResult(msgID, appSearchResultDone, resInsufficientAccess, "", "authentication required")
	}
	if paged != nil {
		return sess.executePagedSearch(msgID, p, cfg, scope, paged)
	}
	entries, err := sess.srv.Dir.ListLDAPExportEntries(scope, cfg.MaxResults+1)
	if err != nil {
		sess.srv.emit(logging.LevelError, "search.error", remoteAddrStr(sess.nc), sess.bindDN, err, "")
		return sess.sendResult(msgID, appSearchResultDone, resOperationsError, "", "directory query failed")
	}
	return sess.streamSearchResults(msgID, p, cfg, entries)
}

func (sess *session) executePagedSearch(msgID int64, p searchParams, cfg directory.LDAPServerSettings, scope directory.LDAPServiceBind, paged *pagedRequest) error {
	now := time.Now()
	if paged.cookie != "" {
		return sess.resumePagedSearch(msgID, p, cfg, paged, now)
	}
	fetchCap := cfg.MaxResults + 1
	if sess.bound && directory.MaxLDAPResultsCap > cfg.MaxResults {
		fetchCap = directory.MaxLDAPResultsCap + 1
	}
	entries, err := sess.srv.Dir.ListLDAPExportEntries(scope, fetchCap)
	if err != nil {
		sess.srv.emit(logging.LevelError, "search.error", remoteAddrStr(sess.nc), sess.bindDN, err, "")
		return sess.sendResult(msgID, appSearchResultDone, resOperationsError, "", "directory query failed")
	}
	matched := collectMatchingObjects(entries, p, cfg, sess.bound)
	if paged.pageSize == 0 {
		ctrl := encodePagedResponseControl(len(matched), "")
		return sess.sendResultWithControls(msgID, appSearchResultDone, resSuccess, "", "", ctrl)
	}
	st := &pagedSearchState{
		baseDN: p.baseDN, scope: p.scope, typesOnly: p.typesOnly, filterKey: p.filterKey,
		entries: matched, offset: 0, total: len(matched),
	}
	return sess.emitPagedSlice(msgID, p, cfg, st, int(paged.pageSize), now)
}

func (sess *session) resumePagedSearch(msgID int64, p searchParams, cfg directory.LDAPServerSettings, paged *pagedRequest, now time.Time) error {
	if paged.pageSize == 0 {
		if !sess.abandonPagedState(paged.cookie, now) {
			return sess.sendResult(msgID, appSearchResultDone, resUnwillingToPerform, "", "unknown or expired paging cookie")
		}
		ctrl := encodePagedResponseControl(0, "")
		return sess.sendResultWithControls(msgID, appSearchResultDone, resSuccess, "", "", ctrl)
	}
	st, ok := sess.takePagedState(paged.cookie, p, now)
	if !ok {
		return sess.sendResult(msgID, appSearchResultDone, resUnwillingToPerform, "", "unknown or expired paging cookie")
	}
	return sess.emitPagedSlice(msgID, p, cfg, st, int(paged.pageSize), now)
}

func (sess *session) emitPagedSlice(msgID int64, p searchParams, cfg directory.LDAPServerSettings, st *pagedSearchState, reqPageSize int, now time.Time) error {
	pageSize := min(reqPageSize, cfg.MaxResults)
	if pageSize < 1 {
		pageSize = 1
	}
	end := min(st.offset+pageSize, len(st.entries))
	for i := st.offset; i < end; i++ {
		if err := sess.writeBytes(encodeSearchEntry(msgID, st.entries[i], p.attrs, p.typesOnly)); err != nil {
			return err
		}
	}
	st.offset = end
	if st.offset >= len(st.entries) {
		return sess.sendResultWithControls(msgID, appSearchResultDone, resSuccess, "", "", encodePagedResponseControl(st.total, ""))
	}
	nextCookie, err := sess.storePagedState(st, now)
	if err != nil {
		return sess.sendResult(msgID, appSearchResultDone, resUnwillingToPerform, "", "too many concurrent paged searches")
	}
	return sess.sendResultWithControls(msgID, appSearchResultDone, resSuccess, "", "", encodePagedResponseControl(st.total, nextCookie))
}

func collectMatchingObjects(entries []directory.LDAPDirectoryEntry, p searchParams, cfg directory.LDAPServerSettings, isBound bool) []ldapObject {
	memberOf := buildMemberOfIndex(entries)
	capLimit := cfg.MaxResults
	if isBound && directory.MaxLDAPResultsCap > capLimit {
		capLimit = directory.MaxLDAPResultsCap
	}
	if p.sizeLimit > 0 && p.sizeLimit < int64(capLimit) {
		capLimit = int(p.sizeLimit)
	}
	out := make([]ldapObject, 0)
	for _, entry := range entries {
		if !scopeMatch(entry.DN, p.baseDN, p.scope) {
			continue
		}
		obj := buildLDAPObject(entry, memberOf[strings.ToLower(strings.TrimSpace(entry.DN))])
		if !p.filter.matches(obj.index) {
			continue
		}
		out = append(out, obj)
		if len(out) >= capLimit {
			break
		}
	}
	return out
}

func stringsEqualFoldTrim(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func (sess *session) searchScope(cfg directory.LDAPServerSettings) (directory.LDAPServiceBind, bool) {
	if sess.bound {
		return sess.scope, true
	}
	if !cfg.AllowAnonymous {
		return directory.LDAPServiceBind{}, false
	}
	return directory.LDAPServiceBind{
		IncludeContacts: true,
		IncludeRooms:    true,
		IncludeGroups:   true,
	}, true
}

func (sess *session) streamSearchResults(msgID int64, p searchParams, cfg directory.LDAPServerSettings, entries []directory.LDAPDirectoryEntry) error {
	limit := effectiveSearchLimit(p.sizeLimit, cfg.MaxResults)
	deadline := time.Now().Add(effectiveSearchDuration(p.timeLimit, cfg.MaxSearchSeconds))
	memberOf := buildMemberOfIndex(entries)
	sent := 0
	for _, entry := range entries {
		if time.Now().After(deadline) {
			return sess.sendResult(msgID, appSearchResultDone, resTimeLimitExceeded, "", "search time limit exceeded")
		}
		if !scopeMatch(entry.DN, p.baseDN, p.scope) {
			continue
		}
		obj := buildLDAPObject(entry, memberOf[strings.ToLower(strings.TrimSpace(entry.DN))])
		if !p.filter.matches(obj.index) {
			continue
		}
		if sent >= limit {
			return sess.sendResult(msgID, appSearchResultDone, resSizeLimitExceeded, "", "search size limit exceeded")
		}
		if err := sess.writeBytes(encodeSearchEntry(msgID, obj, p.attrs, p.typesOnly)); err != nil {
			return err
		}
		sent++
	}
	return sess.sendResult(msgID, appSearchResultDone, resSuccess, "", "")
}

func effectiveSearchLimit(requested int64, maxResults int) int {
	if requested > 0 && requested < int64(maxResults) {
		return int(requested)
	}
	return maxResults
}

func effectiveSearchDuration(requested int64, maxSeconds int) time.Duration {
	if requested > 0 && requested < int64(maxSeconds) {
		return time.Duration(requested) * time.Second
	}
	return time.Duration(maxSeconds) * time.Second
}
