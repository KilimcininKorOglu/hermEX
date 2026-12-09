package ews

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ediscovery"
	"hermex/internal/kql"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
)

type ewsDiscoveryDir interface {
	directory.DiscoveryAuthorizer
	ediscovery.Directory
	ListEDiscoveryHolds(caseID int64) ([]directory.EDiscoveryHold, error)
	GetEDiscoveryHoldByGUID(guid string) (directory.EDiscoveryHold, bool, error)
	CreateEDiscoveryHold(h directory.EDiscoveryHold) (int64, error)
	UpdateEDiscoveryHold(h directory.EDiscoveryHold) (bool, error)
	DeleteEDiscoveryHold(id int64) (bool, error)
	ListEDiscoverySearches(caseID int64) ([]directory.EDiscoverySearch, error)
}

var allowedManagementRoles = map[string]bool{
	"mailbox search":           true,
	"legal hold":               true,
	"mailbox import export":    true,
	"discoverymanagement":      true,
	"applicationimpersonation": true,
	"mailboxsearch":            true,
	"legalhold":                true,
}

func (s *Server) discoveryDir() (ewsDiscoveryDir, bool) {
	if s == nil || s.accounts == nil {
		return nil, false
	}
	d, ok := s.accounts.(ewsDiscoveryDir)
	return d, ok
}

func (s *Server) isDiscoveryCaller(email string) bool {
	da, ok := s.accounts.(directory.DiscoveryAuthorizer)
	if !ok {
		return false
	}
	allowed, err := da.HasDiscoveryAccessByEmail(email)
	return err == nil && allowed
}

func (s *Server) newEDiscoveryManager(d ediscovery.Directory) *ediscovery.Manager {
	return ediscovery.NewManager(d, s.Paths, s.Bridge, 0, s.Logger)
}

func (s *Server) requireDiscoveryAccess(w http.ResponseWriter, sess *session, op string) (ewsDiscoveryDir, bool) {
	if !validManagementRoleHeader(sess.mgmtRole) {
		s.recordEWSAudit(nil, sess.realUser, directory.AuditActorAdmin, "ews.ediscovery."+op, directory.AuditOutcomeDenied, "", map[string]any{"reason": "invalid_management_role"})
		writeSOAPFault(w, "ErrorInvalidManagementRoleHeader", "invalid ManagementRole SOAP header")
		return nil, false
	}
	d, ok := s.discoveryDir()
	if !ok {
		s.recordEWSAudit(nil, sess.realUser, directory.AuditActorAdmin, "ews.ediscovery."+op, directory.AuditOutcomeDenied, "", map[string]any{"reason": "directory_unavailable"})
		writeSOAPFault(w, "ErrorAccessDenied", "eDiscovery requires DiscoveryManagement role")
		return nil, false
	}
	allowed, err := d.HasDiscoveryAccessByEmail(sess.realUser)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "failed checking eDiscovery authorization", err)
		return nil, false
	}
	if !allowed {
		s.recordEWSAudit(nil, sess.realUser, directory.AuditActorAdmin, "ews.ediscovery."+op, directory.AuditOutcomeDenied, "", map[string]any{"reason": "rbac_denied"})
		writeSOAPFault(w, "ErrorAccessDenied", "caller lacks DiscoveryManagement role")
		return nil, false
	}
	return d, true
}

func validManagementRoleHeader(hdr *managementRoleHeader) bool {
	if hdr == nil {
		return true
	}
	if len(hdr.UserRoles) == 0 && len(hdr.ApplicationRoles) == 0 {
		return false
	}
	for _, r := range hdr.UserRoles {
		if !allowedManagementRoles[strings.ToLower(strings.TrimSpace(r))] {
			return false
		}
	}
	for _, r := range hdr.ApplicationRoles {
		if !allowedManagementRoles[strings.ToLower(strings.TrimSpace(r))] {
			return false
		}
	}
	return true
}

// --- GetSearchableMailboxes ---

type getSearchableMailboxesReq struct {
	SearchFilter          string `xml:"SearchFilter"`
	ExpandGroupMembership bool   `xml:"ExpandGroupMembership"`
}

type searchableMailboxXML struct {
	GUID              string `xml:"Guid"`
	PrimarySMTP       string `xml:"PrimarySmtpAddress"`
	IsExternalMailbox bool   `xml:"IsExternalMailbox"`
	ExternalEmailAddr string `xml:"ExternalEmailAddress"`
	DisplayName       string `xml:"DisplayName"`
	IsMembershipGroup bool   `xml:"IsMembershipGroup"`
	ReferenceID       string `xml:"ReferenceId"`
}

func mailboxGUID(seed string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(seed))))
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

type getSearchableMailboxesResp struct {
	XMLName             xml.Name               `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetSearchableMailboxesResponse"`
	ResponseClass       string                 `xml:"ResponseClass,attr"`
	ResponseCode        string                 `xml:"ResponseCode"`
	SearchableMailboxes []searchableMailboxXML `xml:"SearchableMailboxes>http://schemas.microsoft.com/exchange/services/2006/types SearchableMailbox"`
}

func (s *Server) handleGetSearchableMailboxes(w http.ResponseWriter, inner []byte, sess *session) {
	d, ok := s.requireDiscoveryAccess(w, sess, "GetSearchableMailboxes")
	if !ok {
		return
	}
	var req getSearchableMailboxesReq
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetSearchableMailboxes: invalid XML", err)
		return
	}
	boxes, err := d.ListSearchableMailboxes(req.SearchFilter, req.ExpandGroupMembership)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "GetSearchableMailboxes failed", err)
		return
	}
	out := make([]searchableMailboxXML, 0, len(boxes))
	for _, b := range boxes {
		guidSeed := b.LegacyDN
		if guidSeed == "" {
			guidSeed = b.Email
		}
		out = append(out, searchableMailboxXML{
			GUID:              mailboxGUID(guidSeed),
			PrimarySMTP:       b.Email,
			IsExternalMailbox: b.IsExternal,
			ExternalEmailAddr: b.Email,
			DisplayName:       b.DisplayName,
			IsMembershipGroup: b.IsGroup,
			ReferenceID:       b.LegacyDN,
		})
	}
	s.recordEWSAudit(nil, sess.realUser, directory.AuditActorAdmin, "ews.ediscovery.GetSearchableMailboxes", directory.AuditOutcomeSuccess, "", map[string]any{"count": len(out)})
	writeResponse(w, getSearchableMailboxesResp{
		ResponseClass:       "Success",
		ResponseCode:        "NoError",
		SearchableMailboxes: out,
	})
}

// --- GetDiscoverySearchConfiguration ---

type getDiscoveryConfigReq struct {
	SearchID                     string `xml:"SearchId"`
	ExpandGroupMembership        bool   `xml:"ExpandGroupMembership"`
	InPlaceHoldConfigurationOnly bool   `xml:"InPlaceHoldConfigurationOnly"`
}

type discoverySearchConfigXML struct {
	SearchID            string                 `xml:"SearchId"`
	SearchQuery         string                 `xml:"SearchQuery,omitempty"`
	SearchableMailboxes []searchableMailboxXML `xml:"SearchableMailboxes>SearchableMailbox,omitempty"`
	InPlaceHoldIdentity string                 `xml:"InPlaceHoldIdentity,omitempty"`
	ManagedByOrg        string                 `xml:"ManagedByOrganization,omitempty"`
	Language            string                 `xml:"Language,omitempty"`
}

type getDiscoveryConfigResp struct {
	XMLName        xml.Name                   `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetDiscoverySearchConfigurationResponse"`
	ResponseClass  string                     `xml:"ResponseClass,attr"`
	ResponseCode   string                     `xml:"ResponseCode"`
	Configurations []discoverySearchConfigXML `xml:"DiscoverySearchConfigurations>http://schemas.microsoft.com/exchange/services/2006/types DiscoverySearchConfiguration"`
}

func (s *Server) handleGetDiscoverySearchConfiguration(w http.ResponseWriter, inner []byte, sess *session) {
	d, ok := s.requireDiscoveryAccess(w, sess, "GetDiscoverySearchConfiguration")
	if !ok {
		return
	}
	var req getDiscoveryConfigReq
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetDiscoverySearchConfiguration: invalid XML", err)
		return
	}
	cfgs, err := s.collectDiscoveryConfigurations(d, req)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "GetDiscoverySearchConfiguration failed", err)
		return
	}
	s.recordEWSAudit(nil, sess.realUser, directory.AuditActorAdmin, "ews.ediscovery.GetDiscoverySearchConfiguration", directory.AuditOutcomeSuccess, req.SearchID, map[string]any{"count": len(cfgs)})
	writeResponse(w, getDiscoveryConfigResp{
		ResponseClass:  "Success",
		ResponseCode:   "NoError",
		Configurations: cfgs,
	})
}

func (s *Server) collectDiscoveryConfigurations(d ewsDiscoveryDir, req getDiscoveryConfigReq) ([]discoverySearchConfigXML, error) {
	holds, err := d.ListEDiscoveryHolds(0)
	if err != nil {
		return nil, err
	}
	needle := strings.TrimSpace(req.SearchID)
	cfgs := buildHoldConfigsXML(holds, needle)
	if req.InPlaceHoldConfigurationOnly {
		return cfgs, nil
	}
	return appendSavedSearchConfigsXML(d, cfgs, needle)
}

func matchesDiscoveryFilter(guid, name, needle string) bool {
	return needle == "" || strings.EqualFold(guid, needle) || strings.EqualFold(name, needle)
}

func buildHoldConfigsXML(holds []directory.EDiscoveryHold, needle string) []discoverySearchConfigXML {
	var cfgs []discoverySearchConfigXML
	for _, h := range holds {
		if !matchesDiscoveryFilter(h.HoldGUID, h.Name, needle) {
			continue
		}
		cfgs = append(cfgs, discoverySearchConfigXML{
			SearchID:            h.HoldGUID,
			SearchQuery:         h.Query,
			InPlaceHoldIdentity: h.HoldGUID,
			SearchableMailboxes: holdTargetsToSearchableXML(h.Targets),
			Language:            "en-US",
		})
	}
	return cfgs
}

func appendSavedSearchConfigsXML(d ewsDiscoveryDir, cfgs []discoverySearchConfigXML, needle string) ([]discoverySearchConfigXML, error) {
	searches, err := d.ListEDiscoverySearches(0)
	if err != nil {
		return nil, err
	}
	for _, sr := range searches {
		if !matchesDiscoveryFilter(sr.SearchGUID, sr.Name, needle) {
			continue
		}
		cfgs = append(cfgs, discoverySearchConfigXML{
			SearchID:            sr.SearchGUID,
			SearchQuery:         sr.Query,
			SearchableMailboxes: stringsToSearchableXML(sr.ScopeTargets),
			Language:            "en-US",
		})
	}
	return cfgs, nil
}

func holdTargetsToSearchableXML(targets []directory.EDiscoveryHoldTarget) []searchableMailboxXML {
	out := make([]searchableMailboxXML, 0, len(targets))
	for _, tgt := range targets {
		out = append(out, searchableMailboxXML{
			GUID:        mailboxGUID(tgt.TargetLabel),
			PrimarySMTP: tgt.TargetLabel,
			DisplayName: tgt.TargetLabel,
			ReferenceID: tgt.TargetLabel,
		})
	}
	return out
}

func stringsToSearchableXML(targets []string) []searchableMailboxXML {
	out := make([]searchableMailboxXML, 0, len(targets))
	for _, t := range targets {
		out = append(out, searchableMailboxXML{
			GUID:        mailboxGUID(t),
			PrimarySMTP: t,
			DisplayName: t,
			ReferenceID: t,
		})
	}
	return out
}

// --- SearchMailboxes ---

type mailboxSearchScopeXML struct {
	Mailbox     string `xml:"Mailbox"`
	SearchScope string `xml:"SearchScope"`
}

type mailboxQueryXML struct {
	Query  string                  `xml:"Query"`
	Scopes []mailboxSearchScopeXML `xml:"MailboxSearchScopes>MailboxSearchScope"`
}

type searchMailboxesReq struct {
	SearchQueries     []mailboxQueryXML `xml:"SearchQueries>MailboxQuery"`
	ResultType        string            `xml:"ResultType"`
	SortBy            *fieldOrderSpec   `xml:"SortBy"`
	Language          string            `xml:"Language"`
	Deduplication     bool              `xml:"Deduplication"`
	PerformDedup      bool              `xml:"PerformDeduplication"`
	PageSize          int               `xml:"PageSize"`
	PageItemReference string            `xml:"PageItemReference"`
	PageDirection     string            `xml:"PageDirection"`
}

type searchPreviewItemXML struct {
	Id            ediscItemIDAttr  `xml:"http://schemas.microsoft.com/exchange/services/2006/types Id"`
	Mailbox       string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types Mailbox>MailboxId,omitempty"`
	ParentID      *ediscItemIDAttr `xml:"http://schemas.microsoft.com/exchange/services/2006/types ParentId,omitempty"`
	ItemClass     string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types ItemClass,omitempty"`
	UniqueHash    string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types UniqueHash,omitempty"`
	SortValue     string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types SortValue,omitempty"`
	OwaLink       string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types OwaLink,omitempty"`
	Sender        string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types Sender,omitempty"`
	ToRecipients  []string         `xml:"http://schemas.microsoft.com/exchange/services/2006/types ToRecipients>SmtpAddress,omitempty"`
	CcRecipients  []string         `xml:"http://schemas.microsoft.com/exchange/services/2006/types CcRecipients>SmtpAddress,omitempty"`
	BccRecipients []string         `xml:"http://schemas.microsoft.com/exchange/services/2006/types BccRecipients>SmtpAddress,omitempty"`
	CreatedTime   string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types CreatedTime,omitempty"`
	ReceivedTime  string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types ReceivedTime,omitempty"`
	SentTime      string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types SentTime,omitempty"`
	Subject       string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types Subject,omitempty"`
	Size          int64            `xml:"http://schemas.microsoft.com/exchange/services/2006/types Size"`
	Preview       string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types Preview,omitempty"`
	Importance    string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types Importance,omitempty"`
	Read          *bool            `xml:"http://schemas.microsoft.com/exchange/services/2006/types Read,omitempty"`
	HasAttachment bool             `xml:"http://schemas.microsoft.com/exchange/services/2006/types HasAttachment"`
}

type ediscItemIDAttr struct {
	ID string `xml:"Id,attr"`
}

type keywordStatXML struct {
	Keyword  string `xml:"http://schemas.microsoft.com/exchange/services/2006/types Keyword"`
	ItemHits int64  `xml:"http://schemas.microsoft.com/exchange/services/2006/types ItemHits"`
	Size     int64  `xml:"http://schemas.microsoft.com/exchange/services/2006/types Size"`
}

type mailboxStatXML struct {
	MailboxID   string `xml:"http://schemas.microsoft.com/exchange/services/2006/types MailboxId"`
	DisplayName string `xml:"http://schemas.microsoft.com/exchange/services/2006/types DisplayName"`
	ItemCount   int64  `xml:"http://schemas.microsoft.com/exchange/services/2006/types ItemCount"`
	Size        int64  `xml:"http://schemas.microsoft.com/exchange/services/2006/types Size"`
}

type searchMailboxesResultXML struct {
	ResultType    string                 `xml:"http://schemas.microsoft.com/exchange/services/2006/types ResultType"`
	ItemCount     int64                  `xml:"http://schemas.microsoft.com/exchange/services/2006/types ItemCount"`
	Size          int64                  `xml:"http://schemas.microsoft.com/exchange/services/2006/types Size"`
	PageItemCount int                    `xml:"http://schemas.microsoft.com/exchange/services/2006/types PageItemCount"`
	PageItemSize  int64                  `xml:"http://schemas.microsoft.com/exchange/services/2006/types PageItemSize"`
	KeywordStats  []keywordStatXML       `xml:"http://schemas.microsoft.com/exchange/services/2006/types KeywordStats>KeywordStat,omitempty"`
	Items         []searchPreviewItemXML `xml:"http://schemas.microsoft.com/exchange/services/2006/types Items>SearchPreviewItem,omitempty"`
	MailboxStats  []mailboxStatXML       `xml:"http://schemas.microsoft.com/exchange/services/2006/types MailboxStats>MailboxStat,omitempty"`
}

type searchMailboxesRespMsg struct {
	ResponseClass      string                    `xml:"ResponseClass,attr"`
	ResponseCode       string                    `xml:"ResponseCode"`
	MessageText        string                    `xml:"MessageText,omitempty"`
	SearchMailboxesRes *searchMailboxesResultXML `xml:"SearchMailboxesResult,omitempty"`
}

type searchMailboxesResponse struct {
	XMLName  xml.Name                 `xml:"http://schemas.microsoft.com/exchange/services/2006/messages SearchMailboxesResponse"`
	Messages []searchMailboxesRespMsg `xml:"ResponseMessages>SearchMailboxesResponseMessage"`
}

func (s *Server) handleSearchMailboxes(w http.ResponseWriter, inner []byte, sess *session) {
	d, ok := s.requireDiscoveryAccess(w, sess, "SearchMailboxes")
	if !ok {
		return
	}
	var req searchMailboxesReq
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "SearchMailboxes: invalid XML", err)
		return
	}
	if len(req.SearchQueries) == 0 {
		writeResponse(w, searchMailboxesError("ErrorInvalidArgument", "at least one MailboxQuery is required"))
		return
	}
	if !validSearchPageDirection(req.PageDirection) {
		writeResponse(w, searchMailboxesError("ErrorInvalidArgument", "invalid PageDirection"))
		return
	}
	msgs := make([]searchMailboxesRespMsg, 0, len(req.SearchQueries))
	for _, mq := range req.SearchQueries {
		msgs = append(msgs, s.runSingleEWSMailboxQuery(d, sess, req, mq))
	}
	writeResponse(w, searchMailboxesResponse{Messages: msgs})
}

func (s *Server) runSingleEWSMailboxQuery(d ewsDiscoveryDir, sess *session, req searchMailboxesReq, mq mailboxQueryXML) searchMailboxesRespMsg {
	parsed, err := kql.Parse(mq.Query)
	if err != nil {
		return searchMailboxesMsgErr("ErrorInvalidRequest", err.Error())
	}
	if len(parsed.Keywords) > 500 {
		return searchMailboxesMsgErr("ErrorSearchQueryHasTooManyKeywords", "query keyword count exceeds 500 limit")
	}
	searchReq, code, msg := buildSearchReqFromEWS(d, mq, req)
	if code != "" {
		return searchMailboxesMsgErr(code, msg)
	}
	payload, err := s.newEDiscoveryManager(d).RunSearchNow(context.Background(), searchReq)
	if err != nil {
		return searchMailboxesMsgErr("ErrorInternalServerError", err.Error())
	}
	res := s.buildEWSSearchResult(req, payload)
	s.recordEWSAudit(nil, sess.realUser, directory.AuditActorAdmin, "ews.ediscovery.SearchMailboxes", directory.AuditOutcomeSuccess, mq.Query, map[string]any{
		"result_type": res.ResultType,
		"item_count":  res.ItemCount,
	})
	return searchMailboxesRespMsg{
		ResponseClass:      "Success",
		ResponseCode:       "NoError",
		SearchMailboxesRes: res,
	}
}

func buildSearchReqFromEWS(d ewsDiscoveryDir, mq mailboxQueryXML, req searchMailboxesReq) (ediscovery.SearchRequest, string, string) {
	settings, sErr := d.GetEDiscoverySettings()
	maxBoxes := directory.DefaultEDiscoveryMaxMboxes
	if sErr == nil && settings.MaxSearchMailboxes > 0 {
		maxBoxes = settings.MaxSearchMailboxes
	}
	if len(mq.Scopes) > maxBoxes {
		return ediscovery.SearchRequest{}, "ErrorSearchTooManyMailboxes", fmt.Sprintf("mailbox count exceeds %d", maxBoxes)
	}
	incPrimary, incArchive := resolveEWSSearchScopes(mq.Scopes)
	targets := extractMailboxTargets(mq.Scopes)
	scopeType := directory.EDiscoveryScopeMailboxes
	if len(targets) == 0 {
		scopeType = directory.EDiscoveryScopeAll
	}
	return ediscovery.SearchRequest{
		Query:                mq.Query,
		ScopeType:            scopeType,
		ScopeTargets:         targets,
		IncludePrimary:       incPrimary,
		IncludeArchive:       incArchive,
		IncludePublicFolders: len(targets) == 0,
		IncludeRecoverable:   true,
		IncludeVersions:      true,
		Deduplicate:          req.Deduplication || req.PerformDedup,
		MaxMailboxes:         maxBoxes,
	}, "", ""
}

func resolveEWSSearchScopes(scopes []mailboxSearchScopeXML) (primary, archive bool) {
	if len(scopes) == 0 {
		return true, true
	}
	for _, sc := range scopes {
		switch strings.ToLower(strings.TrimSpace(sc.SearchScope)) {
		case "archiveonly":
			archive = true
		case "all", "":
			primary = true
			archive = true
		default:
			primary = true
		}
	}
	return primary, archive
}

func extractMailboxTargets(scopes []mailboxSearchScopeXML) []string {
	out := make([]string, 0, len(scopes))
	for _, sc := range scopes {
		if norm := normalizeMailboxIdentifier(sc.Mailbox); norm != "" {
			out = append(out, norm)
		}
	}
	return out
}

func normalizeMailboxIdentifier(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.LastIndex(strings.ToLower(trimmed), "/cn="); idx >= 0 {
		tail := strings.TrimSpace(trimmed[idx+4:])
		tail = strings.TrimPrefix(tail, "dl-")
		return tail
	}
	return trimmed
}

func validSearchPageDirection(dir string) bool {
	d := strings.TrimSpace(dir)
	return d == "" || strings.EqualFold(d, "Next") || strings.EqualFold(d, "Previous")
}

func (s *Server) buildEWSSearchResult(req searchMailboxesReq, payload ediscovery.SearchResultsPayload) *searchMailboxesResultXML {
	rtype := strings.TrimSpace(req.ResultType)
	if rtype == "" {
		rtype = "PreviewOnly"
	}
	out := &searchMailboxesResultXML{
		ResultType:   rtype,
		ItemCount:    payload.UniqueMatched,
		Size:         payload.TotalBytes,
		KeywordStats: mapEWSKeywordStats(payload.KeywordStats),
		MailboxStats: mapEWSMailboxStats(payload.MailboxStats),
	}
	if strings.EqualFold(rtype, "StatisticsOnly") {
		return out
	}
	entries := sortAndPaginatePreviewItems(payload.Items, req.SortBy, req.PageSize, req.PageItemReference, req.PageDirection)
	out.Items = mapEWSPreviewItems(s.hostname, entries)
	out.PageItemCount = len(entries)
	for i := range entries {
		out.PageItemSize += entries[i].item.Size
	}
	return out
}

type previewEntry struct {
	item      ediscovery.MatchedItem
	sortValue string
}

func sortAndPaginatePreviewItems(items []ediscovery.MatchedItem, sortBy *fieldOrderSpec, pageSize int, pageRef, pageDir string) []previewEntry {
	sorted := slices.Clone(items)
	fieldURI, desc := resolveEDiscSortSpec(sortBy)
	slices.SortStableFunc(sorted, func(a, b ediscovery.MatchedItem) int {
		c := compareEDiscItems(a, b, fieldURI)
		if desc {
			return -c
		}
		return c
	})
	entries := make([]previewEntry, len(sorted))
	for i := range sorted {
		entries[i] = previewEntry{
			item:      sorted[i],
			sortValue: ediscSortToken(sorted[i], fieldURI),
		}
	}
	return slicePreviewPage(entries, pageSize, pageRef, pageDir)
}

func resolveEDiscSortSpec(sortBy *fieldOrderSpec) (string, bool) {
	if sortBy == nil {
		return "item:DateTimeReceived", true
	}
	uri := "item:DateTimeReceived"
	if sortBy.FieldURI != nil && strings.TrimSpace(sortBy.FieldURI.URI) != "" {
		uri = strings.TrimSpace(sortBy.FieldURI.URI)
	}
	desc := !strings.EqualFold(strings.TrimSpace(sortBy.Order), "Ascending")
	return uri, desc
}

func compareEDiscItems(a, b ediscovery.MatchedItem, fieldURI string) int {
	var c int
	switch fieldURI {
	case "item:Subject":
		c = strings.Compare(strings.ToLower(a.Subject), strings.ToLower(b.Subject))
	case "item:Size":
		c = cmp.Compare(a.Size, b.Size)
	case "message:Sender", "message:From":
		c = strings.Compare(strings.ToLower(a.Sender), strings.ToLower(b.Sender))
	case "item:ItemClass":
		c = strings.Compare(strings.ToLower(a.ItemClass), strings.ToLower(b.ItemClass))
	default:
		c = cmp.Compare(a.DeliveryTime.UnixNano(), b.DeliveryTime.UnixNano())
	}
	if c != 0 {
		return c
	}
	if mb := strings.Compare(a.Mailbox, b.Mailbox); mb != 0 {
		return mb
	}
	return cmp.Compare(a.MessageID, b.MessageID)
}

func ediscSortToken(it ediscovery.MatchedItem, fieldURI string) string {
	var key string
	switch fieldURI {
	case "item:Subject":
		key = strings.ToLower(it.Subject)
	case "item:Size":
		key = strconv.FormatInt(it.Size, 10)
	case "message:Sender", "message:From":
		key = strings.ToLower(it.Sender)
	case "item:ItemClass":
		key = it.ItemClass
	default:
		key = strconv.FormatInt(it.DeliveryTime.UnixNano(), 10)
	}
	return fmt.Sprintf("%s|%s|%d|%d", key, strings.ToLower(it.Mailbox), it.FolderID, it.MessageID)
}

func slicePreviewPage(entries []previewEntry, pageSize int, pageRef, pageDir string) []previewEntry {
	if pageSize <= 0 {
		pageSize = 100
	}
	if strings.EqualFold(strings.TrimSpace(pageDir), "Previous") {
		end := resolvePreviousCursor(entries, pageRef)
		start := max(end-pageSize, 0)
		return entries[start:end]
	}
	start := resolveNextCursor(entries, pageRef)
	if start >= len(entries) {
		return nil
	}
	end := min(start+pageSize, len(entries))
	return entries[start:end]
}

func resolveNextCursor(entries []previewEntry, pageRef string) int {
	ref := strings.TrimSpace(pageRef)
	if ref == "" {
		return 0
	}
	for i := range entries {
		if entries[i].sortValue == ref {
			return i + 1
		}
	}
	if parsed, err := strconv.Atoi(ref); err == nil && parsed > 0 {
		return parsed
	}
	return 0
}

func resolvePreviousCursor(entries []previewEntry, pageRef string) int {
	ref := strings.TrimSpace(pageRef)
	if ref == "" {
		return len(entries)
	}
	for i := range entries {
		if entries[i].sortValue == ref {
			return i
		}
	}
	if parsed, err := strconv.Atoi(ref); err == nil && parsed >= 0 && parsed <= len(entries) {
		return parsed
	}
	return len(entries)
}

func mapEWSKeywordStats(in []objectstore.EDiscoveryKeywordHit) []keywordStatXML {
	out := make([]keywordStatXML, 0, len(in))
	for _, k := range in {
		out = append(out, keywordStatXML{Keyword: k.Keyword, ItemHits: k.Hits, Size: k.Bytes})
	}
	return out
}

func mapEWSMailboxStats(in []ediscovery.MailboxStat) []mailboxStatXML {
	out := make([]mailboxStatXML, 0, len(in))
	for _, ms := range in {
		out = append(out, mailboxStatXML{MailboxID: ms.Mailbox, DisplayName: ms.Mailbox, ItemCount: ms.Matched, Size: ms.Bytes})
	}
	return out
}

type previewItemMeta struct {
	uid         uint32
	to, cc, bcc []string
	importance  string
	read        *bool
	createdTime string
}

func mapEWSPreviewItems(hostname string, in []previewEntry) []searchPreviewItemXML {
	stores := make(map[string]*objectstore.Store)
	defer closePreviewStores(stores)

	out := make([]searchPreviewItemXML, 0, len(in))
	for i := range in {
		entry := in[i]
		it := entry.item
		meta := loadPreviewItemMeta(stores, it)
		eid := oxews.EncodeItemID(oxews.ItemID{
			FolderID:  it.FolderID,
			MessageID: it.MessageID,
			UID:       meta.uid,
			Mailbox:   it.Mailbox,
		})
		ts := it.DeliveryTime.UTC().Format(time.RFC3339)
		created := meta.createdTime
		if created == "" {
			created = ts
		}
		parentEID := oxews.EncodeFolderIDFor(it.FolderID, it.Mailbox)
		out = append(out, searchPreviewItemXML{
			Id:            ediscItemIDAttr{ID: eid},
			Mailbox:       it.Mailbox,
			ParentID:      &ediscItemIDAttr{ID: parentEID},
			ItemClass:     it.ItemClass,
			UniqueHash:    it.DedupKey,
			SortValue:     entry.sortValue,
			OwaLink:       buildPreviewOwaLink(hostname, eid),
			Sender:        it.Sender,
			ToRecipients:  meta.to,
			CcRecipients:  meta.cc,
			BccRecipients: meta.bcc,
			CreatedTime:   created,
			ReceivedTime:  ts,
			SentTime:      ts,
			Subject:       it.Subject,
			Size:          it.Size,
			Preview:       it.Preview,
			Importance:    meta.importance,
			Read:          meta.read,
			HasAttachment: it.HasAttachment,
		})
	}
	return out
}

func closePreviewStores(stores map[string]*objectstore.Store) {
	for path, st := range stores {
		if st != nil {
			closeStore(st)
		}
		delete(stores, path)
	}
}

func openPreviewStore(stores map[string]*objectstore.Store, path string) *objectstore.Store {
	if path == "" {
		return nil
	}
	if st, ok := stores[path]; ok {
		return st
	}
	st, err := objectstore.OpenExisting(path)
	if err != nil {
		stores[path] = nil
		return nil
	}
	stores[path] = st
	return st
}

func loadPreviewItemMeta(stores map[string]*objectstore.Store, it ediscovery.MatchedItem) previewItemMeta {
	meta := previewItemMeta{importance: "Normal"}
	st := openPreviewStore(stores, it.StorePath)
	if st == nil {
		return meta
	}
	if uid, ok, err := st.MessageUIDByID(it.FolderID, it.MessageID); err == nil && ok {
		meta.uid = uid
	}
	msg, err := st.OpenMessage(it.MessageID)
	if err != nil {
		return meta
	}
	meta.to, meta.cc, meta.bcc = collectPreviewRecipients(msg.Recipients)
	if imp, ok := previewImportanceName(longProp(msg.Props, mapi.PrImportance)); ok {
		meta.importance = imp
	}
	isRead := (longProp(msg.Props, mapi.PrMessageFlags) & mapi.MsgFlagRead) != 0
	meta.read = &isRead
	if ct := ntTime(msg.Props, mapi.PrCreationTime); !ct.IsZero() {
		meta.createdTime = ct.UTC().Format(time.RFC3339)
	}
	return meta
}

func collectPreviewRecipients(bags []mapi.PropertyValues) (to, cc, bcc []string) {
	for i := range bags {
		addr := firstPreviewAddr(bags[i])
		if addr == "" {
			continue
		}
		switch longProp(bags[i], mapi.PrRecipientType) {
		case 1:
			to = append(to, addr)
		case 2:
			cc = append(cc, addr)
		case 3:
			bcc = append(bcc, addr)
		}
	}
	return to, cc, bcc
}

func firstPreviewAddr(bag mapi.PropertyValues) string {
	tags := []mapi.PropTag{mapi.PrSmtpAddress, mapi.PrEmailAddress}
	for i := range tags {
		if s := strProp(bag, tags[i]); s != "" {
			return s
		}
	}
	return ""
}

func previewImportanceName(v int32) (string, bool) {
	switch v {
	case 0:
		return "Low", true
	case 1:
		return "Normal", true
	case 2:
		return "High", true
	}
	return "", false
}

func buildPreviewOwaLink(hostname, eid string) string {
	if strings.TrimSpace(hostname) == "" || eid == "" {
		return ""
	}
	return "https://" + hostname + "/?item=" + url.QueryEscape(eid)
}

func searchMailboxesMsgErr(code, msg string) searchMailboxesRespMsg {
	return searchMailboxesRespMsg{ResponseClass: "Error", ResponseCode: code, MessageText: msg}
}

func searchMailboxesError(code, msg string) searchMailboxesResponse {
	return searchMailboxesResponse{Messages: []searchMailboxesRespMsg{searchMailboxesMsgErr(code, msg)}}
}

// --- SetHoldOnMailboxes & GetHoldOnMailboxes ---

type setHoldOnMailboxesReq struct {
	ActionType          string   `xml:"ActionType"`
	HoldID              string   `xml:"HoldId"`
	Query               string   `xml:"Query"`
	Mailboxes           []string `xml:"Mailboxes>String"`
	InPlaceHoldIdentity string   `xml:"InPlaceHoldIdentity"`
	ItemHoldPeriod      string   `xml:"ItemHoldPeriod"`
}

type mailboxHoldStatusXML struct {
	Mailbox        string `xml:"http://schemas.microsoft.com/exchange/services/2006/types Mailbox"`
	Status         string `xml:"http://schemas.microsoft.com/exchange/services/2006/types Status"`
	AdditionalInfo string `xml:"http://schemas.microsoft.com/exchange/services/2006/types AdditionalInfo,omitempty"`
}

type mailboxHoldResultXML struct {
	HoldID   string                 `xml:"http://schemas.microsoft.com/exchange/services/2006/types HoldId"`
	Query    string                 `xml:"http://schemas.microsoft.com/exchange/services/2006/types Query,omitempty"`
	Statuses []mailboxHoldStatusXML `xml:"http://schemas.microsoft.com/exchange/services/2006/types MailboxHoldStatuses>MailboxHoldStatus,omitempty"`
}

type setHoldOnMailboxesResp struct {
	XMLName       xml.Name              `xml:"http://schemas.microsoft.com/exchange/services/2006/messages SetHoldOnMailboxesResponse"`
	ResponseClass string                `xml:"ResponseClass,attr"`
	ResponseCode  string                `xml:"ResponseCode"`
	MessageText   string                `xml:"MessageText,omitempty"`
	Result        *mailboxHoldResultXML `xml:"MailboxHoldResult,omitempty"`
}

func (s *Server) handleSetHoldOnMailboxes(w http.ResponseWriter, inner []byte, sess *session) {
	d, ok := s.requireDiscoveryAccess(w, sess, "SetHoldOnMailboxes")
	if !ok {
		return
	}
	var req setHoldOnMailboxesReq
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "SetHoldOnMailboxes: invalid XML", err)
		return
	}
	holdID := strings.TrimSpace(req.HoldID)
	if holdID == "" {
		holdID = strings.TrimSpace(req.InPlaceHoldIdentity)
	}
	if holdID == "" {
		writeResponse(w, setHoldOnMailboxesResp{ResponseClass: "Error", ResponseCode: "ErrorInvalidArgument", MessageText: "HoldId is required"})
		return
	}
	res, code, errMsg := applyEWSHoldAction(d, sess.realUser, holdID, req)
	if code != "" {
		writeResponse(w, setHoldOnMailboxesResp{ResponseClass: "Error", ResponseCode: code, MessageText: errMsg})
		return
	}
	s.recordEWSAudit(nil, sess.realUser, directory.AuditActorAdmin, "ews.ediscovery.SetHoldOnMailboxes", directory.AuditOutcomeSuccess, holdID, map[string]any{
		"action": req.ActionType,
	})
	writeResponse(w, setHoldOnMailboxesResp{ResponseClass: "Success", ResponseCode: "NoError", Result: res})
}

func applyEWSHoldAction(d ewsDiscoveryDir, actor, holdID string, req setHoldOnMailboxesReq) (*mailboxHoldResultXML, string, string) {
	switch strings.ToLower(strings.TrimSpace(req.ActionType)) {
	case "create":
		return createEWSHold(d, actor, holdID, req)
	case "update":
		return updateEWSHold(d, holdID, req)
	case "remove":
		return removeEWSHold(d, holdID)
	default:
		return nil, "ErrorInvalidArgument", fmt.Sprintf("unsupported ActionType %q", req.ActionType)
	}
}

func createEWSHold(d ewsDiscoveryDir, actor, holdID string, req setHoldOnMailboxesReq) (*mailboxHoldResultXML, string, string) {
	targets := buildEWSHoldTargets(req.Mailboxes)
	days, ok := parseItemHoldPeriod(req.ItemHoldPeriod)
	if !ok {
		return nil, "ErrorInvalidArgument", "invalid ItemHoldPeriod"
	}
	_, err := d.CreateEDiscoveryHold(directory.EDiscoveryHold{
		HoldGUID:           holdID,
		Name:               holdID,
		Query:              req.Query,
		ItemHoldPeriodDays: days,
		Enabled:            true,
		CreatedBy:          actor,
		Targets:            targets,
	})
	if err != nil {
		return nil, "ErrorInvalidArgument", err.Error()
	}
	return buildHoldResultXML(holdID, req.Query, targets), "", ""
}

func updateEWSHold(d ewsDiscoveryDir, holdID string, req setHoldOnMailboxesReq) (*mailboxHoldResultXML, string, string) {
	existing, found, err := d.GetEDiscoveryHoldByGUID(holdID)
	if err != nil {
		return nil, "ErrorInternalServerError", err.Error()
	}
	if !found {
		return nil, "ErrorMailboxHoldNotFound", fmt.Sprintf("hold %q not found", holdID)
	}
	existing.Query = req.Query
	if days, ok := parseItemHoldPeriod(req.ItemHoldPeriod); ok {
		existing.ItemHoldPeriodDays = days
	}
	if len(req.Mailboxes) > 0 {
		existing.Targets = buildEWSHoldTargets(req.Mailboxes)
	}
	if _, uErr := d.UpdateEDiscoveryHold(existing); uErr != nil {
		return nil, "ErrorInvalidArgument", uErr.Error()
	}
	return buildHoldResultXML(existing.HoldGUID, existing.Query, existing.Targets), "", ""
}

func removeEWSHold(d ewsDiscoveryDir, holdID string) (*mailboxHoldResultXML, string, string) {
	existing, found, err := d.GetEDiscoveryHoldByGUID(holdID)
	if err != nil {
		return nil, "ErrorInternalServerError", err.Error()
	}
	if !found {
		return nil, "ErrorMailboxHoldNotFound", fmt.Sprintf("hold %q not found", holdID)
	}
	if _, dErr := d.DeleteEDiscoveryHold(existing.ID); dErr != nil {
		return nil, "ErrorInternalServerError", dErr.Error()
	}
	return buildHoldResultXML(existing.HoldGUID, existing.Query, existing.Targets), "", ""
}

func buildEWSHoldTargets(mailboxes []string) []directory.EDiscoveryHoldTarget {
	if len(mailboxes) == 0 {
		return []directory.EDiscoveryHoldTarget{{TargetType: directory.EDiscoveryTargetAll, TargetLabel: "all"}}
	}
	out := make([]directory.EDiscoveryHoldTarget, 0, len(mailboxes))
	for _, raw := range mailboxes {
		if norm := normalizeMailboxIdentifier(raw); norm != "" {
			out = append(out, directory.EDiscoveryHoldTarget{TargetType: directory.EDiscoveryTargetUser, TargetLabel: norm})
		}
	}
	return out
}

func parseItemHoldPeriod(raw string) (int, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "unlimited") {
		return 0, true
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func buildHoldResultXML(holdID, query string, targets []directory.EDiscoveryHoldTarget) *mailboxHoldResultXML {
	statuses := make([]mailboxHoldStatusXML, 0, len(targets))
	for _, tgt := range targets {
		statuses = append(statuses, mailboxHoldStatusXML{Mailbox: tgt.TargetLabel, Status: "Succeeded"})
	}
	return &mailboxHoldResultXML{HoldID: holdID, Query: query, Statuses: statuses}
}

type getHoldOnMailboxesReq struct {
	HoldID string `xml:"HoldId"`
}

type getHoldOnMailboxesResp struct {
	XMLName       xml.Name              `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetHoldOnMailboxesResponse"`
	ResponseClass string                `xml:"ResponseClass,attr"`
	ResponseCode  string                `xml:"ResponseCode"`
	MessageText   string                `xml:"MessageText,omitempty"`
	Result        *mailboxHoldResultXML `xml:"MailboxHoldResult,omitempty"`
}

func (s *Server) handleGetHoldOnMailboxes(w http.ResponseWriter, inner []byte, sess *session) {
	d, ok := s.requireDiscoveryAccess(w, sess, "GetHoldOnMailboxes")
	if !ok {
		return
	}
	var req getHoldOnMailboxesReq
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetHoldOnMailboxes: invalid XML", err)
		return
	}
	h, found, err := d.GetEDiscoveryHoldByGUID(req.HoldID)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "GetHoldOnMailboxes failed", err)
		return
	}
	if !found {
		writeResponse(w, getHoldOnMailboxesResp{
			ResponseClass: "Error", ResponseCode: "ErrorMailboxHoldNotFound", MessageText: "hold not found",
		})
		return
	}
	s.recordEWSAudit(nil, sess.realUser, directory.AuditActorAdmin, "ews.ediscovery.GetHoldOnMailboxes", directory.AuditOutcomeSuccess, req.HoldID, nil)
	writeResponse(w, getHoldOnMailboxesResp{
		ResponseClass: "Success",
		ResponseCode:  "NoError",
		Result:        buildHoldResultXML(h.HoldGUID, h.Query, h.Targets),
	})
}

// --- [MS-OXWSGNI] GetNonIndexableItemStatistics & GetNonIndexableItemDetails ---

type nonIndexableMailboxesReq struct {
	Mailboxes         []string `xml:"Mailboxes>String"`
	SearchArchiveOnly bool     `xml:"SearchArchiveOnly"`
	PageSize          int      `xml:"PageSize"`
	PageItemReference string   `xml:"PageItemReference"`
}

type nonIndexableStatXML struct {
	Mailbox   string `xml:"http://schemas.microsoft.com/exchange/services/2006/types Mailbox"`
	ItemCount int64  `xml:"http://schemas.microsoft.com/exchange/services/2006/types ItemCount"`
}

type getNonIndexableStatsResp struct {
	XMLName       xml.Name              `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetNonIndexableItemStatisticsResponse"`
	ResponseClass string                `xml:"ResponseClass,attr"`
	ResponseCode  string                `xml:"ResponseCode"`
	Statistics    []nonIndexableStatXML `xml:"NonIndexableItemStatistics>http://schemas.microsoft.com/exchange/services/2006/types NonIndexableItemStatistic,omitempty"`
}

type nonIndexableDetailXML struct {
	ItemID             ediscItemIDAttr `xml:"http://schemas.microsoft.com/exchange/services/2006/types ItemId"`
	ErrorCode          string          `xml:"http://schemas.microsoft.com/exchange/services/2006/types ErrorCode"`
	ErrorDescription   string          `xml:"http://schemas.microsoft.com/exchange/services/2006/types ErrorDescription"`
	IsPartiallyIndexed bool            `xml:"http://schemas.microsoft.com/exchange/services/2006/types IsPartiallyIndexed"`
	IsPermanentFailure bool            `xml:"http://schemas.microsoft.com/exchange/services/2006/types IsPermanentFailure"`
	AttemptCount       int             `xml:"http://schemas.microsoft.com/exchange/services/2006/types AttemptCount"`
}

type nonIndexableDetailsResultXML struct {
	Items []nonIndexableDetailXML `xml:"http://schemas.microsoft.com/exchange/services/2006/types Items>NonIndexableItemDetail,omitempty"`
}

type getNonIndexableDetailsResp struct {
	XMLName       xml.Name                     `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetNonIndexableItemDetailsResponse"`
	ResponseClass string                       `xml:"ResponseClass,attr"`
	ResponseCode  string                       `xml:"ResponseCode"`
	Result        nonIndexableDetailsResultXML `xml:"NonIndexableItemDetailsResult"`
}

func (s *Server) runNonIndexableSearch(d ewsDiscoveryDir, req nonIndexableMailboxesReq) (ediscovery.SearchResultsPayload, error) {
	scope := directory.EDiscoveryScopeMailboxes
	targets := make([]string, 0, len(req.Mailboxes))
	for _, mbox := range req.Mailboxes {
		if norm := normalizeMailboxIdentifier(mbox); norm != "" {
			targets = append(targets, norm)
		}
	}
	if len(targets) == 0 {
		scope = directory.EDiscoveryScopeAll
	}
	return s.newEDiscoveryManager(d).RunSearchNow(context.Background(), ediscovery.SearchRequest{
		Query:              "",
		ScopeType:          scope,
		ScopeTargets:       targets,
		IncludePrimary:     !req.SearchArchiveOnly,
		IncludeArchive:     true,
		IncludeRecoverable: true,
		IncludeVersions:    true,
	})
}

func (s *Server) handleGetNonIndexableItemStatistics(w http.ResponseWriter, inner []byte, sess *session) {
	d, ok := s.requireDiscoveryAccess(w, sess, "GetNonIndexableItemStatistics")
	if !ok {
		return
	}
	var req nonIndexableMailboxesReq
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetNonIndexableItemStatistics: invalid XML", err)
		return
	}
	payload, err := s.runNonIndexableSearch(d, req)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "GetNonIndexableItemStatistics failed", err)
		return
	}
	byBox := map[string]int64{}
	for _, ms := range payload.MailboxStats {
		byBox[ms.Mailbox] += ms.Unindexed
	}
	stats := make([]nonIndexableStatXML, 0, len(byBox))
	for mb, cnt := range byBox {
		stats = append(stats, nonIndexableStatXML{Mailbox: mb, ItemCount: cnt})
	}
	s.recordEWSAudit(nil, sess.realUser, directory.AuditActorAdmin, "ews.ediscovery.GetNonIndexableItemStatistics", directory.AuditOutcomeSuccess, "", map[string]any{"mailboxes": len(stats)})
	writeResponse(w, getNonIndexableStatsResp{ResponseClass: "Success", ResponseCode: "NoError", Statistics: stats})
}

func (s *Server) handleGetNonIndexableItemDetails(w http.ResponseWriter, inner []byte, sess *session) {
	d, ok := s.requireDiscoveryAccess(w, sess, "GetNonIndexableItemDetails")
	if !ok {
		return
	}
	var req nonIndexableMailboxesReq
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetNonIndexableItemDetails: invalid XML", err)
		return
	}
	payload, err := s.runNonIndexableSearch(d, req)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "GetNonIndexableItemDetails failed", err)
		return
	}
	items := make([]nonIndexableDetailXML, 0, len(payload.Unindexed))
	for _, u := range payload.Unindexed {
		eid := oxews.EncodeItemID(oxews.ItemID{FolderID: u.FolderID, MessageID: u.MessageID, Mailbox: u.Mailbox})
		items = append(items, nonIndexableDetailXML{
			ItemID:             ediscItemIDAttr{ID: eid},
			ErrorCode:          u.ErrorCode,
			ErrorDescription:   u.Reason,
			IsPartiallyIndexed: true,
			AttemptCount:       1,
		})
	}
	s.recordEWSAudit(nil, sess.realUser, directory.AuditActorAdmin, "ews.ediscovery.GetNonIndexableItemDetails", directory.AuditOutcomeSuccess, "", map[string]any{"count": len(items)})
	writeResponse(w, getNonIndexableDetailsResp{
		ResponseClass: "Success",
		ResponseCode:  "NoError",
		Result:        nonIndexableDetailsResultXML{Items: items},
	})
}
