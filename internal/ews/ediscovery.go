package ews

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ediscovery"
	"hermex/internal/kql"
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
	ReferenceID       string `xml:"ReferenceId"`
	DisplayName       string `xml:"DisplayName"`
	PrimarySMTP       string `xml:"PrimarySmtpAddress"`
	IsExternalMailbox bool   `xml:"IsExternalMailbox"`
	ExternalEmailAddr string `xml:"ExternalEmailAddress"`
	IsMembershipGroup bool   `xml:"IsMembershipGroup"`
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
		out = append(out, searchableMailboxXML{
			ReferenceID:       b.LegacyDN,
			DisplayName:       b.DisplayName,
			PrimarySMTP:       b.Email,
			IsExternalMailbox: b.IsExternal,
			ExternalEmailAddr: b.Email,
			IsMembershipGroup: b.IsGroup,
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
			DisplayName: tgt.TargetLabel,
			PrimarySMTP: tgt.TargetLabel,
			ReferenceID: tgt.TargetLabel,
		})
	}
	return out
}

func stringsToSearchableXML(targets []string) []searchableMailboxXML {
	out := make([]searchableMailboxXML, 0, len(targets))
	for _, t := range targets {
		out = append(out, searchableMailboxXML{DisplayName: t, PrimarySMTP: t, ReferenceID: t})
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
	Deduplication     bool              `xml:"Deduplication"`
	PerformDedup      bool              `xml:"PerformDeduplication"`
	PageSize          int               `xml:"PageSize"`
	PageItemReference string            `xml:"PageItemReference"`
}

type searchPreviewItemXML struct {
	Id            ediscItemIDAttr `xml:"http://schemas.microsoft.com/exchange/services/2006/types Id"`
	Mailbox       string          `xml:"http://schemas.microsoft.com/exchange/services/2006/types Mailbox>MailboxId,omitempty"`
	ItemClass     string          `xml:"http://schemas.microsoft.com/exchange/services/2006/types ItemClass,omitempty"`
	Sender        string          `xml:"http://schemas.microsoft.com/exchange/services/2006/types Sender,omitempty"`
	Subject       string          `xml:"http://schemas.microsoft.com/exchange/services/2006/types Subject,omitempty"`
	SentTime      string          `xml:"http://schemas.microsoft.com/exchange/services/2006/types SentTime,omitempty"`
	ReceivedTime  string          `xml:"http://schemas.microsoft.com/exchange/services/2006/types ReceivedTime,omitempty"`
	Size          int64           `xml:"http://schemas.microsoft.com/exchange/services/2006/types Size"`
	Preview       string          `xml:"http://schemas.microsoft.com/exchange/services/2006/types Preview,omitempty"`
	HasAttachment bool            `xml:"http://schemas.microsoft.com/exchange/services/2006/types HasAttachment"`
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
	res := buildEWSSearchResult(req, payload)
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

func buildEWSSearchResult(req searchMailboxesReq, payload ediscovery.SearchResultsPayload) *searchMailboxesResultXML {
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
	page := paginatePreviewItems(payload.Items, req.PageSize, req.PageItemReference)
	out.Items = mapEWSPreviewItems(page)
	out.PageItemCount = len(page)
	for _, it := range page {
		out.PageItemSize += it.Size
	}
	return out
}

func paginatePreviewItems(items []ediscovery.MatchedItem, pageSize int, pageRef string) []ediscovery.MatchedItem {
	if pageSize <= 0 {
		pageSize = 100
	}
	start := 0
	if pageRef != "" {
		if parsed, err := strconv.Atoi(pageRef); err == nil && parsed > 0 {
			start = parsed
		}
	}
	if start >= len(items) {
		return nil
	}
	end := min(start+pageSize, len(items))
	return items[start:end]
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

func mapEWSPreviewItems(in []ediscovery.MatchedItem) []searchPreviewItemXML {
	out := make([]searchPreviewItemXML, 0, len(in))
	for _, it := range in {
		eid := oxews.EncodeItemID(oxews.ItemID{FolderID: it.FolderID, MessageID: it.MessageID, Mailbox: it.Mailbox})
		ts := it.DeliveryTime.UTC().Format(time.RFC3339)
		out = append(out, searchPreviewItemXML{
			Id:            ediscItemIDAttr{ID: eid},
			Mailbox:       it.Mailbox,
			ItemClass:     it.ItemClass,
			Sender:        it.Sender,
			Subject:       it.Subject,
			SentTime:      ts,
			ReceivedTime:  ts,
			Size:          it.Size,
			Preview:       it.Preview,
			HasAttachment: it.HasAttachment,
		})
	}
	return out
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
