package ediscovery

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"hermex/internal/directory"
	"hermex/internal/kql"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/podbridge"
	"hermex/internal/pst"
)

// ValidateQuery validates a [MS-KQL] query string and returns parsed keywords or a syntax error.
func ValidateQuery(query string) ([]string, error) {
	parsed, err := kql.Parse(query)
	if err != nil {
		return nil, err
	}
	return parsed.Keywords, nil
}

// RunSearchNow resolves targets, fans out KQL search across local and remote stores,
// merges statistics, and optionally deduplicates matched items.
func (m *Manager) RunSearchNow(ctx context.Context, req SearchRequest) (SearchResultsPayload, error) {
	if m == nil || m.dir == nil {
		return SearchResultsPayload{}, errors.New("ediscovery: manager directory unavailable")
	}
	if _, err := kql.Parse(req.Query); err != nil {
		return SearchResultsPayload{}, err
	}
	req = m.applySearchDefaults(req)
	targets, err := m.ResolveTargets(req)
	if err != nil {
		return SearchResultsPayload{}, err
	}
	if req.MaxMailboxes > 0 && countDistinctMailboxes(targets) > req.MaxMailboxes {
		return SearchResultsPayload{}, fmt.Errorf("ediscovery: target mailboxes exceed limit (%d)", req.MaxMailboxes)
	}
	res := m.fanOutSearch(ctx, req, targets)
	return finalizeSearchPayload(req, res), nil
}

func (m *Manager) applySearchDefaults(req SearchRequest) SearchRequest {
	if !req.IncludePrimary && !req.IncludeArchive && !req.IncludePublicFolders {
		req.IncludePrimary = true
	}
	if s, err := m.dir.GetEDiscoverySettings(); err == nil {
		if req.MaxMailboxes <= 0 {
			req.MaxMailboxes = s.MaxSearchMailboxes
		}
		if req.MaxWorkers <= 0 {
			req.MaxWorkers = s.MaxConcurrentJobs
		}
	}
	if req.MaxWorkers <= 0 {
		req.MaxWorkers = 4
	}
	return req
}

func countDistinctMailboxes(targets []SearchTarget) int {
	seen := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		seen[strings.ToLower(t.Mailbox)] = struct{}{}
	}
	return len(seen)
}

// ResolveTargets expands a SearchRequest scope into concrete Primary, Archive, and Public Folder stores.
func (m *Manager) ResolveTargets(req SearchRequest) ([]SearchTarget, error) {
	allBoxes, err := m.dir.ListSearchableMailboxes("", true)
	if err != nil {
		return nil, err
	}
	domains, err := m.dir.ListDomains()
	if err != nil {
		return nil, err
	}
	sel, err := m.selectScopeSet(req, allBoxes, domains)
	if err != nil {
		return nil, err
	}
	return m.buildTargetList(req, allBoxes, domains, sel), nil
}

type scopeSelection struct {
	allMailboxes bool
	mailboxes    map[string]struct{}
	domains      map[string]struct{}
	publicDoms   map[string]struct{}
}

func newScopeSelection() *scopeSelection {
	return &scopeSelection{
		mailboxes:  map[string]struct{}{},
		domains:    map[string]struct{}{},
		publicDoms: map[string]struct{}{},
	}
}

func (m *Manager) selectScopeSet(req SearchRequest, boxes []directory.SearchableMailbox, domains []directory.DomainInfo) (*scopeSelection, error) {
	sel := newScopeSelection()
	switch strings.ToLower(strings.TrimSpace(req.ScopeType)) {
	case "", directory.EDiscoveryScopeAll:
		sel.allMailboxes = true
		return sel, nil
	case directory.EDiscoveryScopeCustodians:
		return m.selectCustodiansScope(req.CaseID, boxes, domains, sel)
	case directory.EDiscoveryScopeMailboxes:
		m.addMailboxTargets(req.ScopeTargets, boxes, sel)
		return sel, nil
	case directory.EDiscoveryScopeDomain:
		addDomainTargets(req.ScopeTargets, domains, sel)
		return sel, nil
	case directory.EDiscoveryScopeOrg:
		return m.selectOrgTargets(req.ScopeTargets, domains, sel)
	default:
		return nil, fmt.Errorf("ediscovery: unsupported scope_type %q", req.ScopeType)
	}
}

func (m *Manager) selectCustodiansScope(caseID *int64, boxes []directory.SearchableMailbox, domains []directory.DomainInfo, sel *scopeSelection) (*scopeSelection, error) {
	if caseID == nil || *caseID <= 0 {
		return nil, errors.New("ediscovery: case_id is required for custodians scope")
	}
	custs, err := m.dir.ListEDiscoveryCustodians(*caseID)
	if err != nil {
		return nil, err
	}
	for _, c := range custs {
		if err := m.applyCustodianToScope(c, boxes, domains, sel); err != nil {
			return nil, err
		}
	}
	return sel, nil
}

func (m *Manager) applyCustodianToScope(c directory.EDiscoveryCustodian, boxes []directory.SearchableMailbox, domains []directory.DomainInfo, sel *scopeSelection) error {
	switch c.TargetType {
	case directory.EDiscoveryTargetAll:
		sel.allMailboxes = true
	case directory.EDiscoveryTargetUser:
		m.addMailboxTargets([]string{c.TargetLabel}, boxes, sel)
	case directory.EDiscoveryTargetDomain:
		addDomainTargets([]string{c.TargetLabel}, domains, sel)
	case directory.EDiscoveryTargetPublicFolder:
		sel.publicDoms[strings.ToLower(strings.TrimSpace(c.TargetLabel))] = struct{}{}
	case directory.EDiscoveryTargetOrg:
		return m.addOrgIDToScope(c.TargetID, domains, sel)
	}
	return nil
}

func (m *Manager) addMailboxTargets(targets []string, boxes []directory.SearchableMailbox, sel *scopeSelection) {
	groupSet := make(map[string]struct{})
	for _, b := range boxes {
		if b.IsGroup {
			groupSet[strings.ToLower(b.Email)] = struct{}{}
		}
	}
	for _, raw := range targets {
		norm := strings.ToLower(strings.TrimSpace(raw))
		if norm == "" {
			continue
		}
		if _, isGroup := groupSet[norm]; isGroup {
			members, err := m.dir.ListMembers(norm)
			if err == nil {
				for _, mem := range members {
					sel.mailboxes[strings.ToLower(strings.TrimSpace(mem))] = struct{}{}
				}
			}
			continue
		}
		sel.mailboxes[norm] = struct{}{}
	}
}

func addDomainTargets(targets []string, domains []directory.DomainInfo, sel *scopeSelection) {
	byID := make(map[string]string, len(domains))
	for _, d := range domains {
		byID[strconv.FormatInt(d.ID, 10)] = strings.ToLower(d.Name)
	}
	for _, raw := range targets {
		norm := strings.ToLower(strings.TrimSpace(raw))
		if norm == "" {
			continue
		}
		if name, ok := byID[norm]; ok {
			norm = name
		}
		sel.domains[norm] = struct{}{}
	}
}

func (m *Manager) selectOrgTargets(targets []string, domains []directory.DomainInfo, sel *scopeSelection) (*scopeSelection, error) {
	orgs, err := m.dir.ListOrgs()
	if err != nil {
		return nil, err
	}
	for _, raw := range targets {
		orgID := resolveOrgIDFromList(raw, orgs)
		if orgID <= 0 {
			continue
		}
		if err := m.addOrgIDToScope(orgID, domains, sel); err != nil {
			return nil, err
		}
	}
	return sel, nil
}

func resolveOrgIDFromList(raw string, orgs []directory.OrgInfo) int64 {
	trimmed := strings.TrimSpace(raw)
	if id, err := strconv.ParseInt(trimmed, 10, 64); err == nil && id > 0 {
		return id
	}
	for _, o := range orgs {
		if strings.EqualFold(o.Name, trimmed) {
			return o.ID
		}
	}
	return 0
}

func (m *Manager) addOrgIDToScope(orgID int64, domains []directory.DomainInfo, sel *scopeSelection) error {
	ids, err := m.dir.OrgDomainIDs(orgID)
	if err != nil {
		return err
	}
	idSet := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		idSet[id] = struct{}{}
	}
	for _, d := range domains {
		if _, ok := idSet[d.ID]; ok {
			sel.domains[strings.ToLower(d.Name)] = struct{}{}
		}
	}
	return nil
}

func (m *Manager) buildTargetList(req SearchRequest, boxes []directory.SearchableMailbox, domains []directory.DomainInfo, sel *scopeSelection) []SearchTarget {
	var out []SearchTarget
	seenPaths := map[string]struct{}{}
	matchedDomains := map[string]struct{}{}

	for _, b := range boxes {
		if b.IsGroup || !mailboxMatchesScope(b, sel) {
			continue
		}
		matchedDomains[strings.ToLower(b.Domain)] = struct{}{}
		out = appendMailboxStoreTargets(out, seenPaths, b, req)
	}
	if !req.IncludePublicFolders || m.paths == nil {
		return out
	}
	return appendPublicFolderTargets(out, seenPaths, domains, sel, matchedDomains, m.paths)
}

func mailboxMatchesScope(b directory.SearchableMailbox, sel *scopeSelection) bool {
	if sel.allMailboxes {
		return true
	}
	if _, ok := sel.mailboxes[strings.ToLower(b.Email)]; ok {
		return true
	}
	_, ok := sel.domains[strings.ToLower(b.Domain)]
	return ok
}

func appendMailboxStoreTargets(out []SearchTarget, seen map[string]struct{}, b directory.SearchableMailbox, req SearchRequest) []SearchTarget {
	if req.IncludePrimary && strings.TrimSpace(b.Maildir) != "" {
		if _, dup := seen[b.Maildir]; !dup {
			seen[b.Maildir] = struct{}{}
			out = append(out, SearchTarget{
				Mailbox: b.Email, StoreKind: "primary", StorePath: b.Maildir, NodeID: b.Homeserver, Domain: b.Domain,
			})
		}
	}
	if req.IncludeArchive && b.ArchiveEnabled && strings.TrimSpace(b.ArchiveMaildir) != "" {
		if _, dup := seen[b.ArchiveMaildir]; !dup {
			seen[b.ArchiveMaildir] = struct{}{}
			out = append(out, SearchTarget{
				Mailbox: b.Email, StoreKind: "archive", StorePath: b.ArchiveMaildir, NodeID: b.Homeserver, Domain: b.Domain,
			})
		}
	}
	return out
}

func appendPublicFolderTargets(
	out []SearchTarget,
	seen map[string]struct{},
	domains []directory.DomainInfo,
	sel *scopeSelection,
	matchedDomains map[string]struct{},
	paths Paths,
) []SearchTarget {
	for _, d := range domains {
		dom := strings.ToLower(d.Name)
		if !domainSelectedForPublicFolders(dom, sel, matchedDomains) {
			continue
		}
		p := paths.HomedirFor(dom)
		if strings.TrimSpace(p) == "" {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, SearchTarget{
			Mailbox: "public@" + dom, StoreKind: "public", StorePath: p, NodeID: d.Homeserver, Domain: dom,
		})
	}
	return out
}

func domainSelectedForPublicFolders(dom string, sel *scopeSelection, matchedDomains map[string]struct{}) bool {
	if sel.allMailboxes {
		return true
	}
	if _, ok := sel.domains[dom]; ok {
		return true
	}
	if _, ok := sel.publicDoms[dom]; ok {
		return true
	}
	_, ok := matchedDomains[dom]
	return ok
}

type storeSearchOutcome struct {
	target SearchTarget
	res    objectstore.EDiscoveryStoreResult
	err    error
}

func (m *Manager) fanOutSearch(ctx context.Context, req SearchRequest, targets []SearchTarget) []storeSearchOutcome {
	outcomes := make([]storeSearchOutcome, len(targets))
	if len(targets) == 0 {
		return outcomes
	}
	workers := min(req.MaxWorkers, len(targets))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Go(func() {
			for idx := range jobs {
				tgt := targets[idx]
				res, err := m.searchOneTarget(ctx, tgt, req)
				outcomes[idx] = storeSearchOutcome{target: tgt, res: res, err: err}
			}
		})
	}
	for idx := range targets {
		jobs <- idx
	}
	close(jobs)
	wg.Wait()
	return outcomes
}

func (m *Manager) searchOneTarget(ctx context.Context, tgt SearchTarget, req SearchRequest) (objectstore.EDiscoveryStoreResult, error) {
	if m.bridge != nil && !m.bridge.IsLocalNode(tgt.NodeID) {
		resp, err := m.bridge.AdminEDiscoverySearch(ctx, tgt.NodeID, podbridge.EDiscoverySearchReq{
			StorePath:          tgt.StorePath,
			Query:              req.Query,
			IncludeRecoverable: req.IncludeRecoverable,
			IncludeVersions:    req.IncludeVersions,
		})
		return resp.Result, err
	}
	st, err := objectstore.OpenExisting(tgt.StorePath)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return objectstore.EDiscoveryStoreResult{}, nil
	}
	if err != nil {
		return objectstore.EDiscoveryStoreResult{}, err
	}
	res, sErr := st.SearchEDiscovery(ctx, objectstore.EDiscoverySearchOpts{
		Query:              req.Query,
		IncludeRecoverable: req.IncludeRecoverable,
		IncludeVersions:    req.IncludeVersions,
	})
	if cErr := st.Close(); cErr != nil && sErr == nil {
		sErr = cErr
	}
	return res, sErr
}

func finalizeSearchPayload(req SearchRequest, outcomes []storeSearchOutcome) SearchResultsPayload {
	out := SearchResultsPayload{Query: req.Query}
	kwMap := map[string]objectstore.EDiscoveryKeywordHit{}
	dedupMap := map[string]int{}
	for _, oc := range outcomes {
		stat := MailboxStat{Mailbox: oc.target.Mailbox, StoreKind: oc.target.StoreKind, NodeID: oc.target.NodeID}
		if oc.err != nil {
			stat.Error = oc.err.Error()
			out.MailboxStats = append(out.MailboxStats, stat)
			continue
		}
		stat.Matched = oc.res.TotalMatched
		stat.Bytes = oc.res.TotalBytes
		stat.Unindexed = int64(len(oc.res.Unindexed))
		out.MailboxStats = append(out.MailboxStats, stat)
		out.TotalMatched += oc.res.TotalMatched
		out.TotalBytes += oc.res.TotalBytes
		mergeKeywordStats(kwMap, oc.res.KeywordStats)
		out.Unindexed = appendUnindexedEntries(out.Unindexed, oc.target, oc.res.Unindexed)
		out.Items = mergeMatchedItems(out.Items, dedupMap, oc.target, oc.res.Items, req.Deduplicate)
	}
	out.UniqueMatched = int64(len(out.Items))
	out.KeywordStats = sortedKeywordStats(kwMap)
	sortMatchedItems(out.Items)
	if req.PreviewLimit > 0 && len(out.Items) > req.PreviewLimit {
		out.Items = out.Items[:req.PreviewLimit]
		out.Truncated = true
	}
	return out
}

func mergeKeywordStats(dst map[string]objectstore.EDiscoveryKeywordHit, src []objectstore.EDiscoveryKeywordHit) {
	for _, kh := range src {
		cur := dst[kh.Keyword]
		cur.Keyword = kh.Keyword
		cur.Hits += kh.Hits
		cur.Bytes += kh.Bytes
		dst[kh.Keyword] = cur
	}
}

func sortedKeywordStats(kwMap map[string]objectstore.EDiscoveryKeywordHit) []objectstore.EDiscoveryKeywordHit {
	out := make([]objectstore.EDiscoveryKeywordHit, 0, len(kwMap))
	for _, v := range kwMap {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Keyword < out[j].Keyword })
	return out
}

func appendUnindexedEntries(out []UnindexedEntry, tgt SearchTarget, src []objectstore.EDiscoveryUnindexedItem) []UnindexedEntry {
	for _, u := range src {
		out = append(out, UnindexedEntry{
			EDiscoveryUnindexedItem: u,
			Mailbox:                 tgt.Mailbox,
			StoreKind:               tgt.StoreKind,
			StorePath:               tgt.StorePath,
			NodeID:                  tgt.NodeID,
		})
	}
	return out
}

func mergeMatchedItems(out []MatchedItem, dedup map[string]int, tgt SearchTarget, items []objectstore.EDiscoveryItem, enableDedup bool) []MatchedItem {
	for _, it := range items {
		dk := computeDedupKey(it)
		if enableDedup {
			if idx, exists := dedup[dk]; exists {
				out[idx].DuplicateCount++
				continue
			}
			dedup[dk] = len(out)
		}
		out = append(out, MatchedItem{
			EDiscoveryItem: it,
			Mailbox:        tgt.Mailbox,
			StoreKind:      tgt.StoreKind,
			StorePath:      tgt.StorePath,
			NodeID:         tgt.NodeID,
			DedupKey:       dk,
		})
	}
	return out
}

func computeDedupKey(it objectstore.EDiscoveryItem) string {
	hdr := strings.ToLower(strings.TrimSpace(it.MessageIDHeader))
	if hdr != "" {
		return "msgid:" + hdr
	}
	return "sha256:" + it.ContentSHA256
}

func sortMatchedItems(items []MatchedItem) {
	sort.Slice(items, func(i, j int) bool {
		if !items[i].DeliveryTime.Equal(items[j].DeliveryTime) {
			return items[i].DeliveryTime.After(items[j].DeliveryTime)
		}
		if items[i].Mailbox != items[j].Mailbox {
			return items[i].Mailbox < items[j].Mailbox
		}
		return items[i].MessageID < items[j].MessageID
	})
}

// FetchItemEML reads raw RFC 5322 bytes for preview or EML export across local or remote pods.
func (m *Manager) FetchItemEML(ctx context.Context, storePath string, nodeID int, messageID int64) ([]byte, int64, int, error) {
	if m != nil && m.bridge != nil && !m.bridge.IsLocalNode(nodeID) {
		return m.fetchRemoteItemEML(ctx, storePath, nodeID, messageID)
	}
	return fetchLocalItemEML(storePath, messageID)
}

func (m *Manager) fetchRemoteItemEML(ctx context.Context, storePath string, nodeID int, messageID int64) ([]byte, int64, int, error) {
	resp, err := m.bridge.AdminEDiscoveryItem(ctx, nodeID, podbridge.EDiscoveryItemReq{
		StorePath: storePath,
		MessageID: messageID,
	})
	if err != nil {
		return nil, 0, 0, err
	}
	raw, dErr := base64.StdEncoding.DecodeString(resp.RawB64)
	return raw, resp.FolderID, resp.State, dErr
}

func fetchLocalItemEML(storePath string, messageID int64) ([]byte, int64, int, error) {
	st, err := objectstore.OpenExisting(storePath)
	if err != nil {
		return nil, 0, 0, err
	}
	raw, eErr := st.ExportEDiscoveryEML(messageID)
	msg, fid, state, mErr := st.OpenEDiscoveryMessage(messageID)
	if cErr := st.Close(); cErr != nil && eErr == nil {
		eErr = cErr
	}
	if eErr != nil {
		return nil, 0, 0, eErr
	}
	if mErr != nil || msg == nil {
		if mErr == nil {
			mErr = errors.New("ediscovery: message metadata missing")
		}
		return nil, 0, 0, mErr
	}
	return raw, fid, state, nil
}

// LoadPSTItem loads a MAPI message and named property resolver for PST serialization.
func (m *Manager) LoadPSTItem(ctx context.Context, ent pst.EDiscoveryPSTEntry, nodeByStore map[string]int) (pst.EDiscoveryLoadedItem, error) {
	nodeID := nodeByStore[ent.StorePath]
	if m != nil && m.bridge != nil && !m.bridge.IsLocalNode(nodeID) {
		return m.loadRemotePSTItem(ctx, ent, nodeID)
	}
	return loadLocalPSTItem(ent.StorePath, ent.MessageID)
}

func (m *Manager) loadRemotePSTItem(ctx context.Context, ent pst.EDiscoveryPSTEntry, nodeID int) (pst.EDiscoveryLoadedItem, error) {
	raw, fid, state, err := m.fetchRemoteItemEML(ctx, ent.StorePath, nodeID, ent.MessageID)
	if err != nil {
		return pst.EDiscoveryLoadedItem{}, err
	}
	if fid == 0 || state < 0 {
		return pst.EDiscoveryLoadedItem{}, errors.New("ediscovery: remote item metadata invalid")
	}
	msg, iErr := oxcmail.Import(raw, oxcmail.Options{})
	if iErr != nil {
		return pst.EDiscoveryLoadedItem{}, iErr
	}
	return pst.EDiscoveryLoadedItem{Msg: msg}, nil
}

func loadLocalPSTItem(storePath string, messageID int64) (pst.EDiscoveryLoadedItem, error) {
	st, err := objectstore.OpenExisting(storePath)
	if err != nil {
		return pst.EDiscoveryLoadedItem{}, err
	}
	msg, fid, state, mErr := st.OpenEDiscoveryMessage(messageID)
	namedMap := collectNamedProps(st, msg)
	if cErr := st.Close(); cErr != nil && mErr == nil {
		mErr = cErr
	}
	if mErr != nil || msg == nil || fid == 0 || state < 0 {
		if mErr == nil {
			mErr = errors.New("ediscovery: message unavailable")
		}
		return pst.EDiscoveryLoadedItem{}, mErr
	}
	return pst.EDiscoveryLoadedItem{
		Msg: msg,
		NamedProp: func(pid uint16) (mapi.PropertyName, bool) {
			pn, ok := namedMap[pid]
			return pn, ok
		},
	}, nil
}

func collectNamedProps(st *objectstore.Store, msg *oxcmail.Message) map[uint16]mapi.PropertyName {
	out := map[uint16]mapi.PropertyName{}
	if st == nil || msg == nil {
		return out
	}
	collectNamedPropBag(st, msg.Props, out)
	for _, rec := range msg.Recipients {
		collectNamedPropBag(st, rec, out)
	}
	for _, att := range msg.Attachments {
		collectNamedPropBag(st, att.Props, out)
	}
	return out
}

func collectNamedPropBag(st *objectstore.Store, vals mapi.PropertyValues, dst map[uint16]mapi.PropertyName) {
	for _, pv := range vals {
		pid := pv.Tag.ID()
		if pid < 0x8000 {
			continue
		}
		if _, exists := dst[pid]; exists {
			continue
		}
		if pn, ok, err := st.NamedPropName(pid); err == nil && ok {
			dst[pid] = pn
		}
	}
}
