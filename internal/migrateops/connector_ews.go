package migrateops

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/oxtask"
)

const (
	ewsNS     = "http://schemas.xmlsoap.org/soap/envelope/"
	ewsMsgNS  = "http://schemas.microsoft.com/exchange/services/2006/messages"
	ewsTypeNS = "http://schemas.microsoft.com/exchange/services/2006/types"
)

// EWSConfig configures Exchange Web Services SOAP synchronization (on-prem or Exchange Online).
type EWSConfig struct {
	EndpointURL   string
	SourceUser    string
	BasicUser     string
	BasicPass     string
	TokenSource   *TokenProvider
	Impersonate   bool
	VerifyTLS     bool
	AllowInternal bool
}

// EWSWatermark persists SyncFolderHierarchy and per-folder SyncFolderItems tokens.
type EWSWatermark struct {
	FolderSyncState       string                   `json:"folder_sync_state,omitempty"`
	PublicFolderSyncState string                   `json:"public_folder_sync_state,omitempty"`
	ItemSyncStates        map[string]string        `json:"item_sync_states,omitempty"`
	Folders               map[string]ewsFolderMeta `json:"folders,omitempty"`
	PublicFolders         map[string]ewsFolderMeta `json:"public_folders,omitempty"`
}

type ewsFolderMeta struct {
	ID          string `json:"id"`
	ParentID    string `json:"parent_id"`
	DisplayName string `json:"display_name"`
	FolderClass string `json:"folder_class"`
}

type ewsClient struct {
	cfg        EWSConfig
	httpClient *http.Client
}

// SyncExchangeEWS runs incremental SyncFolderHierarchy, SyncFolderItems, GetItem,
// GetInboxRules, GetDelegate, and PublicFolder sync via EWS SOAP 1.1.
func SyncExchangeEWS(ctx context.Context, cfg EWSConfig, deps SyncWriterDeps, prevWM string) (directory.MigrationProgress, string, MigrationReport, error) {
	wm := parseEWSWatermark(prevWM)
	rep := MigrationReport{Phase: deps.Report.Phase, Provider: directory.MigrationProviderExchangeEWS}
	deps.Report = &rep
	if deps.Progress == nil {
		deps.Progress = &directory.MigrationProgress{}
	}
	ec := &ewsClient{
		cfg:        cfg,
		httpClient: NewMigrationHTTPClient(cfg.VerifyTLS, cfg.AllowInternal, 45*time.Second),
	}
	if err := syncEWSWorkloads(ctx, ec, &deps, &wm); err != nil {
		rawWM, mErr := marshalEWSWatermark(wm)
		if mErr == nil {
			return *deps.Progress, rawWM, rep, err
		}
		return *deps.Progress, prevWM, rep, err
	}
	rawWM, err := marshalEWSWatermark(wm)
	return *deps.Progress, rawWM, rep, err
}

func syncEWSWorkloads(ctx context.Context, ec *ewsClient, deps *SyncWriterDeps, wm *EWSWatermark) error {
	if err := ec.syncHierarchy(ctx, "msgfolderroot", &wm.FolderSyncState, wm.Folders); err != nil {
		return err
	}
	if err := ec.syncAllFoldersItems(ctx, deps, wm); err != nil {
		return err
	}
	if deps.Scope.Rules {
		if err := ec.syncInboxRules(ctx, deps); err != nil {
			deps.Report.addWarning(fmt.Sprintf("ews rules: %v", err))
		}
	}
	if deps.Scope.Permissions {
		if err := ec.syncPermissionsAndDelegates(ctx, deps, wm); err != nil {
			deps.Report.addWarning(fmt.Sprintf("ews permissions: %v", err))
		}
	}
	if deps.Scope.PublicFolders {
		return ec.syncPublicFolders(ctx, deps, wm)
	}
	return nil
}

func parseEWSWatermark(raw string) EWSWatermark {
	wm := EWSWatermark{
		ItemSyncStates: map[string]string{},
		Folders:        map[string]ewsFolderMeta{},
		PublicFolders:  map[string]ewsFolderMeta{},
	}
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &wm); err != nil {
			return EWSWatermark{
				ItemSyncStates: map[string]string{},
				Folders:        map[string]ewsFolderMeta{},
				PublicFolders:  map[string]ewsFolderMeta{},
			}
		}
	}
	if wm.ItemSyncStates == nil {
		wm.ItemSyncStates = map[string]string{}
	}
	if wm.Folders == nil {
		wm.Folders = map[string]ewsFolderMeta{}
	}
	if wm.PublicFolders == nil {
		wm.PublicFolders = map[string]ewsFolderMeta{}
	}
	return wm
}

func marshalEWSWatermark(wm EWSWatermark) (string, error) {
	b, err := json.Marshal(wm)
	return string(b), err
}

func (ec *ewsClient) postSOAP(ctx context.Context, bodyXML string) ([]byte, error) {
	impersonateHdr := ""
	if ec.cfg.Impersonate && strings.TrimSpace(ec.cfg.SourceUser) != "" {
		impersonateHdr = `<soap:Header><t:ExchangeImpersonation><t:ConnectingSID><t:PrimarySmtpAddress>` +
			xmlEscape(ec.cfg.SourceUser) + `</t:PrimarySmtpAddress></t:ConnectingSID></t:ExchangeImpersonation></soap:Header>`
	}
	env := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="%s" xmlns:m="%s" xmlns:t="%s">%s<soap:Body>%s</soap:Body></soap:Envelope>`,
		ewsNS, ewsMsgNS, ewsTypeNS, impersonateHdr, bodyXML)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ec.cfg.EndpointURL, bytes.NewBufferString(env))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	if err := ec.applyAuth(ctx, req); err != nil {
		return nil, err
	}
	resp, err := ec.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			return
		}
	}()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("ews HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

func (ec *ewsClient) applyAuth(ctx context.Context, req *http.Request) error {
	if ec.cfg.TokenSource != nil {
		tok, err := ec.cfg.TokenSource.AccessToken(ctx, ec.cfg.SourceUser)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		return nil
	}
	req.SetBasicAuth(ec.cfg.BasicUser, ec.cfg.BasicPass)
	return nil
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	if err := xml.EscapeText(&b, []byte(s)); err != nil {
		return ""
	}
	return b.String()
}

type syncHierarchyEnvelope struct {
	Body struct {
		Resp struct {
			Msg struct {
				ResponseCode string `xml:"ResponseCode"`
				SyncState    string `xml:"SyncState"`
				IncludesLast bool   `xml:"IncludesLastFolderInRange"`
				Changes      struct {
					Create []ewsFolderChangeNode `xml:"Create"`
					Update []ewsFolderChangeNode `xml:"Update"`
					Delete []ewsFolderIDRef      `xml:"Delete"`
				} `xml:"Changes"`
			} `xml:"ResponseMessages>SyncFolderHierarchyResponseMessage"`
		} `xml:"SyncFolderHierarchyResponse"`
	} `xml:"Body"`
}

type ewsFolderChangeNode struct {
	Folder         *ewsFolderElem `xml:"Folder"`
	CalendarFolder *ewsFolderElem `xml:"CalendarFolder"`
	ContactsFolder *ewsFolderElem `xml:"ContactsFolder"`
	TasksFolder    *ewsFolderElem `xml:"TasksFolder"`
}

type ewsFolderElem struct {
	FolderID struct {
		ID string `xml:"Id,attr"`
	} `xml:"FolderId"`
	ParentFolderID struct {
		ID string `xml:"Id,attr"`
	} `xml:"ParentFolderId"`
	FolderClass string `xml:"FolderClass"`
	DisplayName string `xml:"DisplayName"`
}

type ewsFolderIDRef struct {
	FolderID struct {
		ID string `xml:"Id,attr"`
	} `xml:"FolderId"`
}

func (ec *ewsClient) syncHierarchy(ctx context.Context, rootDistinguished string, syncState *string, dstMap map[string]ewsFolderMeta) error {
	for range 20 {
		msg, err := ec.postSyncHierarchyPage(ctx, rootDistinguished, *syncState)
		if err != nil {
			return err
		}
		if msg.ResponseCode == "ErrorInvalidSyncStateData" && *syncState != "" {
			*syncState = ""
			continue
		}
		if msg.ResponseCode != "" && msg.ResponseCode != "NoError" {
			return fmt.Errorf("ews SyncFolderHierarchy(%s): %s", rootDistinguished, msg.ResponseCode)
		}
		applyEWSHierarchyChanges(msg.Changes.Create, msg.Changes.Update, msg.Changes.Delete, dstMap)
		*syncState = msg.SyncState
		if msg.IncludesLast || msg.SyncState == "" {
			return nil
		}
	}
	return nil
}

func (ec *ewsClient) postSyncHierarchyPage(ctx context.Context, rootDistinguished, curState string) (ewsSyncHierarchyMsg, error) {
	stateTag := ""
	if curState != "" {
		stateTag = `<m:SyncState>` + xmlEscape(curState) + `</m:SyncState>`
	}
	body := fmt.Sprintf(`<m:SyncFolderHierarchy><m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape><m:SyncFolderId><t:DistinguishedFolderId Id="%s"/></m:SyncFolderId>%s</m:SyncFolderHierarchy>`,
		xmlEscape(rootDistinguished), stateTag)
	raw, err := ec.postSOAP(ctx, body)
	if err != nil {
		return ewsSyncHierarchyMsg{}, err
	}
	var env syncHierarchyEnvelope
	if err := xml.Unmarshal(raw, &env); err != nil {
		return ewsSyncHierarchyMsg{}, err
	}
	return ewsSyncHierarchyMsg{
		SyncState:    env.Body.Resp.Msg.SyncState,
		ResponseCode: env.Body.Resp.Msg.ResponseCode,
		IncludesLast: env.Body.Resp.Msg.IncludesLast,
		Changes:      env.Body.Resp.Msg.Changes,
	}, nil
}

type ewsSyncHierarchyMsg struct {
	SyncState    string
	ResponseCode string
	IncludesLast bool
	Changes      struct {
		Create []ewsFolderChangeNode `xml:"Create"`
		Update []ewsFolderChangeNode `xml:"Update"`
		Delete []ewsFolderIDRef      `xml:"Delete"`
	}
}

func applyEWSHierarchyChanges(creates, updates []ewsFolderChangeNode, deletes []ewsFolderIDRef, dstMap map[string]ewsFolderMeta) {
	for _, node := range append(creates, updates...) {
		f := firstNonNilEWSFolder(node)
		if f == nil || f.FolderID.ID == "" {
			continue
		}
		dstMap[f.FolderID.ID] = ewsFolderMeta{
			ID:          f.FolderID.ID,
			ParentID:    f.ParentFolderID.ID,
			DisplayName: f.DisplayName,
			FolderClass: f.FolderClass,
		}
	}
	for _, del := range deletes {
		delete(dstMap, del.FolderID.ID)
	}
}

func firstNonNilEWSFolder(n ewsFolderChangeNode) *ewsFolderElem {
	for _, f := range []*ewsFolderElem{n.Folder, n.CalendarFolder, n.ContactsFolder, n.TasksFolder} {
		if f != nil {
			return f
		}
	}
	return nil
}

func (ec *ewsClient) syncAllFoldersItems(ctx context.Context, deps *SyncWriterDeps, wm *EWSWatermark) error {
	deps.Progress.FoldersTotal = len(wm.Folders)
	for key := range wm.Folders {
		fmeta := wm.Folders[key]
		if !shouldSyncEWSFolder(fmeta.FolderClass, deps.Scope) {
			deps.Progress.FoldersDone++
			continue
		}
		deps.Progress.CurrentFolder = fmeta.DisplayName
		deps.emit()
		if err := ec.syncOneEWSFolder(ctx, deps, fmeta, wm, false); err != nil {
			deps.Report.addWarning(fmt.Sprintf("ews folder %s: %v", fmeta.DisplayName, err))
		}
		deps.Progress.FoldersDone++
		deps.emit()
	}
	return nil
}

func shouldSyncEWSFolder(folderClass string, scope SyncScope) bool {
	upper := strings.ToUpper(strings.TrimSpace(folderClass))
	switch {
	case strings.HasPrefix(upper, "IPF.APPOINTMENT"):
		return scope.Calendar
	case strings.HasPrefix(upper, "IPF.CONTACT"):
		return scope.Contacts
	case strings.HasPrefix(upper, "IPF.TASK"):
		return scope.Tasks
	default:
		return scope.Mail
	}
}

type syncItemsEnvelope struct {
	Body struct {
		Resp struct {
			Msg syncItemsMsg `xml:"ResponseMessages>SyncFolderItemsResponseMessage"`
		} `xml:"SyncFolderItemsResponse"`
	} `xml:"Body"`
}

type syncItemsMsg struct {
	ResponseCode string `xml:"ResponseCode"`
	SyncState    string `xml:"SyncState"`
	IncludesLast bool   `xml:"IncludesLastItemInRange"`
	Changes      struct {
		Create []ewsItemChangeWrap `xml:"Create"`
		Update []ewsItemChangeWrap `xml:"Update"`
		Delete []ewsItemDeleteRef  `xml:"Delete"`
	} `xml:"Changes"`
}

type ewsItemChangeWrap struct {
	Message      *ewsItemIDWrap `xml:"Message"`
	CalendarItem *ewsItemIDWrap `xml:"CalendarItem"`
	Contact      *ewsItemIDWrap `xml:"Contact"`
	Task         *ewsItemIDWrap `xml:"Task"`
	PostItem     *ewsItemIDWrap `xml:"PostItem"`
}

type ewsItemIDWrap struct {
	ItemID struct {
		ID string `xml:"Id,attr"`
	} `xml:"ItemId"`
}

type ewsItemDeleteRef struct {
	ItemID struct {
		ID string `xml:"Id,attr"`
	} `xml:"ItemId"`
}

func (ec *ewsClient) syncOneEWSFolder(ctx context.Context, deps *SyncWriterDeps, meta ewsFolderMeta, wm *EWSWatermark, isPublic bool) error {
	for range 50 {
		state := wm.ItemSyncStates[meta.ID]
		env, err := ec.postSyncItemsPage(ctx, meta.ID, state)
		if err != nil {
			return err
		}
		msg := env.Body.Resp.Msg
		if msg.ResponseCode == "ErrorInvalidSyncStateData" && state != "" {
			delete(wm.ItemSyncStates, meta.ID)
			continue
		}
		if err := ec.applySyncItemsPage(ctx, deps, meta, wm, isPublic, msg); err != nil {
			return err
		}
		if msg.IncludesLast || msg.SyncState == "" {
			return nil
		}
	}
	return nil
}

func (ec *ewsClient) postSyncItemsPage(ctx context.Context, folderID, state string) (syncItemsEnvelope, error) {
	stateTag := ""
	if state != "" {
		stateTag = `<m:SyncState>` + xmlEscape(state) + `</m:SyncState>`
	}
	// [MS-OXWSCDATA]: SyncFolderItems must not carry IncludeMimeContent; request IdOnly then hydrate via GetItem.
	body := fmt.Sprintf(`<m:SyncFolderItems><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape><m:SyncFolderId><t:FolderId Id="%s"/></m:SyncFolderId>%s<m:MaxChangesReturned>50</m:MaxChangesReturned></m:SyncFolderItems>`,
		xmlEscape(folderID), stateTag)
	raw, err := ec.postSOAP(ctx, body)
	if err != nil {
		return syncItemsEnvelope{}, err
	}
	var env syncItemsEnvelope
	if err := xml.Unmarshal(raw, &env); err != nil {
		return syncItemsEnvelope{}, err
	}
	return env, nil
}

func (ec *ewsClient) applySyncItemsPage(ctx context.Context, deps *SyncWriterDeps, meta ewsFolderMeta, wm *EWSWatermark, isPublic bool, msg syncItemsMsg) error {
	if msg.ResponseCode != "" && msg.ResponseCode != "NoError" {
		return fmt.Errorf("ews SyncFolderItems(%s): %s", meta.DisplayName, msg.ResponseCode)
	}
	if ids := extractSyncChangedItemIDs(append(msg.Changes.Create, msg.Changes.Update...)); len(ids) > 0 {
		if err := ec.hydrateAndWriteItems(ctx, deps, meta, ids, wm, isPublic); err != nil {
			return err
		}
	}
	for _, del := range msg.Changes.Delete {
		if err := deps.deleteMappedItem(kindForEWSClass(meta.FolderClass), del.ItemID.ID); err != nil {
			return err
		}
	}
	if !deps.Scope.DryRun && msg.SyncState != "" {
		wm.ItemSyncStates[meta.ID] = msg.SyncState
	}
	return nil
}

func extractSyncChangedItemIDs(nodes []ewsItemChangeWrap) []string {
	var ids []string
	for _, n := range nodes {
		for _, cand := range []*ewsItemIDWrap{n.Message, n.CalendarItem, n.Contact, n.Task, n.PostItem} {
			if cand != nil && cand.ItemID.ID != "" {
				ids = append(ids, cand.ItemID.ID)
				break
			}
		}
	}
	return ids
}

func kindForEWSClass(folderClass string) string {
	upper := strings.ToUpper(strings.TrimSpace(folderClass))
	switch {
	case strings.HasPrefix(upper, "IPF.APPOINTMENT"):
		return "event"
	case strings.HasPrefix(upper, "IPF.CONTACT"):
		return "contact"
	case strings.HasPrefix(upper, "IPF.TASK"):
		return "task"
	default:
		return "mail"
	}
}

type getItemEnvelope struct {
	Body struct {
		Resp struct {
			Msgs []struct {
				ResponseCode string `xml:"ResponseCode"`
				Items        struct {
					Message      []ewsFullItem `xml:"Message"`
					CalendarItem []ewsFullItem `xml:"CalendarItem"`
					Contact      []ewsFullItem `xml:"Contact"`
					Task         []ewsFullItem `xml:"Task"`
				} `xml:"Items"`
			} `xml:"ResponseMessages>GetItemResponseMessage"`
		} `xml:"GetItemResponse"`
	} `xml:"Body"`
}

type ewsFullItem struct {
	ItemID struct {
		ID string `xml:"Id,attr"`
	} `xml:"ItemId"`
	MimeContent     string `xml:"MimeContent"`
	Subject         string `xml:"Subject"`
	Body            string `xml:"Body"`
	DateTimeRecvd   string `xml:"DateTimeReceived"`
	IsRead          bool   `xml:"IsRead"`
	Start           string `xml:"Start"`
	End             string `xml:"End"`
	IsAllDayEvent   bool   `xml:"IsAllDayEvent"`
	Location        string `xml:"Location"`
	UID             string `xml:"UID"`
	DisplayName     string `xml:"DisplayName"`
	GivenName       string `xml:"GivenName"`
	Surname         string `xml:"Surname"`
	CompanyName     string `xml:"CompanyName"`
	Department      string `xml:"Department"`
	JobTitle        string `xml:"JobTitle"`
	Status          string `xml:"Status"`
	PercentComplete int    `xml:"PercentComplete"`
	DueDate         string `xml:"DueDate"`
	StartDate       string `xml:"StartDate"`
	EmailAddresses  []struct {
		Value string `xml:",chardata"`
	} `xml:"EmailAddresses>Entry"`
}

func (ec *ewsClient) hydrateAndWriteItems(ctx context.Context, deps *SyncWriterDeps, meta ewsFolderMeta, ids []string, wm *EWSWatermark, isPublic bool) error {
	var idBuf strings.Builder
	for _, id := range ids {
		idBuf.WriteString(`<t:ItemId Id="` + xmlEscape(id) + `"/>`)
	}
	body := `<m:GetItem><m:ItemShape><t:BaseShape>AllProperties</t:BaseShape><t:IncludeMimeContent>true</t:IncludeMimeContent></m:ItemShape><m:ItemIds>` +
		idBuf.String() + `</m:ItemIds></m:GetItem>`
	raw, err := ec.postSOAP(ctx, body)
	if err != nil {
		return err
	}
	var env getItemEnvelope
	if err := xml.Unmarshal(raw, &env); err != nil {
		return err
	}
	folderSegs := resolveEWSFolderPath(meta, wm.Folders)
	for _, rm := range env.Body.Resp.Msgs {
		ec.persistEWSGetItemMsg(deps, meta, folderSegs, isPublic, rm.Items.Message, rm.Items.CalendarItem, rm.Items.Contact, rm.Items.Task)
	}
	return nil
}

func (ec *ewsClient) persistEWSGetItemMsg(deps *SyncWriterDeps, meta ewsFolderMeta, folderSegs []string, isPublic bool, msgs, cals, contacts, tasks []ewsFullItem) {
	for _, it := range msgs {
		rawMIME, err := base64.StdEncoding.DecodeString(strings.TrimSpace(it.MimeContent))
		if err != nil || len(rawMIME) == 0 {
			continue
		}
		ts := parseISO8601OrZero(it.DateTimeRecvd)
		if isPublic {
			if err := deps.writePublicFolderMessage(resolveEWSFolderPath(meta, nil), rawMIME, ts, nil); err != nil {
				deps.Report.addWarning(fmt.Sprintf("ews public item: %v", err))
			}
			continue
		}
		flags := int64(0)
		if it.IsRead {
			flags |= objectstore.FlagSeen
		}
		if err := deps.writeMailItem(it.ItemID.ID, folderSegs, "", rawMIME, ts, flags); err != nil {
			deps.Report.addWarning(fmt.Sprintf("ews mail item: %v", err))
		}
	}
	persistEWSPIMSlice(deps, meta, cals, contacts, tasks)
}

func decodeBase64OrNil(raw string) []byte {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil
	}
	return b
}

func persistEWSPIMSlice(deps *SyncWriterDeps, meta ewsFolderMeta, cals, contacts, tasks []ewsFullItem) {
	persistEWSCalendars(deps, meta, cals)
	persistEWSContacts(deps, contacts)
	persistEWSTasks(deps, tasks)
}

func persistEWSCalendars(deps *SyncWriterDeps, meta ewsFolderMeta, cals []ewsFullItem) {
	for _, it := range cals {
		rawICal := decodeBase64OrNil(it.MimeContent)
		st := parseISO8601OrZero(it.Start)
		en := parseISO8601OrZero(it.End)
		if err := deps.writeCalendarEvent(SourceEvent{
			SourceID: it.ItemID.ID, ICalUID: it.UID, Subject: it.Subject, Body: it.Body,
			Location: it.Location, Start: st, End: en, AllDay: it.IsAllDayEvent, RawICal: rawICal, FolderName: meta.DisplayName,
		}); err != nil {
			deps.Report.addWarning(fmt.Sprintf("ews calendar item: %v", err))
		}
	}
}

func persistEWSContacts(deps *SyncWriterDeps, contacts []ewsFullItem) {
	for _, it := range contacts {
		rawVC := decodeBase64OrNil(it.MimeContent)
		emails := make([]string, 0, len(it.EmailAddresses))
		for _, em := range it.EmailAddresses {
			if t := strings.TrimSpace(em.Value); t != "" {
				emails = append(emails, t)
			}
		}
		if err := deps.writeContact(SourceContact{
			SourceID: it.ItemID.ID, DisplayName: it.DisplayName, GivenName: it.GivenName,
			Surname: it.Surname, Company: it.CompanyName, Department: it.Department, Title: it.JobTitle,
			Emails: emails, Notes: it.Body, RawVCard: rawVC,
		}); err != nil {
			deps.Report.addWarning(fmt.Sprintf("ews contact item: %v", err))
		}
	}
}

func persistEWSTasks(deps *SyncWriterDeps, tasks []ewsFullItem) {
	for _, it := range tasks {
		tk := oxtask.New()
		tk.Subject = it.Subject
		tk.Body = it.Body
		tk.Complete = strings.EqualFold(it.Status, "Completed")
		if st, ok := parseISO8601Time(it.StartDate); ok {
			tk.Start = st
		}
		if du, ok := parseISO8601Time(it.DueDate); ok {
			tk.Due = du
		}
		if err := deps.writeTask(it.ItemID.ID, tk); err != nil {
			deps.Report.addWarning(fmt.Sprintf("ews task item: %v", err))
		}
	}
}

func resolveEWSFolderPath(meta ewsFolderMeta, all map[string]ewsFolderMeta) []string {
	var segs []string
	cur := meta
	seen := map[string]bool{}
	for cur.ID != "" && !seen[cur.ID] {
		seen[cur.ID] = true
		if n := strings.TrimSpace(cur.DisplayName); n != "" {
			segs = append([]string{n}, segs...)
		}
		if all == nil {
			break
		}
		p, ok := all[cur.ParentID]
		if !ok {
			break
		}
		cur = p
	}
	if len(segs) == 0 && meta.DisplayName != "" {
		return []string{meta.DisplayName}
	}
	return segs
}

func (ec *ewsClient) syncInboxRules(ctx context.Context, deps *SyncWriterDeps) error {
	raw, err := ec.postSOAP(ctx, `<m:GetInboxRules/>`)
	if err != nil {
		return err
	}
	var env struct {
		Body struct {
			Resp struct {
				Rules []struct {
					DisplayName string `xml:"DisplayName"`
					IsEnabled   bool   `xml:"IsEnabled"`
					Conditions  struct {
						ContainsSubjectStrings []string `xml:"ContainsSubjectStrings>String"`
						ContainsBodyStrings    []string `xml:"ContainsBodyStrings>String"`
						ContainsSenderStrings  []string `xml:"ContainsSenderStrings>String"`
					} `xml:"Conditions"`
					Actions struct {
						MarkAsRead bool `xml:"MarkAsRead"`
						Delete     bool `xml:"Delete"`
					} `xml:"Actions"`
				} `xml:"InboxRules>Rule"`
			} `xml:"GetInboxRulesResponse"`
		} `xml:"Body"`
	}
	if err := xml.Unmarshal(raw, &env); err != nil {
		return err
	}
	var out []SourceRule
	for _, r := range env.Body.Resp.Rules {
		out = append(out, SourceRule{
			Name:            r.DisplayName,
			Enabled:         r.IsEnabled,
			SubjectContains: r.Conditions.ContainsSubjectStrings,
			BodyContains:    r.Conditions.ContainsBodyStrings,
			FromContains:    r.Conditions.ContainsSenderStrings,
			MarkRead:        r.Actions.MarkAsRead,
			Delete:          r.Actions.Delete,
		})
	}
	return deps.applyRules(out)
}

func (ec *ewsClient) syncPermissionsAndDelegates(ctx context.Context, deps *SyncWriterDeps, wm *EWSWatermark) error {
	delBody := fmt.Sprintf(`<m:GetDelegate IncludePermissions="true"><m:Mailbox><t:EmailAddress>%s</t:EmailAddress></m:Mailbox></m:GetDelegate>`, xmlEscape(ec.cfg.SourceUser))
	raw, err := ec.postSOAP(ctx, delBody)
	if err != nil {
		return err
	}
	var env struct {
		Body struct {
			Resp struct {
				Msgs []struct {
					DelegateUser struct {
						UserID struct {
							PrimarySmtpAddress string `xml:"PrimarySmtpAddress"`
						} `xml:"UserId"`
						DelegatePermissions struct {
							CalendarFolderPermissionLevel string `xml:"CalendarFolderPermissionLevel"`
						} `xml:"DelegatePermissions"`
					} `xml:"DelegateUser"`
				} `xml:"ResponseMessages>DelegateUserResponseMessageType"`
			} `xml:"GetDelegateResponse"`
		} `xml:"Body"`
	}
	if err := xml.Unmarshal(raw, &env); err != nil {
		return err
	}
	var dels []SourceDelegate
	var perms []SourcePermission
	for _, dm := range env.Body.Resp.Msgs {
		addr := strings.TrimSpace(dm.DelegateUser.UserID.PrimarySmtpAddress)
		if addr == "" {
			continue
		}
		dels = append(dels, SourceDelegate{Email: addr})
		if role := dm.DelegateUser.DelegatePermissions.CalendarFolderPermissionLevel; role != "" {
			perms = append(perms, SourcePermission{FolderPath: []string{"Calendar"}, Grantee: addr, Role: role})
		}
	}
	if len(wm.Folders) > 0 {
		perms = append(perms, ec.fetchEWSFolderACLs(ctx, wm.Folders)...)
	}
	return deps.applyPermissions(perms, dels)
}

func (ec *ewsClient) fetchEWSFolderACLs(ctx context.Context, folders map[string]ewsFolderMeta) []SourcePermission {
	var out []SourcePermission
	for _, f := range folders {
		body := fmt.Sprintf(`<m:GetFolder><m:FolderShape><t:BaseShape>AllProperties</t:BaseShape></m:FolderShape><m:FolderIds><t:FolderId Id="%s"/></m:FolderIds></m:GetFolder>`, xmlEscape(f.ID))
		raw, err := ec.postSOAP(ctx, body)
		if err != nil {
			continue
		}
		var env struct {
			Body struct {
				Resp struct {
					Perms []struct {
						UserID struct {
							PrimarySmtpAddress string `xml:"PrimarySmtpAddress"`
							DistinguishedUser  string `xml:"DistinguishedUser"`
						} `xml:"UserId"`
						PermissionLevel string `xml:"PermissionLevel"`
					} `xml:"ResponseMessages>GetFolderResponseMessage>Folders>Folder>PermissionSet>Permissions>Permission"`
				} `xml:"GetFolderResponse"`
			} `xml:"Body"`
		}
		if xml.Unmarshal(raw, &env) != nil {
			continue
		}
		segs := resolveEWSFolderPath(f, folders)
		for _, p := range env.Body.Resp.Perms {
			grantee := strings.TrimSpace(p.UserID.PrimarySmtpAddress)
			if grantee == "" {
				grantee = strings.ToLower(strings.TrimSpace(p.UserID.DistinguishedUser))
			}
			if grantee != "" {
				out = append(out, SourcePermission{FolderPath: segs, Grantee: grantee, Role: p.PermissionLevel})
			}
		}
	}
	return out
}

func (ec *ewsClient) syncPublicFolders(ctx context.Context, deps *SyncWriterDeps, wm *EWSWatermark) error {
	if err := ec.syncHierarchy(ctx, "publicfoldersroot", &wm.PublicFolderSyncState, wm.PublicFolders); err != nil {
		return err
	}
	for _, pfMeta := range wm.PublicFolders {
		if err := ec.syncOneEWSFolder(ctx, deps, pfMeta, wm, true); err != nil {
			deps.Report.addWarning(fmt.Sprintf("ews public folder %s: %v", pfMeta.DisplayName, err))
		}
	}
	return nil
}
