package migrateops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/oxtask"
)

const defaultGraphBaseURL = "https://graph.microsoft.com/v1.0"

// GraphConfig configures Microsoft Graph v1.0 mailbox/PIM/rules/permissions synchronization.
type GraphConfig struct {
	BaseURL         string
	SourceUser      string
	TokenSource     *TokenProvider
	SharedMailboxes []string
	VerifyTLS       bool
	AllowInternal   bool
	BatchSize       int
}

// GraphWatermark persists @odata.deltaLink cursors across scheduled Graph delta passes.
type GraphWatermark struct {
	FolderDeltaLink    string                     `json:"folder_delta_link,omitempty"`
	MessageDeltaLinks  map[string]string          `json:"message_delta_links,omitempty"`
	CalendarDeltaLinks map[string]string          `json:"calendar_delta_links,omitempty"`
	ContactsDeltaLink  string                     `json:"contacts_delta_link,omitempty"`
	TasksDeltaLinks    map[string]string          `json:"tasks_delta_links,omitempty"`
	Folders            map[string]graphFolderInfo `json:"folders,omitempty"`
}

type graphFolderInfo struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
	ParentID    string `json:"parentFolderId"`
	WellKnown   string `json:"wellKnownName"`
}

type graphDeltaPage struct {
	Value     []json.RawMessage `json:"value"`
	NextLink  string            `json:"@odata.nextLink"`
	DeltaLink string            `json:"@odata.deltaLink"`
}

type graphClient struct {
	baseURL    string
	sourceUser string
	tokens     *TokenProvider
	httpClient *http.Client
}

// SyncMicrosoftGraph performs initial or delta synchronization from Microsoft Graph into deps.
func SyncMicrosoftGraph(ctx context.Context, cfg GraphConfig, deps SyncWriterDeps, prevWM string) (directory.MigrationProgress, string, MigrationReport, error) {
	wm := parseGraphWatermark(prevWM)
	rep := MigrationReport{Phase: deps.Report.Phase, Provider: directory.MigrationProviderM365Graph}
	deps.Report = &rep
	if deps.Progress == nil {
		deps.Progress = &directory.MigrationProgress{}
	}
	gc := newGraphClient(cfg)
	if err := syncGraphWorkloads(ctx, gc, cfg, &deps, &wm); err != nil {
		rawWM, mErr := marshalGraphWatermark(wm)
		if mErr == nil {
			return *deps.Progress, rawWM, rep, err
		}
		return *deps.Progress, prevWM, rep, err
	}
	rawWM, err := marshalGraphWatermark(wm)
	return *deps.Progress, rawWM, rep, err
}

func newGraphClient(cfg GraphConfig) *graphClient {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = defaultGraphBaseURL
	}
	return &graphClient{
		baseURL:    base,
		sourceUser: strings.TrimSpace(cfg.SourceUser),
		tokens:     cfg.TokenSource,
		httpClient: NewMigrationHTTPClient(cfg.VerifyTLS, cfg.AllowInternal, 45*time.Second),
	}
}

func syncGraphWorkloads(ctx context.Context, gc *graphClient, cfg GraphConfig, deps *SyncWriterDeps, wm *GraphWatermark) error {
	if err := syncGraphMailAndPIM(ctx, gc, deps, wm); err != nil {
		return err
	}
	return syncGraphRulesAndShared(ctx, gc, cfg, deps, wm)
}

func syncGraphMailAndPIM(ctx context.Context, gc *graphClient, deps *SyncWriterDeps, wm *GraphWatermark) error {
	if deps.Scope.Mail {
		if err := gc.syncMail(ctx, deps, wm); err != nil {
			return err
		}
	}
	if deps.Scope.Calendar || deps.Scope.Permissions {
		if err := gc.syncCalendarsAndPerms(ctx, deps, wm); err != nil {
			return err
		}
	}
	if deps.Scope.Contacts {
		if err := gc.syncContacts(ctx, deps, wm); err != nil {
			return err
		}
	}
	if deps.Scope.Tasks {
		return gc.syncTasks(ctx, deps)
	}
	return nil
}

func syncGraphRulesAndShared(ctx context.Context, gc *graphClient, cfg GraphConfig, deps *SyncWriterDeps, _ *GraphWatermark) error {
	if deps.Scope.Rules {
		if err := gc.syncMessageRules(ctx, deps); err != nil {
			return err
		}
	}
	if deps.Scope.PublicFolders {
		return gc.syncSharedAsPublicFolders(ctx, cfg.SharedMailboxes, deps)
	}
	return nil
}

func parseGraphWatermark(raw string) GraphWatermark {
	wm := GraphWatermark{
		MessageDeltaLinks:  map[string]string{},
		CalendarDeltaLinks: map[string]string{},
		TasksDeltaLinks:    map[string]string{},
		Folders:            map[string]graphFolderInfo{},
	}
	if strings.TrimSpace(raw) == "" {
		return wm
	}
	if err := json.Unmarshal([]byte(raw), &wm); err != nil {
		return GraphWatermark{
			MessageDeltaLinks:  map[string]string{},
			CalendarDeltaLinks: map[string]string{},
			TasksDeltaLinks:    map[string]string{},
			Folders:            map[string]graphFolderInfo{},
		}
	}
	ensureGraphWatermarkMaps(&wm)
	return wm
}

func ensureGraphWatermarkMaps(wm *GraphWatermark) {
	if wm.MessageDeltaLinks == nil {
		wm.MessageDeltaLinks = map[string]string{}
	}
	if wm.CalendarDeltaLinks == nil {
		wm.CalendarDeltaLinks = map[string]string{}
	}
	if wm.TasksDeltaLinks == nil {
		wm.TasksDeltaLinks = map[string]string{}
	}
	if wm.Folders == nil {
		wm.Folders = map[string]graphFolderInfo{}
	}
}

func marshalGraphWatermark(wm GraphWatermark) (string, error) {
	b, err := json.Marshal(wm)
	return string(b), err
}

var errDeltaTokenExpired = errors.New("delta token expired (410 Gone)")

func (gc *graphClient) getBytes(ctx context.Context, targetURL string) ([]byte, int, error) {
	for attempt := range 3 {
		raw, status, retryWait, err := gc.doGetAttempt(ctx, targetURL)
		if err == nil && status < 400 {
			return raw, status, nil
		}
		if status == http.StatusGone {
			return nil, status, errDeltaTokenExpired
		}
		if retryWait <= 0 || attempt == 2 {
			if err != nil {
				return nil, status, err
			}
			return raw, status, fmt.Errorf("graph HTTP %d: %s", status, strings.TrimSpace(string(raw)))
		}
		if err := waitContext(ctx, retryWait); err != nil {
			return nil, status, err
		}
	}
	return nil, 0, errors.New("graph request exhausted retries")
}

func (gc *graphClient) doGetAttempt(ctx context.Context, targetURL string) ([]byte, int, time.Duration, error) {
	tok, err := gc.tokens.AccessToken(ctx, gc.sourceUser)
	if err != nil {
		return nil, 0, 0, err
	}
	fullURL := targetURL
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		fullURL = gc.baseURL + targetURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, 0, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	resp, err := gc.httpClient.Do(req)
	if err != nil {
		return nil, 0, 0, err
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			return
		}
	}()
	raw, rErr := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if rErr != nil {
		return nil, resp.StatusCode, 0, rErr
	}
	return raw, resp.StatusCode, retryAfterDuration(resp), nil
}

func retryAfterDuration(resp *http.Response) time.Duration {
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
		return 0
	}
	if sec, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && sec > 0 {
		return min(time.Duration(sec)*time.Second, 5*time.Second)
	}
	return 500 * time.Millisecond
}

func waitContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (gc *graphClient) collectDelta(ctx context.Context, startURL string) ([]json.RawMessage, string, error) {
	next := startURL
	var all []json.RawMessage
	var delta string
	for next != "" {
		raw, status, err := gc.getBytes(ctx, next)
		if err != nil {
			if status == http.StatusGone {
				return nil, "", errDeltaTokenExpired
			}
			return nil, "", err
		}
		var page graphDeltaPage
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, "", err
		}
		all = append(all, page.Value...)
		delta = page.DeltaLink
		next = page.NextLink
	}
	return all, delta, nil
}

func (gc *graphClient) userPath(suffix string) string {
	return "/users/" + url.PathEscape(gc.sourceUser) + suffix
}

func (gc *graphClient) syncMail(ctx context.Context, deps *SyncWriterDeps, wm *GraphWatermark) error {
	if err := gc.syncMailFolders(ctx, wm); err != nil {
		return err
	}
	deps.Progress.FoldersTotal = len(wm.Folders)
	for fid, fInfo := range wm.Folders {
		if err := ctx.Err(); err != nil {
			return err
		}
		deps.Progress.CurrentFolder = fInfo.DisplayName
		deps.emit()
		if err := gc.syncFolderMessages(ctx, deps, wm, fid, fInfo); err != nil {
			return err
		}
		deps.Progress.FoldersDone++
		deps.emit()
	}
	return nil
}

func (gc *graphClient) syncMailFolders(ctx context.Context, wm *GraphWatermark) error {
	link := wm.FolderDeltaLink
	if link == "" {
		link = gc.userPath("/mailFolders/delta")
	}
	items, delta, err := gc.collectDelta(ctx, link)
	if errors.Is(err, errDeltaTokenExpired) {
		wm.FolderDeltaLink = ""
		items, delta, err = gc.collectDelta(ctx, gc.userPath("/mailFolders/delta"))
	}
	if err != nil {
		return err
	}
	for _, raw := range items {
		var f struct {
			graphFolderInfo
			Removed any `json:"@removed"`
		}
		if json.Unmarshal(raw, &f) != nil || f.ID == "" {
			continue
		}
		if f.Removed != nil {
			delete(wm.Folders, f.ID)
			continue
		}
		wm.Folders[f.ID] = f.graphFolderInfo
	}
	if delta != "" {
		wm.FolderDeltaLink = delta
	}
	return nil
}

func (gc *graphClient) syncFolderMessages(ctx context.Context, deps *SyncWriterDeps, wm *GraphWatermark, folderID string, fInfo graphFolderInfo) error {
	link := wm.MessageDeltaLinks[folderID]
	if link == "" {
		link = gc.userPath("/mailFolders/" + url.PathEscape(folderID) + "/messages/delta?$select=id,receivedDateTime,isRead,flag,importance")
	}
	items, delta, err := gc.collectDelta(ctx, link)
	if errors.Is(err, errDeltaTokenExpired) {
		delete(wm.MessageDeltaLinks, folderID)
		items, delta, err = gc.collectDelta(ctx, gc.userPath("/mailFolders/"+url.PathEscape(folderID)+"/messages/delta"))
	}
	if err != nil {
		return err
	}
	segs := resolveGraphFolderPath(fInfo, wm.Folders)
	specialUse := graphWellKnownSpecialUse(fInfo.WellKnown, fInfo.DisplayName)
	for _, raw := range items {
		if err := gc.applyGraphMessageItem(ctx, deps, segs, specialUse, raw); err != nil {
			deps.Report.addWarning(fmt.Sprintf("graph message: %v", err))
		}
	}
	if delta != "" && !deps.Scope.DryRun {
		wm.MessageDeltaLinks[folderID] = delta
	}
	return nil
}

func (gc *graphClient) applyGraphMessageItem(ctx context.Context, deps *SyncWriterDeps, segs []string, specialUse string, raw json.RawMessage) error {
	var m struct {
		ID               string `json:"id"`
		ReceivedDateTime string `json:"receivedDateTime"`
		IsRead           bool   `json:"isRead"`
		Flag             struct {
			FlagStatus string `json:"flagStatus"`
		} `json:"flag"`
		Removed any `json:"@removed"`
	}
	if err := json.Unmarshal(raw, &m); err != nil || m.ID == "" {
		return nil
	}
	if m.Removed != nil {
		return deps.deleteMappedItem("mail", m.ID)
	}
	mimeBytes, err := gc.getRaw(ctx, gc.userPath("/messages/"+url.PathEscape(m.ID)+"/$value"))
	if err != nil {
		return err
	}
	ts := parseISO8601OrZero(m.ReceivedDateTime)
	flags := int64(0)
	if m.IsRead {
		flags |= objectstore.FlagSeen
	}
	if strings.EqualFold(m.Flag.FlagStatus, "flagged") {
		flags |= objectstore.FlagFlagged
	}
	return deps.writeMailItem(m.ID, segs, specialUse, mimeBytes, ts, flags)
}

func parseISO8601OrZero(raw string) time.Time {
	t, ok := parseISO8601Time(raw)
	if !ok {
		return time.Time{}
	}
	return t
}

func (gc *graphClient) getRaw(ctx context.Context, targetURL string) ([]byte, error) {
	raw, status, err := gc.getBytes(ctx, targetURL)
	if err != nil && status == 0 {
		return nil, err
	}
	return raw, err
}

func parseISO8601Time(raw string) (time.Time, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.0000000", "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, trimmed); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func resolveGraphFolderPath(f graphFolderInfo, all map[string]graphFolderInfo) []string {
	var segs []string
	cur := f
	seen := map[string]bool{}
	for cur.ID != "" && !seen[cur.ID] {
		seen[cur.ID] = true
		if name := strings.TrimSpace(cur.DisplayName); name != "" {
			segs = append([]string{name}, segs...)
		}
		parent, ok := all[cur.ParentID]
		if !ok {
			break
		}
		cur = parent
	}
	return segs
}

func graphWellKnownSpecialUse(wellKnown, displayName string) string {
	switch strings.ToLower(strings.TrimSpace(wellKnown)) {
	case "sentitems":
		return `\Sent`
	case "drafts":
		return `\Drafts`
	case "deleteditems":
		return `\Trash`
	case "junkemail":
		return `\Junk`
	case "archive":
		return `\Archive`
	default:
		if strings.EqualFold(displayName, "Inbox") {
			return "INBOX"
		}
		return ""
	}
}

func (gc *graphClient) syncCalendarsAndPerms(ctx context.Context, deps *SyncWriterDeps, wm *GraphWatermark) error {
	raw, err := gc.getRaw(ctx, gc.userPath("/calendars"))
	if err != nil {
		return err
	}
	var list struct {
		Value []struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			IsDefault bool   `json:"isDefaultCalendar"`
		} `json:"value"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	for _, cal := range list.Value {
		if deps.Scope.Calendar {
			if err := gc.syncOneGraphCalendar(ctx, deps, wm, cal.ID, cal.Name, cal.IsDefault); err != nil {
				return err
			}
		}
		if deps.Scope.Permissions {
			if err := gc.syncGraphCalendarPerms(ctx, deps, cal.ID, cal.Name, cal.IsDefault); err != nil {
				deps.Report.addWarning(fmt.Sprintf("calendar perms %s: %v", cal.Name, err))
			}
		}
	}
	return nil
}

func (gc *graphClient) syncOneGraphCalendar(ctx context.Context, deps *SyncWriterDeps, wm *GraphWatermark, calID, calName string, isDef bool) error {
	link := wm.CalendarDeltaLinks[calID]
	if link == "" {
		link = gc.userPath("/calendars/" + url.PathEscape(calID) + "/events/delta")
	}
	items, delta, err := gc.collectDelta(ctx, link)
	if errors.Is(err, errDeltaTokenExpired) {
		delete(wm.CalendarDeltaLinks, calID)
		items, delta, err = gc.collectDelta(ctx, gc.userPath("/calendars/"+url.PathEscape(calID)+"/events/delta"))
	}
	if err != nil {
		return err
	}
	folderName := calName
	if isDef {
		folderName = ""
	}
	for _, raw := range items {
		if err := writeGraphEvent(deps, folderName, raw); err != nil {
			deps.Report.addWarning(fmt.Sprintf("graph event: %v", err))
		}
	}
	if delta != "" && !deps.Scope.DryRun {
		wm.CalendarDeltaLinks[calID] = delta
	}
	return nil
}

type graphEventPayload struct {
	ID       string `json:"id"`
	ICalUID  string `json:"iCalUId"`
	Subject  string `json:"subject"`
	IsAllDay bool   `json:"isAllDay"`
	Body     struct {
		Content string `json:"content"`
	} `json:"body"`
	Start struct {
		DateTime string `json:"dateTime"`
	} `json:"start"`
	End struct {
		DateTime string `json:"dateTime"`
	} `json:"end"`
	Location struct {
		DisplayName string `json:"displayName"`
	} `json:"location"`
	Organizer struct {
		EmailAddress struct {
			Address string `json:"address"`
		} `json:"emailAddress"`
	} `json:"organizer"`
	Attendees []struct {
		EmailAddress struct {
			Address string `json:"address"`
		} `json:"emailAddress"`
	} `json:"attendees"`
	Removed any `json:"@removed"`
}

func writeGraphEvent(deps *SyncWriterDeps, folderName string, raw json.RawMessage) error {
	var ev graphEventPayload
	if err := json.Unmarshal(raw, &ev); err != nil || ev.ID == "" {
		return nil
	}
	if ev.Removed != nil {
		return deps.deleteMappedItem("event", ev.ID)
	}
	st, ok := parseISO8601Time(ev.Start.DateTime)
	if !ok {
		st = time.Now().UTC()
	}
	en, okEnd := parseISO8601Time(ev.End.DateTime)
	if !okEnd {
		en = st.Add(time.Hour)
	}
	atts := make([]string, 0, len(ev.Attendees))
	for _, a := range ev.Attendees {
		if addr := strings.TrimSpace(a.EmailAddress.Address); addr != "" {
			atts = append(atts, addr)
		}
	}
	return deps.writeCalendarEvent(SourceEvent{
		SourceID:   ev.ID,
		ICalUID:    ev.ICalUID,
		Subject:    ev.Subject,
		Body:       ev.Body.Content,
		Location:   ev.Location.DisplayName,
		Start:      st,
		End:        en,
		AllDay:     ev.IsAllDay,
		Organizer:  ev.Organizer.EmailAddress.Address,
		Attendees:  atts,
		FolderName: folderName,
	})
}

func (gc *graphClient) syncGraphCalendarPerms(ctx context.Context, deps *SyncWriterDeps, calID, calName string, isDef bool) error {
	raw, status, err := gc.getBytes(ctx, gc.userPath("/calendars/"+url.PathEscape(calID)+"/calendarPermissions"))
	if err != nil || status >= 400 {
		return err
	}
	var res struct {
		Value []struct {
			Role         string `json:"role"`
			EmailAddress struct {
				Address string `json:"address"`
			} `json:"emailAddress"`
		} `json:"value"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	folderPath := []string{"Calendar"}
	if !isDef && strings.TrimSpace(calName) != "" {
		folderPath = []string{"Calendar", calName}
	}
	var perms []SourcePermission
	for _, p := range res.Value {
		if addr := strings.TrimSpace(p.EmailAddress.Address); addr != "" {
			perms = append(perms, SourcePermission{FolderPath: folderPath, Grantee: addr, Role: mapGraphCalendarRole(p.Role)})
		}
	}
	return deps.applyPermissions(perms, nil)
}

func mapGraphCalendarRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "write", "delegatewithprivateeventaccess":
		return "editor"
	case "read", "limitedread", "freebusyread":
		return "reviewer"
	case "none":
		return "none"
	default:
		return "reviewer"
	}
}

func (gc *graphClient) syncContacts(ctx context.Context, deps *SyncWriterDeps, wm *GraphWatermark) error {
	link := wm.ContactsDeltaLink
	if link == "" {
		link = gc.userPath("/contacts/delta")
	}
	items, delta, err := gc.collectDelta(ctx, link)
	if errors.Is(err, errDeltaTokenExpired) {
		wm.ContactsDeltaLink = ""
		items, delta, err = gc.collectDelta(ctx, gc.userPath("/contacts/delta"))
	}
	if err != nil {
		return err
	}
	for _, raw := range items {
		if err := writeGraphContact(deps, raw); err != nil {
			deps.Report.addWarning(fmt.Sprintf("graph contact: %v", err))
		}
	}
	if delta != "" && !deps.Scope.DryRun {
		wm.ContactsDeltaLink = delta
	}
	return nil
}

func writeGraphContact(deps *SyncWriterDeps, raw json.RawMessage) error {
	var c struct {
		ID             string   `json:"id"`
		DisplayName    string   `json:"displayName"`
		GivenName      string   `json:"givenName"`
		Surname        string   `json:"surname"`
		MiddleName     string   `json:"middleName"`
		NickName       string   `json:"nickName"`
		CompanyName    string   `json:"companyName"`
		Department     string   `json:"department"`
		JobTitle       string   `json:"jobTitle"`
		BusinessPhones []string `json:"businessPhones"`
		HomePhones     []string `json:"homePhones"`
		MobilePhone    string   `json:"mobilePhone"`
		PersonalNotes  string   `json:"personalNotes"`
		EmailAddresses []struct {
			Address string `json:"address"`
		} `json:"emailAddresses"`
		Removed any `json:"@removed"`
	}
	if err := json.Unmarshal(raw, &c); err != nil || c.ID == "" {
		return nil
	}
	if c.Removed != nil {
		return deps.deleteMappedItem("contact", c.ID)
	}
	emails := make([]string, 0, len(c.EmailAddresses))
	for _, e := range c.EmailAddresses {
		if addr := strings.TrimSpace(e.Address); addr != "" {
			emails = append(emails, addr)
		}
	}
	return deps.writeContact(SourceContact{
		SourceID:    c.ID,
		DisplayName: c.DisplayName,
		GivenName:   c.GivenName,
		Surname:     c.Surname,
		MiddleName:  c.MiddleName,
		Nickname:    c.NickName,
		Company:     c.CompanyName,
		Department:  c.Department,
		Title:       c.JobTitle,
		Emails:      emails,
		WorkPhones:  c.BusinessPhones,
		HomePhones:  c.HomePhones,
		MobilePhone: c.MobilePhone,
		Notes:       c.PersonalNotes,
	})
}

func (gc *graphClient) syncTasks(ctx context.Context, deps *SyncWriterDeps) error {
	raw, err := gc.getRaw(ctx, gc.userPath("/todo/lists"))
	if err != nil {
		return err
	}
	var lists struct {
		Value []struct {
			ID string `json:"id"`
		} `json:"value"`
	}
	if err := json.Unmarshal(raw, &lists); err != nil {
		return err
	}
	for _, lst := range lists.Value {
		tRaw, tErr := gc.getRaw(ctx, gc.userPath("/todo/lists/"+url.PathEscape(lst.ID)+"/tasks"))
		if tErr != nil {
			deps.Report.addWarning(fmt.Sprintf("todo list %s: %v", lst.ID, tErr))
			continue
		}
		if err := importGraphTaskList(deps, tRaw); err != nil {
			deps.Report.addWarning(fmt.Sprintf("todo tasks %s: %v", lst.ID, err))
		}
	}
	return nil
}

func importGraphTaskList(deps *SyncWriterDeps, raw []byte) error {
	var res struct {
		Value []struct {
			ID         string `json:"id"`
			Title      string `json:"title"`
			Status     string `json:"status"`
			Importance string `json:"importance"`
			Body       struct {
				Content string `json:"content"`
			} `json:"body"`
			DueDateTime struct {
				DateTime string `json:"dateTime"`
			} `json:"dueDateTime"`
			StartDateTime struct {
				DateTime string `json:"dateTime"`
			} `json:"startDateTime"`
			Categories []string `json:"categories"`
		} `json:"value"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	for _, it := range res.Value {
		if it.ID == "" {
			continue
		}
		tk := oxtask.New()
		tk.Subject = it.Title
		tk.Body = it.Body.Content
		tk.Categories = it.Categories
		tk.Complete = strings.EqualFold(it.Status, "completed")
		tk.Status = mapGraphTaskStatus(it.Status)
		tk.Importance = mapGraphImportance(it.Importance)
		if st, ok := parseISO8601Time(it.StartDateTime.DateTime); ok {
			tk.Start = st
		}
		if du, ok := parseISO8601Time(it.DueDateTime.DateTime); ok {
			tk.Due = du
		}
		if err := deps.writeTask(it.ID, tk); err != nil {
			deps.Report.addWarning(fmt.Sprintf("graph task %s: %v", it.ID, err))
		}
	}
	return nil
}

func mapGraphTaskStatus(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "inprogress":
		return 1
	case "completed":
		return 2
	case "waitingonothers":
		return 3
	case "deferred":
		return 4
	default:
		return 0
	}
}

func mapGraphImportance(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return 0
	case "high":
		return 2
	default:
		return 1
	}
}

func (gc *graphClient) syncMessageRules(ctx context.Context, deps *SyncWriterDeps) error {
	raw, err := gc.getRaw(ctx, gc.userPath("/mailFolders('inbox')/messageRules"))
	if err != nil {
		return err
	}
	var res struct {
		Value []graphRuleItem `json:"value"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	folderMap := map[string]string{}
	if foldersRaw, fErr := gc.getRaw(ctx, gc.userPath("/mailFolders?$top=200")); fErr == nil {
		folderMap = parseGraphFolderNameMap(foldersRaw)
	}
	rules := make([]SourceRule, 0, len(res.Value))
	for _, gr := range res.Value {
		rules = append(rules, convertGraphRule(gr, folderMap))
	}
	return deps.applyRules(rules)
}

type graphRuleItem struct {
	DisplayName string `json:"displayName"`
	IsEnabled   bool   `json:"isEnabled"`
	Conditions  struct {
		SenderContains  []string `json:"senderContains"`
		SubjectContains []string `json:"subjectContains"`
		BodyContains    []string `json:"bodyContains"`
		HasAttachments  bool     `json:"hasAttachments"`
		FromAddresses   []struct {
			EmailAddress struct {
				Address string `json:"address"`
			} `json:"emailAddress"`
		} `json:"fromAddresses"`
	} `json:"conditions"`
	Actions struct {
		MoveToFolder        string `json:"moveToFolder"`
		MarkAsRead          bool   `json:"markAsRead"`
		Delete              bool   `json:"delete"`
		PermanentDelete     bool   `json:"permanentDelete"`
		StopProcessingRules bool   `json:"stopProcessingRules"`
		ForwardTo           []struct {
			EmailAddress struct {
				Address string `json:"address"`
			} `json:"emailAddress"`
		} `json:"forwardTo"`
	} `json:"actions"`
}

func parseGraphFolderNameMap(raw []byte) map[string]string {
	out := map[string]string{}
	var res struct {
		Value []graphFolderInfo `json:"value"`
	}
	if json.Unmarshal(raw, &res) == nil {
		for _, f := range res.Value {
			out[f.ID] = f.DisplayName
		}
	}
	return out
}

func convertGraphRule(gr graphRuleItem, folderNames map[string]string) SourceRule {
	from := append([]string{}, gr.Conditions.SenderContains...)
	for _, a := range gr.Conditions.FromAddresses {
		if addr := strings.TrimSpace(a.EmailAddress.Address); addr != "" {
			from = append(from, addr)
		}
	}
	var fwd []string
	for _, f := range gr.Actions.ForwardTo {
		if addr := strings.TrimSpace(f.EmailAddress.Address); addr != "" {
			fwd = append(fwd, addr)
		}
	}
	var movePath []string
	if gr.Actions.MoveToFolder != "" {
		if name := strings.TrimSpace(folderNames[gr.Actions.MoveToFolder]); name != "" {
			movePath = []string{name}
		} else {
			movePath = []string{gr.Actions.MoveToFolder}
		}
	}
	return SourceRule{
		Name:             gr.DisplayName,
		Enabled:          gr.IsEnabled,
		StopProcessing:   gr.Actions.StopProcessingRules,
		FromContains:     from,
		SubjectContains:  gr.Conditions.SubjectContains,
		BodyContains:     gr.Conditions.BodyContains,
		HasAttachment:    gr.Conditions.HasAttachments,
		MoveToFolderPath: movePath,
		MarkRead:         gr.Actions.MarkAsRead,
		Delete:           gr.Actions.Delete,
		PermanentDelete:  gr.Actions.PermanentDelete,
		ForwardTo:        fwd,
	}
}

func (gc *graphClient) syncSharedAsPublicFolders(ctx context.Context, sharedMailboxes []string, deps *SyncWriterDeps) error {
	for _, mbx := range sharedMailboxes {
		trimmed := strings.TrimSpace(mbx)
		if trimmed == "" {
			continue
		}
		if err := gc.syncOneSharedMailboxToPublic(ctx, trimmed, deps); err != nil {
			deps.Report.addWarning(fmt.Sprintf("shared mailbox %s: %v", trimmed, err))
		}
	}
	return nil
}

func (gc *graphClient) syncOneSharedMailboxToPublic(ctx context.Context, mailbox string, deps *SyncWriterDeps) error {
	raw, err := gc.getRaw(ctx, "/users/"+url.PathEscape(mailbox)+"/messages?$select=id,receivedDateTime&$top=50")
	if err != nil {
		return err
	}
	var list struct {
		Value []struct {
			ID               string `json:"id"`
			ReceivedDateTime string `json:"receivedDateTime"`
		} `json:"value"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	for _, it := range list.Value {
		if it.ID == "" {
			continue
		}
		mimeBytes, mErr := gc.getRaw(ctx, "/users/"+url.PathEscape(mailbox)+"/messages/"+url.PathEscape(it.ID)+"/$value")
		if mErr != nil {
			continue
		}
		ts := parseISO8601OrZero(it.ReceivedDateTime)
		if err := deps.writePublicFolderMessage([]string{mailbox}, mimeBytes, ts, nil); err != nil {
			return err
		}
	}
	return nil
}
