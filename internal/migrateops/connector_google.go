package migrateops

import (
	"context"
	"encoding/base64"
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

const (
	defaultGmailBaseURL        = "https://gmail.googleapis.com/gmail/v1"
	defaultGCalBaseURL         = "https://www.googleapis.com/calendar/v3"
	defaultGooglePeopleBaseURL = "https://people.googleapis.com/v1"
	defaultGoogleTasksBaseURL  = "https://tasks.googleapis.com/tasks/v1"
)

// GoogleConfig configures Google Workspace Gmail/Calendar/Contacts/Tasks/Settings sync.
type GoogleConfig struct {
	GmailBaseURL    string
	CalendarBaseURL string
	PeopleBaseURL   string
	TasksBaseURL    string
	SourceUser      string
	TokenSource     *TokenProvider
	VerifyTLS       bool
	AllowInternal   bool
}

// GoogleWatermark tracks incremental Gmail historyId, Calendar syncTokens, and People syncToken.
type GoogleWatermark struct {
	GmailHistoryID     string            `json:"gmail_history_id,omitempty"`
	CalendarSyncTokens map[string]string `json:"calendar_sync_tokens,omitempty"`
	ContactsSyncToken  string            `json:"contacts_sync_token,omitempty"`
	Labels             map[string]string `json:"labels,omitempty"`
}

type googleClient struct {
	gmailBase  string
	calBase    string
	peopleBase string
	tasksBase  string
	sourceUser string
	tokens     *TokenProvider
	httpClient *http.Client
}

// SyncGoogleWorkspace synchronizes Gmail messages/filters/delegates, Calendar events/ACLs,
// People contacts, and Google Tasks into deps and returns updated delta cursors.
func SyncGoogleWorkspace(ctx context.Context, cfg GoogleConfig, deps SyncWriterDeps, prevWM string) (directory.MigrationProgress, string, MigrationReport, error) {
	wm := parseGoogleWatermark(prevWM)
	rep := MigrationReport{Phase: deps.Report.Phase, Provider: directory.MigrationProviderGoogleWorkspace}
	deps.Report = &rep
	if deps.Progress == nil {
		deps.Progress = &directory.MigrationProgress{}
	}
	client := newGoogleClient(cfg)
	if err := syncGoogleWorkloads(ctx, client, &deps, &wm); err != nil {
		rawWM, mErr := marshalGoogleWatermark(wm)
		if mErr == nil {
			return *deps.Progress, rawWM, rep, err
		}
		return *deps.Progress, prevWM, rep, err
	}
	rawWM, err := marshalGoogleWatermark(wm)
	return *deps.Progress, rawWM, rep, err
}

func newGoogleClient(cfg GoogleConfig) *googleClient {
	return &googleClient{
		gmailBase:  fallbackBaseURL(cfg.GmailBaseURL, defaultGmailBaseURL),
		calBase:    fallbackBaseURL(cfg.CalendarBaseURL, defaultGCalBaseURL),
		peopleBase: fallbackBaseURL(cfg.PeopleBaseURL, defaultGooglePeopleBaseURL),
		tasksBase:  fallbackBaseURL(cfg.TasksBaseURL, defaultGoogleTasksBaseURL),
		sourceUser: strings.TrimSpace(cfg.SourceUser),
		tokens:     cfg.TokenSource,
		httpClient: NewMigrationHTTPClient(cfg.VerifyTLS, cfg.AllowInternal, 45*time.Second),
	}
}

func fallbackBaseURL(v, def string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(v), "/")
	if trimmed != "" {
		return trimmed
	}
	return def
}

func parseGoogleWatermark(raw string) GoogleWatermark {
	wm := GoogleWatermark{
		CalendarSyncTokens: map[string]string{},
		Labels:             map[string]string{},
	}
	if strings.TrimSpace(raw) == "" {
		return wm
	}
	if err := json.Unmarshal([]byte(raw), &wm); err != nil {
		return GoogleWatermark{CalendarSyncTokens: map[string]string{}, Labels: map[string]string{}}
	}
	if wm.CalendarSyncTokens == nil {
		wm.CalendarSyncTokens = map[string]string{}
	}
	if wm.Labels == nil {
		wm.Labels = map[string]string{}
	}
	return wm
}

func marshalGoogleWatermark(wm GoogleWatermark) (string, error) {
	b, err := json.Marshal(wm)
	return string(b), err
}

func syncGoogleWorkloads(ctx context.Context, gc *googleClient, deps *SyncWriterDeps, wm *GoogleWatermark) error {
	if err := syncGoogleMailAndPIM(ctx, gc, deps, wm); err != nil {
		return err
	}
	return syncGooglePolicies(ctx, gc, deps)
}

func syncGoogleMailAndPIM(ctx context.Context, gc *googleClient, deps *SyncWriterDeps, wm *GoogleWatermark) error {
	if deps.Scope.Mail {
		if err := gc.syncGmail(ctx, deps, wm); err != nil {
			return err
		}
	}
	if deps.Scope.Calendar || deps.Scope.Permissions {
		if err := gc.syncCalendars(ctx, deps, wm); err != nil {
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

func syncGooglePolicies(ctx context.Context, gc *googleClient, deps *SyncWriterDeps) error {
	if deps.Scope.Rules {
		if err := gc.syncGmailFilters(ctx, deps); err != nil {
			return err
		}
	}
	if deps.Scope.Permissions {
		return gc.syncGmailDelegatesAndSendAs(ctx, deps)
	}
	return nil
}

func (gc *googleClient) getBytes(ctx context.Context, fullURL string) ([]byte, int, error) {
	for attempt := range 3 {
		raw, status, wait, err := gc.doGetAttempt(ctx, fullURL)
		if err == nil && status < 400 {
			return raw, status, nil
		}
		if status == http.StatusGone {
			return nil, status, errDeltaTokenExpired
		}
		if wait <= 0 || attempt == 2 {
			if err != nil {
				return nil, status, err
			}
			return raw, status, fmt.Errorf("google HTTP %d: %s", status, strings.TrimSpace(string(raw)))
		}
		if err := waitContext(ctx, wait); err != nil {
			return nil, status, err
		}
	}
	return nil, 0, errors.New("google request exhausted retries")
}

func (gc *googleClient) doGetAttempt(ctx context.Context, fullURL string) ([]byte, int, time.Duration, error) {
	tok, err := gc.tokens.AccessToken(ctx, gc.sourceUser)
	if err != nil {
		return nil, 0, 0, err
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

func (gc *googleClient) syncGmail(ctx context.Context, deps *SyncWriterDeps, wm *GoogleWatermark) error {
	if err := gc.refreshLabels(ctx, wm); err != nil {
		deps.Report.addWarning(fmt.Sprintf("gmail labels: %v", err))
	}
	if wm.GmailHistoryID != "" {
		done, err := gc.syncGmailHistory(ctx, deps, wm)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		wm.GmailHistoryID = ""
	}
	return gc.syncGmailFull(ctx, deps, wm)
}

func (gc *googleClient) refreshLabels(ctx context.Context, wm *GoogleWatermark) error {
	raw, _, err := gc.getBytes(ctx, gc.gmailBase+"/users/me/labels")
	if err != nil {
		return err
	}
	var res struct {
		Labels []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"labels"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	for _, lbl := range res.Labels {
		if strings.TrimSpace(lbl.ID) != "" {
			wm.Labels[lbl.ID] = strings.TrimSpace(lbl.Name)
		}
	}
	return nil
}

func (gc *googleClient) syncGmailHistory(ctx context.Context, deps *SyncWriterDeps, wm *GoogleWatermark) (bool, error) {
	pageToken := ""
	latestHistory := wm.GmailHistoryID
	for {
		u := gc.gmailBase + "/users/me/history?startHistoryId=" + url.QueryEscape(wm.GmailHistoryID)
		if pageToken != "" {
			u += "&pageToken=" + url.QueryEscape(pageToken)
		}
		raw, status, err := gc.getBytes(ctx, u)
		if err != nil {
			if status == http.StatusNotFound || errors.Is(err, errDeltaTokenExpired) {
				return false, nil
			}
			return false, err
		}
		var page gmailHistoryPage
		if err := json.Unmarshal(raw, &page); err != nil {
			return false, err
		}
		if strings.TrimSpace(page.HistoryID) != "" {
			latestHistory = strings.TrimSpace(page.HistoryID)
		}
		if err := gc.applyGmailHistoryPage(ctx, deps, wm, page); err != nil {
			return false, err
		}
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	wm.GmailHistoryID = latestHistory
	deps.Progress.FoldersDone = deps.Progress.FoldersTotal
	deps.emit()
	return true, nil
}

type gmailHistoryPage struct {
	History       []gmailHistoryRecord `json:"history"`
	HistoryID     string               `json:"historyId"`
	NextPageToken string               `json:"nextPageToken"`
}

type gmailHistoryRecord struct {
	MessagesAdded []struct {
		Message struct {
			ID string `json:"id"`
		} `json:"message"`
	} `json:"messagesAdded"`
	MessagesDeleted []struct {
		Message struct {
			ID string `json:"id"`
		} `json:"message"`
	} `json:"messagesDeleted"`
}

func (gc *googleClient) applyGmailHistoryPage(ctx context.Context, deps *SyncWriterDeps, wm *GoogleWatermark, page gmailHistoryPage) error {
	for _, rec := range page.History {
		for _, added := range rec.MessagesAdded {
			if err := gc.fetchAndWriteGmailMessage(ctx, deps, wm, added.Message.ID); err != nil {
				deps.Report.addWarning(fmt.Sprintf("gmail msg %s: %v", added.Message.ID, err))
			}
		}
		for _, del := range rec.MessagesDeleted {
			if err := deps.deleteMappedItem("mail", del.Message.ID); err != nil {
				deps.Report.addWarning(fmt.Sprintf("gmail delete %s: %v", del.Message.ID, err))
			}
		}
	}
	deps.emit()
	return nil
}

func (gc *googleClient) syncGmailFull(ctx context.Context, deps *SyncWriterDeps, wm *GoogleWatermark) error {
	deps.Progress.CurrentFolder = "Gmail"
	deps.Progress.FoldersTotal++
	pageToken := ""
	for {
		u := gc.gmailBase + "/users/me/messages?includeSpamTrash=true&maxResults=100"
		if pageToken != "" {
			u += "&pageToken=" + url.QueryEscape(pageToken)
		}
		raw, _, err := gc.getBytes(ctx, u)
		if err != nil {
			return err
		}
		var page struct {
			Messages []struct {
				ID string `json:"id"`
			} `json:"messages"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, m := range page.Messages {
			if err := gc.fetchAndWriteGmailMessage(ctx, deps, wm, m.ID); err != nil {
				deps.Report.addWarning(fmt.Sprintf("gmail msg %s: %v", m.ID, err))
			}
		}
		deps.emit()
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	deps.Progress.FoldersDone++
	if hid, pErr := gc.fetchProfileHistoryID(ctx); pErr == nil && hid != "" {
		wm.GmailHistoryID = hid
	}
	deps.emit()
	return nil
}

func (gc *googleClient) fetchProfileHistoryID(ctx context.Context) (string, error) {
	raw, _, err := gc.getBytes(ctx, gc.gmailBase+"/users/me/profile")
	if err != nil {
		return "", err
	}
	var prof struct {
		HistoryID string `json:"historyId"`
	}
	if err := json.Unmarshal(raw, &prof); err != nil {
		return "", err
	}
	return strings.TrimSpace(prof.HistoryID), nil
}

func (gc *googleClient) fetchAndWriteGmailMessage(ctx context.Context, deps *SyncWriterDeps, wm *GoogleWatermark, msgID string) error {
	if strings.TrimSpace(msgID) == "" {
		return nil
	}
	raw, status, err := gc.getBytes(ctx, gc.gmailBase+"/users/me/messages/"+url.PathEscape(msgID)+"?format=raw")
	if err != nil {
		if status == http.StatusNotFound {
			return nil
		}
		return err
	}
	var msg struct {
		ID           string   `json:"id"`
		Raw          string   `json:"raw"`
		LabelIDs     []string `json:"labelIds"`
		InternalDate string   `json:"internalDate"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		return err
	}
	mimeBytes, err := decodeGmailRaw(msg.Raw)
	if err != nil || len(mimeBytes) == 0 {
		return err
	}
	segs, specialUse := resolveGmailFolder(msg.LabelIDs, wm.Labels)
	flags := gmailLabelFlags(msg.LabelIDs)
	ts := parseGmailInternalDate(msg.InternalDate)
	return deps.writeMailItem(msgID, segs, specialUse, mimeBytes, ts, flags)
}

func decodeGmailRaw(raw string) ([]byte, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return nil, errors.New("gmail: empty raw payload")
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.StdEncoding, base64.RawStdEncoding} {
		if out, err := enc.DecodeString(cleaned); err == nil {
			return out, nil
		}
	}
	return nil, errors.New("gmail: invalid base64 raw payload")
}

func parseGmailInternalDate(msStr string) time.Time {
	trimmed := strings.TrimSpace(msStr)
	if trimmed == "" {
		return time.Time{}
	}
	ms, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || ms <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func gmailLabelFlags(labelIDs []string) int64 {
	unread := false
	starred := false
	for _, id := range labelIDs {
		switch strings.ToUpper(strings.TrimSpace(id)) {
		case "UNREAD":
			unread = true
		case "STARRED":
			starred = true
		}
	}
	var flags int64
	if !unread {
		flags |= objectstore.FlagSeen
	}
	if starred {
		flags |= objectstore.FlagFlagged
	}
	return flags
}

func resolveGmailFolder(labelIDs []string, names map[string]string) ([]string, string) {
	if segs, special, ok := matchSpecialGmailLabel(labelIDs); ok {
		return segs, special
	}
	for _, id := range labelIDs {
		upper := strings.ToUpper(strings.TrimSpace(id))
		if isGmailMetaLabel(upper) {
			continue
		}
		if name := strings.TrimSpace(names[id]); name != "" {
			return strings.Split(name, "/"), ""
		}
		return []string{strings.TrimSpace(id)}, ""
	}
	return []string{"Inbox"}, "INBOX"
}

func matchSpecialGmailLabel(labelIDs []string) ([]string, string, bool) {
	set := map[string]bool{}
	for _, id := range labelIDs {
		set[strings.ToUpper(strings.TrimSpace(id))] = true
	}
	switch {
	case set["SENT"]:
		return []string{"Sent Items"}, `\Sent`, true
	case set["DRAFT"]:
		return []string{"Drafts"}, `\Drafts`, true
	case set["TRASH"]:
		return []string{"Deleted Items"}, `\Trash`, true
	case set["SPAM"]:
		return []string{"Junk Email"}, `\Junk`, true
	case set["INBOX"]:
		return []string{"Inbox"}, "INBOX", true
	default:
		return nil, "", false
	}
}

func isGmailMetaLabel(upper string) bool {
	return upper == "" || upper == "UNREAD" || upper == "STARRED" || upper == "IMPORTANT" || strings.HasPrefix(upper, "CATEGORY_")
}

func (gc *googleClient) syncCalendars(ctx context.Context, deps *SyncWriterDeps, wm *GoogleWatermark) error {
	raw, _, err := gc.getBytes(ctx, gc.calBase+"/users/me/calendarList")
	if err != nil {
		return err
	}
	var res struct {
		Items []struct {
			ID      string `json:"id"`
			Summary string `json:"summary"`
			Primary bool   `json:"primary"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	for _, cal := range res.Items {
		calName := strings.TrimSpace(cal.Summary)
		if cal.Primary || calName == "" {
			calName = "Calendar"
		}
		if deps.Scope.Calendar {
			if err := gc.syncOneCalendarEvents(ctx, deps, wm, cal.ID, calName); err != nil {
				deps.Report.addWarning(fmt.Sprintf("gcal %s events: %v", cal.ID, err))
			}
		}
		if deps.Scope.Permissions {
			if err := gc.syncCalendarACL(ctx, deps, cal.ID, calName); err != nil {
				deps.Report.addWarning(fmt.Sprintf("gcal %s acl: %v", cal.ID, err))
			}
		}
	}
	return nil
}

func (gc *googleClient) syncOneCalendarEvents(ctx context.Context, deps *SyncWriterDeps, wm *GoogleWatermark, calID, calName string) error {
	baseURL := gc.calBase + "/calendars/" + url.PathEscape(calID) + "/events?singleEvents=false&maxResults=250"
	syncTok := wm.CalendarSyncTokens[calID]
	err := gc.fetchCalendarEventsLoop(ctx, deps, wm, calID, calName, baseURL, syncTok)
	if errors.Is(err, errDeltaTokenExpired) {
		delete(wm.CalendarSyncTokens, calID)
		return gc.fetchCalendarEventsLoop(ctx, deps, wm, calID, calName, baseURL, "")
	}
	return err
}

func (gc *googleClient) fetchCalendarEventsLoop(ctx context.Context, deps *SyncWriterDeps, wm *GoogleWatermark, calID, calName, baseURL, syncTok string) error {
	pageToken := ""
	nextSyncToken := syncTok
	for {
		u := buildGooglePageURL(baseURL, pageToken, syncTok)
		raw, _, err := gc.getBytes(ctx, u)
		if err != nil {
			return err
		}
		var page struct {
			Items         []json.RawMessage `json:"items"`
			NextPageToken string            `json:"nextPageToken"`
			NextSyncToken string            `json:"nextSyncToken"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, item := range page.Items {
			if wErr := writeGoogleEvent(deps, calName, item); wErr != nil {
				deps.Report.addWarning(fmt.Sprintf("gcal %s event: %v", calID, wErr))
			}
		}
		if strings.TrimSpace(page.NextSyncToken) != "" {
			nextSyncToken = strings.TrimSpace(page.NextSyncToken)
		}
		deps.emit()
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	if nextSyncToken != "" {
		wm.CalendarSyncTokens[calID] = nextSyncToken
	}
	return nil
}

func buildGooglePageURL(base, pageToken, syncTok string) string {
	u := base
	if syncTok != "" {
		u += "&syncToken=" + url.QueryEscape(syncTok)
	}
	if pageToken != "" {
		u += "&pageToken=" + url.QueryEscape(pageToken)
	}
	return u
}

func writeGoogleEvent(deps *SyncWriterDeps, calName string, raw json.RawMessage) error {
	var ev struct {
		ID          string   `json:"id"`
		ICalUID     string   `json:"iCalUID"`
		Status      string   `json:"status"`
		Summary     string   `json:"summary"`
		Description string   `json:"description"`
		Location    string   `json:"location"`
		Recurrence  []string `json:"recurrence"`
		Organizer   struct {
			Email string `json:"email"`
		} `json:"organizer"`
		Attendees []struct {
			Email string `json:"email"`
		} `json:"attendees"`
		Start gcalDateTime `json:"start"`
		End   gcalDateTime `json:"end"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil || ev.ID == "" {
		return nil
	}
	if strings.EqualFold(ev.Status, "cancelled") {
		return deps.deleteMappedItem("event", ev.ID)
	}
	start, allDay := parseGCalDateTime(ev.Start)
	end := parseGCalEndTime(ev.End, allDay)
	rrule := extractFirstRRule(ev.Recurrence)
	attendees := make([]string, 0, len(ev.Attendees))
	for _, a := range ev.Attendees {
		if addr := strings.TrimSpace(a.Email); addr != "" {
			attendees = append(attendees, addr)
		}
	}
	return deps.writeCalendarEvent(SourceEvent{
		SourceID:       ev.ID,
		ICalUID:        ev.ICalUID,
		Subject:        ev.Summary,
		Body:           ev.Description,
		Location:       ev.Location,
		Start:          start,
		End:            end,
		AllDay:         allDay,
		Organizer:      ev.Organizer.Email,
		Attendees:      attendees,
		RecurrenceRule: rrule,
		FolderName:     calName,
	})
}

type gcalDateTime struct {
	Date     string `json:"date"`
	DateTime string `json:"dateTime"`
}

func parseGCalEndTime(dt gcalDateTime, allDay bool) time.Time {
	if allDay && strings.TrimSpace(dt.Date) != "" {
		return parseISO8601OrZero(dt.Date)
	}
	return parseISO8601OrZero(dt.DateTime)
}

func parseGCalDateTime(dt gcalDateTime) (time.Time, bool) {
	if strings.TrimSpace(dt.Date) != "" {
		if t, ok := parseISO8601Time(dt.Date); ok {
			return t, true
		}
	}
	return parseISO8601OrZero(dt.DateTime), false
}

func extractFirstRRule(rules []string) string {
	for _, r := range rules {
		trimmed := strings.TrimSpace(r)
		if strings.HasPrefix(strings.ToUpper(trimmed), "RRULE:") {
			return strings.TrimPrefix(strings.TrimPrefix(trimmed, "RRULE:"), "rrule:")
		}
	}
	return ""
}

func (gc *googleClient) syncCalendarACL(ctx context.Context, deps *SyncWriterDeps, calID, calName string) error {
	raw, _, err := gc.getBytes(ctx, gc.calBase+"/calendars/"+url.PathEscape(calID)+"/acl")
	if err != nil {
		return err
	}
	var res struct {
		Items []struct {
			Role  string `json:"role"`
			Scope struct {
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"scope"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	var perms []SourcePermission
	for _, item := range res.Items {
		grantee := resolveGCalACLGrantee(item.Scope.Type, item.Scope.Value)
		if grantee == "" {
			continue
		}
		perms = append(perms, SourcePermission{
			FolderPath: []string{calName},
			Grantee:    grantee,
			Role:       item.Role,
		})
	}
	return deps.applyPermissions(perms, nil)
}

func resolveGCalACLGrantee(scopeType, value string) string {
	switch strings.ToLower(strings.TrimSpace(scopeType)) {
	case "default":
		return "anonymous"
	case "user":
		return strings.TrimSpace(value)
	default:
		return ""
	}
}

func (gc *googleClient) syncContacts(ctx context.Context, deps *SyncWriterDeps, wm *GoogleWatermark) error {
	err := gc.syncContactsLoop(ctx, deps, wm)
	if errors.Is(err, errDeltaTokenExpired) {
		wm.ContactsSyncToken = ""
		return gc.syncContactsLoop(ctx, deps, wm)
	}
	return err
}

func (gc *googleClient) syncContactsLoop(ctx context.Context, deps *SyncWriterDeps, wm *GoogleWatermark) error {
	base := gc.peopleBase + "/people/me/connections?personFields=names,emailAddresses,phoneNumbers,addresses,organizations,biographies,nicknames&requestSyncToken=true&pageSize=200"
	pageToken := ""
	nextSyncToken := wm.ContactsSyncToken
	for {
		u := buildGooglePageURL(base, pageToken, wm.ContactsSyncToken)
		raw, _, err := gc.getBytes(ctx, u)
		if err != nil {
			return err
		}
		var page struct {
			Connections   []json.RawMessage `json:"connections"`
			NextPageToken string            `json:"nextPageToken"`
			NextSyncToken string            `json:"nextSyncToken"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, conn := range page.Connections {
			if wErr := writeGooglePerson(deps, conn); wErr != nil {
				deps.Report.addWarning(fmt.Sprintf("google contact: %v", wErr))
			}
		}
		if strings.TrimSpace(page.NextSyncToken) != "" {
			nextSyncToken = strings.TrimSpace(page.NextSyncToken)
		}
		deps.emit()
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	if nextSyncToken != "" {
		wm.ContactsSyncToken = nextSyncToken
	}
	return nil
}

type googlePersonPayload struct {
	ResourceName string `json:"resourceName"`
	Metadata     struct {
		Deleted bool `json:"deleted"`
	} `json:"metadata"`
	Names []struct {
		DisplayName string `json:"displayName"`
		GivenName   string `json:"givenName"`
		FamilyName  string `json:"familyName"`
		MiddleName  string `json:"middleName"`
	} `json:"names"`
	Nicknames []struct {
		Value string `json:"value"`
	} `json:"nicknames"`
	EmailAddresses []struct {
		Value string `json:"value"`
	} `json:"emailAddresses"`
	PhoneNumbers []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"phoneNumbers"`
	Addresses []struct {
		StreetAddress string `json:"streetAddress"`
		City          string `json:"city"`
		Region        string `json:"region"`
		PostalCode    string `json:"postalCode"`
		Country       string `json:"country"`
	} `json:"addresses"`
	Organizations []struct {
		Name       string `json:"name"`
		Department string `json:"department"`
		Title      string `json:"title"`
	} `json:"organizations"`
	Biographies []struct {
		Value string `json:"value"`
	} `json:"biographies"`
}

func writeGooglePerson(deps *SyncWriterDeps, raw json.RawMessage) error {
	var p googlePersonPayload
	if err := json.Unmarshal(raw, &p); err != nil || p.ResourceName == "" {
		return nil
	}
	if p.Metadata.Deleted {
		return deps.deleteMappedItem("contact", p.ResourceName)
	}
	sc := buildGoogleSourceContact(p)
	return deps.writeContact(sc)
}

func buildGoogleSourceContact(p googlePersonPayload) SourceContact {
	sc := SourceContact{SourceID: p.ResourceName}
	if len(p.Names) > 0 {
		sc.DisplayName = p.Names[0].DisplayName
		sc.GivenName = p.Names[0].GivenName
		sc.Surname = p.Names[0].FamilyName
		sc.MiddleName = p.Names[0].MiddleName
	}
	if len(p.Nicknames) > 0 {
		sc.Nickname = p.Nicknames[0].Value
	}
	for _, em := range p.EmailAddresses {
		if addr := strings.TrimSpace(em.Value); addr != "" {
			sc.Emails = append(sc.Emails, addr)
		}
	}
	assignGooglePhones(&sc, p.PhoneNumbers)
	if len(p.Organizations) > 0 {
		sc.Company = p.Organizations[0].Name
		sc.Department = p.Organizations[0].Department
		sc.Title = p.Organizations[0].Title
	}
	if len(p.Addresses) > 0 {
		sc.Street = p.Addresses[0].StreetAddress
		sc.City = p.Addresses[0].City
		sc.State = p.Addresses[0].Region
		sc.PostalCode = p.Addresses[0].PostalCode
		sc.Country = p.Addresses[0].Country
	}
	if len(p.Biographies) > 0 {
		sc.Notes = p.Biographies[0].Value
	}
	return sc
}

func assignGooglePhones(sc *SourceContact, phones []struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}) {
	for _, ph := range phones {
		val := strings.TrimSpace(ph.Value)
		if val == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(ph.Type)) {
		case "mobile", "cell":
			if sc.MobilePhone == "" {
				sc.MobilePhone = val
			}
		case "home":
			sc.HomePhones = append(sc.HomePhones, val)
		default:
			sc.WorkPhones = append(sc.WorkPhones, val)
		}
	}
}

func (gc *googleClient) syncTasks(ctx context.Context, deps *SyncWriterDeps) error {
	raw, _, err := gc.getBytes(ctx, gc.tasksBase+"/users/@me/lists")
	if err != nil {
		return err
	}
	var res struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	for _, lst := range res.Items {
		tRaw, _, tErr := gc.getBytes(ctx, gc.tasksBase+"/lists/"+url.PathEscape(lst.ID)+"/tasks?showCompleted=true&showHidden=true")
		if tErr != nil {
			deps.Report.addWarning(fmt.Sprintf("gtasks list %s: %v", lst.ID, tErr))
			continue
		}
		if err := importGoogleTaskList(deps, tRaw); err != nil {
			deps.Report.addWarning(fmt.Sprintf("gtasks %s: %v", lst.ID, err))
		}
	}
	return nil
}

func importGoogleTaskList(deps *SyncWriterDeps, raw []byte) error {
	var res struct {
		Items []struct {
			ID        string `json:"id"`
			Title     string `json:"title"`
			Notes     string `json:"notes"`
			Status    string `json:"status"`
			Due       string `json:"due"`
			Completed string `json:"completed"`
			Deleted   bool   `json:"deleted"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	for _, it := range res.Items {
		if it.Deleted {
			if dErr := deps.deleteMappedItem("task", it.ID); dErr != nil {
				deps.Report.addWarning(fmt.Sprintf("gtask delete %s: %v", it.ID, dErr))
			}
			continue
		}
		complete := strings.EqualFold(it.Status, "completed")
		status := 0
		if complete {
			status = 2
		}
		due := parseISO8601OrZero(it.Due)
		compAt := parseISO8601OrZero(it.Completed)
		tk := oxtask.Task{
			Subject:         it.Title,
			Body:            it.Notes,
			Due:             due,
			Complete:        complete,
			DateCompleted:   compAt,
			Status:          status,
			PercentComplete: boolPercent(complete),
			Importance:      1,
			Sensitivity:     0,
			AcceptanceState: -1,
		}
		if err := deps.writeTask(it.ID, tk); err != nil {
			deps.Report.addWarning(fmt.Sprintf("gtask %s: %v", it.ID, err))
		}
	}
	return nil
}

func boolPercent(done bool) float64 {
	if done {
		return 1.0
	}
	return 0.0
}

func (gc *googleClient) syncGmailFilters(ctx context.Context, deps *SyncWriterDeps) error {
	raw, _, err := gc.getBytes(ctx, gc.gmailBase+"/users/me/settings/filters")
	if err != nil {
		return err
	}
	var res struct {
		Filter []struct {
			ID       string `json:"id"`
			Criteria struct {
				From          string `json:"from"`
				To            string `json:"to"`
				Subject       string `json:"subject"`
				Query         string `json:"query"`
				HasAttachment bool   `json:"hasAttachment"`
			} `json:"criteria"`
			Action struct {
				AddLabelIDs    []string `json:"addLabelIds"`
				RemoveLabelIDs []string `json:"removeLabelIds"`
				Forward        string   `json:"forward"`
			} `json:"action"`
		} `json:"filter"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	rules := make([]SourceRule, 0, len(res.Filter))
	for _, f := range res.Filter {
		sr := SourceRule{
			Name:          buildGmailFilterName(f.ID, f.Criteria.From, f.Criteria.Subject),
			Enabled:       true,
			HasAttachment: f.Criteria.HasAttachment,
		}
		if f.Criteria.From != "" {
			sr.FromContains = []string{f.Criteria.From}
		}
		if f.Criteria.To != "" {
			sr.ToContains = []string{f.Criteria.To}
		}
		if f.Criteria.Subject != "" {
			sr.SubjectContains = []string{f.Criteria.Subject}
		}
		if f.Criteria.Query != "" {
			sr.BodyContains = []string{f.Criteria.Query}
		}
		if f.Action.Forward != "" {
			sr.ForwardTo = []string{f.Action.Forward}
		}
		applyGmailFilterActionLabels(&sr, f.Action.RemoveLabelIDs, f.Action.AddLabelIDs)
		rules = append(rules, sr)
	}
	return deps.applyRules(rules)
}

func buildGmailFilterName(id, from, subj string) string {
	if strings.TrimSpace(subj) != "" {
		return "Gmail: " + strings.TrimSpace(subj)
	}
	if strings.TrimSpace(from) != "" {
		return "Gmail: from " + strings.TrimSpace(from)
	}
	return "Gmail filter " + strings.TrimSpace(id)
}

func applyGmailFilterActionLabels(sr *SourceRule, removeLabels, addLabels []string) {
	for _, lbl := range removeLabels {
		if strings.EqualFold(lbl, "UNREAD") {
			sr.MarkRead = true
		}
	}
	for _, lbl := range addLabels {
		if strings.EqualFold(lbl, "TRASH") {
			sr.Delete = true
		} else if !isGmailMetaLabel(strings.ToUpper(lbl)) && lbl != "INBOX" {
			sr.MoveToFolderPath = []string{lbl}
		}
	}
}

func (gc *googleClient) syncGmailDelegatesAndSendAs(ctx context.Context, deps *SyncWriterDeps) error {
	var out []SourceDelegate
	if dRaw, _, err := gc.getBytes(ctx, gc.gmailBase+"/users/me/settings/delegates"); err == nil {
		var dres struct {
			Delegates []struct {
				DelegateEmail string `json:"delegateEmail"`
			} `json:"delegates"`
		}
		if jErr := json.Unmarshal(dRaw, &dres); jErr == nil {
			for _, d := range dres.Delegates {
				if addr := strings.TrimSpace(d.DelegateEmail); addr != "" {
					out = append(out, SourceDelegate{Email: addr, ReceiveAs: true, FolderRole: "editor"})
				}
			}
		}
	}
	if sRaw, _, err := gc.getBytes(ctx, gc.gmailBase+"/users/me/settings/sendAs"); err == nil {
		var sres struct {
			SendAs []struct {
				SendAsEmail string `json:"sendAsEmail"`
				IsPrimary   bool   `json:"isPrimary"`
			} `json:"sendAs"`
		}
		if jErr := json.Unmarshal(sRaw, &sres); jErr == nil {
			for _, s := range sres.SendAs {
				if addr := strings.TrimSpace(s.SendAsEmail); addr != "" && !s.IsPrimary {
					out = append(out, SourceDelegate{Email: addr, SendAs: true})
				}
			}
		}
	}
	return deps.applyPermissions(nil, out)
}
