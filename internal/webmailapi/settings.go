package webmailapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
	"hermex/internal/oxcical"
	"hermex/internal/sendas"
)

// sharedSettings reads the shared webmail settings blob (PrWebmailSettings) as a
// generic object so webmail can update only the keys it owns without dropping
// fields the server-rendered webmail manages (composeFormat, density, ...). Both
// clients share categories and signatures this way, the user's real settings,
// not a per-client fork.
// It reports ok=false when the stored blob could not be read or parsed, which is
// NOT the same as a mailbox that has none. Both used to answer with an empty
// map, and a write then put that empty map back, so one unreadable read cost the
// user every favourite, category, signature and display setting they had, and
// the write reported success.
func sharedSettings(st *objectstore.Store) (m map[string]json.RawMessage, ok bool) {
	m = map[string]json.RawMessage{}
	props, err := st.GetStoreProperties(mapi.PrWebmailSettings)
	if err != nil {
		st.LogSwallowedError("settings.read", err)
		return nil, false
	}
	v, has := props.Get(mapi.PrWebmailSettings)
	if !has {
		return m, true // a mailbox that has never stored settings
	}
	str, isStr := v.(string)
	if !isStr {
		st.LogSwallowedError("settings.read", fmt.Errorf("stored settings are %T, not a string", v))
		return nil, false
	}
	if str == "" {
		return m, true
	}
	if err := json.Unmarshal([]byte(str), &m); err != nil {
		st.LogSwallowedError("settings.parse", err)
		return nil, false
	}
	return m, true
}

// settingsForWrite loads the blob for a read-modify-write. It refuses when the
// stored blob is unreadable, because writing back what was assembled from
// nothing replaces the user's settings with only the key being set.
func settingsForWrite(st *objectstore.Store) (map[string]json.RawMessage, bool) {
	return sharedSettings(st)
}

func saveSharedSettings(st *objectstore.Store, m map[string]json.RawMessage) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	var props mapi.PropertyValues
	props.Set(mapi.PrWebmailSettings, string(b))
	return st.SetStoreProperties(props)
}

// lockSettings acquires the per-mailbox settings lock and returns its unlock. The
// lock spans the read-modify-write in withSettings, so concurrent PUTs to one
// mailbox's settings blob are serialized rather than racing on a shared read.
func (s *Server) lockSettings(mailbox string) func() {
	mu, _ := s.settingsLocks.LoadOrStore(mailbox, &sync.Mutex{})
	m := mu.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}

// settingsFailure is what a withSettings callback returns to answer with an error
// status instead of its result; nothing is saved. err, when set, is logged under
// event, and only the generic msg reaches the client.
type settingsFailure struct {
	status int
	msg    string
	event  string
	err    error
}

// settingsUnreadable answers a callback whose stored value does not decode: what
// is stored is unknown, so a writer must not replace it with a list built from
// nothing.
func settingsUnreadable(err error) settingsFailure {
	return settingsFailure{status: http.StatusInternalServerError, msg: "settings unavailable", event: "settings.read", err: err}
}

// settingsUnsaved answers a callback whose new value could not be encoded.
func settingsUnsaved(err error) settingsFailure {
	return settingsFailure{status: http.StatusInternalServerError, msg: "could not save settings", event: "settings.write", err: err}
}

// decodeSetting decodes the value stored under key into v. A key never stored
// leaves v as it is; a stored value that does not decode is an error, so the
// caller decides whether a default may stand in for it.
func decodeSetting(m map[string]json.RawMessage, key string, v any) error {
	raw, ok := m[key]
	if !ok {
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("stored %s: %w", key, err)
	}
	return nil
}

// readSetting is decodeSetting for a value that is only shown: an undecodable
// one is recorded and v keeps its default, since the next save replaces the
// whole value anyway.
func readSetting(m map[string]json.RawMessage, key string, v any) {
	if err := decodeSetting(m, key, v); err != nil {
		logError("settings-decode", err, logging.Fields{"key": key})
	}
}

// putSetting stores v under key.
func putSetting(m map[string]json.RawMessage, key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode %s: %w", key, err)
	}
	m[key] = raw
	return nil
}

// withSettings opens the caller's store and runs fn against its shared settings
// map, persisting it when fn returns true.
func (s *Server) withSettings(w http.ResponseWriter, r *http.Request, fn func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool)) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	st, err := objectstore.OpenExisting(c.Mailbox)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "mailbox unavailable"})
		return
	}
	defer closeStore(st)
	// Serialize the whole read-modify-write per mailbox, so a concurrent PUT on a
	// different settings key cannot read the same starting blob and overwrite this
	// change (or have this one overwrite it).
	unlock := s.lockSettings(c.Mailbox)
	defer unlock()
	m, loaded := sharedSettings(st)
	if !loaded {
		// Reading failed, so what is stored is unknown. Handing an empty map to a
		// handler that saves would write the user's settings away.
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "settings unavailable"})
		return
	}
	resp, save := fn(st, m)
	if f, failed := resp.(settingsFailure); failed {
		if f.err != nil {
			st.LogSwallowedError(f.event, f.err)
		}
		writeJSON(w, f.status, map[string]string{"error": f.msg})
		return
	}
	if save {
		if err := saveSharedSettings(st, m); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save settings"})
			return
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---- Preferences (a UI-toggle map kept under webmail's own key) ----

func (s *Server) handleGetPreferences(w http.ResponseWriter, r *http.Request) {
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		prefs := map[string]bool{}
		readSetting(m, "webmailPreferences", &prefs)
		return map[string]any{"preferences": prefs}, false
	})
}

func (s *Server) handlePutPreferences(w http.ResponseWriter, r *http.Request) {
	var prefs map[string]bool
	if err := json.NewDecoder(r.Body).Decode(&prefs); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		if err := putSetting(m, "webmailPreferences", prefs); err != nil {
			return settingsUnsaved(err), false
		}
		return map[string]any{"preferences": prefs}, true
	})
}

// ---- Calendar settings (per-user, shared webmail settings blob) ----

// appearanceSettingsJSON is the persisted display/appearance settings: theme,
// language, date/time format, name display order, and the unread/widget-panel
// toggles. Zero values normalize to the Exchange defaults (system theme,
// browser language, ISO dates, 24h, first-then-last name).
type appearanceSettingsJSON struct {
	Theme             string `json:"theme"`       // "light" | "dark" | "system"
	Language          string `json:"language"`    // "en" | "tr" | "system"
	DateFormat        string `json:"dateFormat"`  // "iso" | "dmy" | "mdy"
	TimeFormat        string `json:"timeFormat"`  // "12" | "24"
	NameDisplay       string `json:"nameDisplay"` // "firstlast" | "lastfirst"
	ShowUnreadCounter bool   `json:"showUnreadCounter"`
	UnreadBorder      bool   `json:"unreadBorder"`
	HideWidgetPanel   bool   `json:"hideWidgetPanel"`
	StartupFolder     string `json:"startupFolder"` // "" or a known folder slug like "inbox"/"today"/"calendar"
	AutoCc            string `json:"autoCc"`        // comma-separated addresses auto-added to Cc on every send
	ShortcutMode      string `json:"shortcutMode"`  // "off" | "basic" | "extended" keyboard-shortcut level
	IconSet           string `json:"iconSet"`       // "breeze" | "classic" icon style
	ShowItemData      bool   `json:"showItemData"`  // developer tool: show the raw item-data button on a message
	FilePreview       bool   `json:"filePreview"`   // inline attachment preview (PDF + images) on a message
	PdfZoom           string `json:"pdfZoom"`       // "auto" | "page-actual" | "page-width" inline-PDF zoom
	InboxNavMode      string `json:"inboxNavMode"`  // "pagination" | "infinite" message-list navigation
	InboxPageSize     int    `json:"inboxPageSize"` // rows per page/block (10..200)
	SmartDarkMail     *bool  `json:"smartDarkMail"` // intelligent dark-mode HTML email color adaptation (default true)

	MailListColumns *mailListColumnsJSON `json:"mailListColumns"` // per-user message-list column visibility
}

// inboxPageSize bounds match the reference SettingsInboxNavigationWidget
// (10..200 rows per page/block); the default window is 50.
const (
	minInboxPageSize     = 10
	maxInboxPageSize     = 200
	defaultInboxPageSize = 50
)

// mailListColumnsJSON is the message-list column visibility (reference
// MailGridColumnModel): the sender/subject/date columns are always shown, so
// only the optional columns are toggleable. A nil struct means "all defaults".
type mailListColumnsJSON struct {
	Preview    bool `json:"preview"`    // subject-line snippet (", preview text")
	Attachment bool `json:"attachment"` // paperclip icon when the message has attachments
	Importance bool `json:"importance"` // high/low importance marker
	Categories bool `json:"categories"` // category/label badges
	Size       bool `json:"size"`       // message size column
	Flag       bool `json:"flag"`       // follow-up flag marker
}

// defaultMailListColumns is the initial column visibility: the reference shows
// From/Subject/Received always, an attachment + importance icon, and category
// badges; size and the follow-up flag stay hidden until the user opts in.
func defaultMailListColumns() mailListColumnsJSON {
	return mailListColumnsJSON{Preview: true, Attachment: true, Importance: true, Categories: true, Size: false, Flag: false}
}

// readAppearanceSettings loads the display settings from the shared blob,
// defaulting to system theme, browser language, ISO date, 24h time, and a
// first-then-last name order when none are stored.
func readAppearanceSettings(m map[string]json.RawMessage) appearanceSettingsJSON {
	a := appearanceSettingsJSON{Theme: "system", Language: "system", DateFormat: "iso", TimeFormat: "24", NameDisplay: "firstlast", ShortcutMode: "extended", IconSet: "breeze", FilePreview: true, PdfZoom: "page-width", InboxNavMode: "pagination", InboxPageSize: defaultInboxPageSize}
	readSetting(m, "webmailAppearanceSettings", &a)
	return clampAppearance(a)
}

// clampAppearance narrows every appearance field to a value the SPA renders, so
// a stored blob and a fresh PUT are narrowed the same way.
func clampAppearance(a appearanceSettingsJSON) appearanceSettingsJSON {
	// Every stored value is client-supplied, so each is narrowed back to the set
	// the SPA renders; anything else takes the default rather than reaching the UI.
	a.Theme = oneOf(a.Theme, "system", "light", "dark", "system")
	a.Language = oneOf(a.Language, "system", "en", "tr", "system")
	a.DateFormat = oneOf(a.DateFormat, "iso", "iso", "dmy", "mdy")
	a.TimeFormat = oneOf(a.TimeFormat, "24", "12", "24")
	a.NameDisplay = oneOf(a.NameDisplay, "firstlast", "firstlast", "lastfirst")
	a.ShortcutMode = oneOf(a.ShortcutMode, "extended", "off", "basic", "extended")
	a.IconSet = oneOf(a.IconSet, "breeze", "breeze", "classic")
	a.PdfZoom = oneOf(a.PdfZoom, "page-width", "auto", "page-actual", "page-width")
	a.InboxNavMode = oneOf(a.InboxNavMode, "pagination", "infinite", "pagination")
	a.InboxPageSize = clampInboxPageSize(a.InboxPageSize)
	// A never-configured message-list gets the default column set; once stored,
	// the persisted per-column booleans are honored verbatim.
	if a.MailListColumns == nil {
		d := defaultMailListColumns()
		a.MailListColumns = &d
	}
	if a.SmartDarkMail == nil {
		on := true
		a.SmartDarkMail = &on
	}
	return a
}

// oneOf narrows a stored string to the values the SPA renders, falling back
// when it carries anything else.
func oneOf(v, fallback string, allowed ...string) string {
	if slices.Contains(allowed, v) {
		return v
	}
	return fallback
}

// clampInboxPageSize takes the default for a never-configured (zero) page size
// and otherwise clamps to the reference row-count bounds.
func clampInboxPageSize(n int) int {
	if n == 0 {
		return defaultInboxPageSize
	}
	return min(max(n, minInboxPageSize), maxInboxPageSize)
}

// appearanceResponseJSON is the appearance settings plus the operator's inline
// preview cap. The cap is NOT a user setting and is never read back from a PUT: it
// rides here because this is where the client already learns whether to preview at
// all, so it costs no extra request when a message opens.
type appearanceResponseJSON struct {
	appearanceSettingsJSON
	PreviewMaxBytes int64 `json:"previewMaxBytes"`
}

// handleGetAppearanceSettings returns the user's display/appearance settings.
func (s *Server) handleGetAppearanceSettings(w http.ResponseWriter, r *http.Request) {
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		return appearanceResponseJSON{
			appearanceSettingsJSON: readAppearanceSettings(m),
			PreviewMaxBytes:        maxPreviewBytes(),
		}, false
	})
}

// handlePutAppearanceSettings persists the display/appearance settings, clamping
// each enum to its valid value.
func (s *Server) handlePutAppearanceSettings(w http.ResponseWriter, r *http.Request) {
	var in appearanceSettingsJSON
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		// Carry the stored defaults, then overlay the input and re-clamp each enum
		// so a bad value still stores a valid one.
		a := readAppearanceSettings(m)
		a.Theme = in.Theme
		a.Language = in.Language
		a.DateFormat = in.DateFormat
		a.TimeFormat = in.TimeFormat
		a.NameDisplay = in.NameDisplay
		a.ShowUnreadCounter = in.ShowUnreadCounter
		a.UnreadBorder = in.UnreadBorder
		a.HideWidgetPanel = in.HideWidgetPanel
		a.StartupFolder = in.StartupFolder
		a.AutoCc = in.AutoCc
		a.ShortcutMode = in.ShortcutMode
		a.IconSet = in.IconSet
		a.ShowItemData = in.ShowItemData
		a.FilePreview = in.FilePreview
		a.PdfZoom = in.PdfZoom
		a.InboxNavMode = in.InboxNavMode
		a.InboxPageSize = in.InboxPageSize
		// The message-list columns are stored as sent (each a plain bool); a nil
		// input keeps the stored/default set rather than clearing every column.
		if in.MailListColumns != nil {
			a.MailListColumns = in.MailListColumns
		}
		if in.SmartDarkMail != nil {
			v := *in.SmartDarkMail
			a.SmartDarkMail = &v
		}
		clamped := clampAppearance(a)
		if err := putSetting(m, "webmailAppearanceSettings", clamped); err != nil {
			return settingsUnsaved(err), false
		}
		// The stored blob holds the user's settings only; the operator's preview cap
		// rides back on the response so a save does not leave the client without it.
		return appearanceResponseJSON{appearanceSettingsJSON: clamped, PreviewMaxBytes: maxPreviewBytes()}, true
	})
}

// setOnboardedFlag records that the caller finished first-run onboarding. It
// leaves the blob alone when it could not be read, because writing back what was
// assembled from an unreadable one replaces the user's settings.
func (s *Server) setOnboardedFlag(mailbox string, done bool) error {
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		return err
	}
	defer closeStore(st)
	// The same per-mailbox lock as withSettings, so a concurrent settings PUT
	// cannot read the blob before this write and then save over it.
	unlock := s.lockSettings(mailbox)
	defer unlock()
	m, loaded := settingsForWrite(st)
	if !loaded {
		return errors.New("webmail settings could not be read")
	}
	m["onboarded"] = json.RawMessage(strconv.FormatBool(done))
	return saveSharedSettings(st, m)
}

// handleResetSettings drops every webmail-owned settings key (appearance,
// calendar, preferences) from the shared blob, leaving keys the server-rendered
// webmail owns untouched. The next GET repopulates from defaults.
func (s *Server) handleResetSettings(w http.ResponseWriter, r *http.Request) {
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		for k := range m {
			if strings.HasPrefix(k, "webmail") {
				delete(m, k)
			}
		}
		return map[string]bool{"ok": true}, true
	})
}

// calendarSettingsJSON is the persisted calendar display settings. FirstDayOfWeek
// is the week-start day (0=Sun..6=Sat); Resolution is the time-grid slot minutes
// (5/10/15/30/60); WorkDayStart/End are the working-hours bounds (hour 0-23);
// ShowNonWorkingHours controls whether the time grid renders hours outside the
// working window or hides them. Zero values normalize to the Exchange defaults
// (Monday, 30min, 09:00-18:00, show all hours) so a fresh account lands on a sane grid.
type calendarSettingsJSON struct {
	FirstDayOfWeek      int   `json:"firstDayOfWeek"`
	Resolution          int   `json:"resolution"`
	WorkDayStart        int   `json:"workDayStart"`
	WorkDayEnd          int   `json:"workDayEnd"`
	ShowNonWorkingHours bool  `json:"showNonWorkingHours"`
	WorkDays            []int `json:"workDays"`        // 0=Sun..6=Sat that are working days (default Mon-Fri [1,2,3,4,5])
	DefaultDuration     int   `json:"defaultDuration"` // default appointment length in minutes (default 30)
	DefaultReminder     int   `json:"defaultReminder"` // default reminder minutes before start (default 15; 0 = none)
}

// readCalendarSettings loads the calendar display settings from the shared blob,
// defaulting to Monday-first, 30-minute resolution, and 09:00-18:00 working hours
// (showing all hours) when none are stored yet.
func readCalendarSettings(m map[string]json.RawMessage) calendarSettingsJSON {
	cs := calendarSettingsJSON{FirstDayOfWeek: 1, Resolution: 30, WorkDayStart: 9, WorkDayEnd: 18, ShowNonWorkingHours: true, WorkDays: []int{1, 2, 3, 4, 5}, DefaultDuration: 30, DefaultReminder: 15}
	readSetting(m, "webmailCalendarSettings", &cs)
	clampCalendarSettings(&cs)
	return cs
}

// clampCalendarSettings returns every field to its valid range, so a stored blob
// and a fresh PUT are narrowed the same way.
func clampCalendarSettings(cs *calendarSettingsJSON) {
	cs.FirstDayOfWeek = inRange(cs.FirstDayOfWeek, 0, 6, 1)
	cs.WorkDayStart = inRange(cs.WorkDayStart, 0, 23, 9)
	cs.WorkDayEnd = inRange(cs.WorkDayEnd, 0, 23, 18)
	if len(cs.WorkDays) == 0 {
		cs.WorkDays = []int{1, 2, 3, 4, 5}
	}
	if cs.DefaultDuration <= 0 {
		cs.DefaultDuration = 30
	}
	if cs.DefaultReminder < 0 {
		cs.DefaultReminder = 15
	}
	if !validResolution(cs.Resolution) {
		cs.Resolution = 30
	}
}

// inRange takes the default for a value outside [lo,hi]. A stored value is
// client-supplied, so it is replaced rather than clamped to an edge the user
// never chose.
func inRange(v, lo, hi, fallback int) int {
	if v < lo || v > hi {
		return fallback
	}
	return v
}

// validResolution reports whether n is one of the supported time-slot resolutions.
func validResolution(n int) bool {
	switch n {
	case 5, 10, 15, 30, 60:
		return true
	}
	return false
}

// handleGetCalendarSettings returns the user's calendar display settings so the
// SPA can render the month/week grids starting on the configured week-start day
// and at the configured time-slot resolution, shading or hiding non-working hours.
func (s *Server) handleGetCalendarSettings(w http.ResponseWriter, r *http.Request) {
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		cs := readCalendarSettings(m)
		hydrateCalendarSettingsFromFAI(st, &cs)
		return cs, false
	})
}

func hydrateCalendarSettingsFromFAI(st *objectstore.Store, cs *calendarSettingsJSON) {
	wh, found, err := st.GetWorkHours()
	if err != nil || !found {
		return
	}
	cs.WorkDayStart = inRange(wh.StartMinute/60, 0, 23, cs.WorkDayStart)
	cs.WorkDayEnd = inRange(wh.EndMinute/60, 0, 23, cs.WorkDayEnd)
	if len(wh.WorkDays) > 0 {
		days := make([]int, 0, len(wh.WorkDays))
		for i := range wh.WorkDays {
			days = append(days, int(wh.WorkDays[i]))
		}
		cs.WorkDays = days
	}
}

// handlePutCalendarSettings persists the user's calendar display settings in the
// shared webmail settings blob and mirrors working hours to IPM.Configuration.WorkHours.
func (s *Server) handlePutCalendarSettings(w http.ResponseWriter, r *http.Request) {
	var in calendarSettingsJSON
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	clampCalendarSettings(&in)
	callerEmail := ""
	if claims, ok := s.session(r); ok {
		callerEmail = claims.Email
	}
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		if err := putSetting(m, "webmailCalendarSettings", in); err != nil {
			return settingsUnsaved(err), false
		}
		syncWorkHoursFAI(st, s.accounts, callerEmail, in)
		return in, true
	})
}

func syncWorkHoursFAI(st *objectstore.Store, accounts directory.Accounts, userEmail string, in calendarSettingsJSON) {
	if in.WorkDayEnd <= in.WorkDayStart {
		return
	}
	wh, found, err := st.GetWorkHours()
	if err != nil || !found {
		wh = oxcfg.DefaultWorkHours()
	}
	wh.StartMinute = in.WorkDayStart * 60
	wh.EndMinute = in.WorkDayEnd * 60
	wh.WorkDays = intsToWeekdays(in.WorkDays)
	loc := directory.UserZone(accounts, userEmail)
	if loc == nil {
		loc = time.UTC
	}
	tzLabel := loc.String()
	if win, ok := oxcical.WindowsZoneFor(loc.String()); ok {
		tzLabel = win
	}
	wh.TimeZone = oxcfg.BuildWorkHoursTimeZone(loc, tzLabel, time.Now().Year())
	if sErr := st.SetWorkHours(wh); sErr != nil {
		logError("workhours-fai-write", sErr, logging.Fields{"user": userEmail})
	}
}

func intsToWeekdays(days []int) []time.Weekday {
	out := make([]time.Weekday, 0, len(days))
	for i := range days {
		if days[i] >= 0 && days[i] <= 6 {
			out = append(out, time.Weekday(days[i]))
		}
	}
	if len(out) == 0 {
		return oxcfg.DefaultWorkHours().WorkDays
	}
	return out
}

// ---- Categories (shared shape {name,color}) ----

type categoryJSON struct {
	Name             string `json:"name"`
	Color            string `json:"color"`
	ColorIndex       *int   `json:"color_index,omitempty"`
	KeyboardShortcut *int   `json:"keyboard_shortcut,omitempty"`
	GUID             string `json:"guid,omitempty"`
}

// handleGetCategories serves the mailbox's master category list. It is read from
// the Outlook-compatible configuration message, so webmail and Outlook show the
// same categories; a mailbox that has only the older webmail-private list is
// seeded from it once, on this first read.
func (s *Server) handleGetCategories(w http.ResponseWriter, r *http.Request) {
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		l, ok, err := readCategoryList(st)
		if err != nil {
			logError("read-category-list", err, logging.Fields{})
			// Fall back to the webmail-private list rather than showing none: a
			// stream this server cannot parse is Outlook's, and the user still has
			// categories on their messages either way.
			cats := []categoryJSON{}
			readSetting(m, "categories", &cats)
			return map[string]any{"categories": cats}, false
		}
		if !ok {
			seeded, serr := seedCategoryList(st, m)
			if serr != nil {
				logError("seed-category-list", serr, logging.Fields{})
			}
			l = seeded
		}
		return map[string]any{"categories": categoriesFromList(l)}, false
	})
}

func (s *Server) handlePutCategories(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Categories []categoryJSON `json:"categories"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if err := validateCategories(body.Categories); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		// Fold the edit onto the stored list so each surviving category keeps the
		// guid, shortcut and usage counts Outlook owns.
		// A list that cannot be read is not replaced: merging onto nothing would
		// drop the guids and categories Outlook stored there.
		stored, _, err := readCategoryList(st)
		if err != nil {
			return settingsFailure{status: http.StatusInternalServerError, msg: "categories unavailable", event: "categories.read", err: err}, false
		}
		merged := mergeCategories(stored, body.Categories)
		if err := writeCategoryList(st, merged); err != nil {
			return settingsFailure{status: http.StatusInternalServerError, msg: "could not save categories", event: "categories.write", err: err}, false
		}
		projected := categoriesFromList(merged)
		// The webmail-private copy is kept in step so a client reading the settings
		// blob directly does not see a stale list.
		if err := putSetting(m, "categories", projected); err != nil {
			return settingsUnsaved(err), false
		}
		return map[string]any{"categories": projected}, true
	})
}

// ---- Safe senders (remote-content allowlist, shared with internal/webmail under
// the same "safeSenders" blob key so both clients honor one list) ----

// safeSenders reads the shared safe-sender allowlist from the settings blob.
func safeSenders(st *objectstore.Store) []string {
	list := []string{}
	// An unreadable blob (already recorded by sharedSettings) trusts nobody, so
	// remote content stays blocked.
	if stored, loaded := sharedSettings(st); loaded {
		readSetting(stored, "safeSenders", &list)
	}
	return list
}

// normalizeSafeSenders lowercases, trims, and de-duplicates a safe-sender list,
// dropping empties, matching the server-rendered webmail so both clients store
// the list the same way.
func normalizeSafeSenders(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, e := range in {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || seen[e] {
			continue
		}
		seen[e] = true
		out = append(out, e)
	}
	return out
}

// isSafeSender reports whether a parsed sender address is covered by the
// allowlist: an exact address match, or a domain entry (bare or "@domain")
// matching the sender's domain. Case-insensitive on the address only; no
// subdomain widening. Mirrors internal/webmail's matching.
func isSafeSender(list []string, addr string) bool {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if addr == "" {
		return false
	}
	domain := ""
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		domain = addr[i+1:]
	}
	for _, e := range list {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if e == addr || (domain != "" && (e == domain || e == "@"+domain)) {
			return true
		}
	}
	return false
}

func (s *Server) handleGetSafeSenders(w http.ResponseWriter, r *http.Request) {
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		list := []string{}
		readSetting(m, "safeSenders", &list)
		return map[string]any{"safeSenders": list}, false
	})
}

func (s *Server) handlePutSafeSenders(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SafeSenders []string `json:"safeSenders"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	list := normalizeSafeSenders(body.SafeSenders)
	// RFC 5321 4.5.3.1.3: no address is longer than 254 octets, so a longer
	// entry can never match a sender and only grows the settings blob.
	for _, e := range list {
		if len(e) > 254 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "an entry is longer than an address can be"})
			return
		}
	}
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		if err := putSetting(m, "safeSenders", list); err != nil {
			return settingsUnsaved(err), false
		}
		return map[string]any{"safeSenders": list}, true
	})
}

// ---- Signatures (webmail stores {id,name,html,isHTML}; the SPA wants
// {name,body,is_html,ord}) ----

type webmailSig struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	HTML   string `json:"html"`
	IsHTML bool   `json:"isHTML"`
}

type signatureJSON struct {
	Name   string `json:"name"`
	Body   string `json:"body"`
	IsHTML bool   `json:"is_html"`
	Ord    int    `json:"ord"`
}

// readSigs decodes the stored signatures. A list that does not decode is an
// error, so an edit never saves one signature over the ones it could not read.
func readSigs(m map[string]json.RawMessage) ([]webmailSig, error) {
	var sigs []webmailSig
	err := decodeSetting(m, "signatures", &sigs)
	return sigs, err
}

func hydrateSigsFromOWAFAI(st *objectstore.Store, sigs []webmailSig) []webmailSig {
	if st == nil {
		return sigs
	}
	owaSig, ok, err := st.GetOWASignature()
	if err != nil || !ok || (owaSig.HTML == "" && owaSig.Text == "") {
		return sigs
	}
	body, isHTML := owaSig.HTML, owaSig.HTML != ""
	if body == "" {
		body = owaSig.Text
	}
	if len(sigs) == 0 {
		return []webmailSig{{ID: "owa-default", Name: "Default", HTML: body, IsHTML: isHTML}}
	}
	out := append([]webmailSig(nil), sigs...)
	out[0].HTML, out[0].IsHTML = body, isHTML
	return out
}

func syncOWASignatureFAI(st *objectstore.Store, sigs []webmailSig) {
	if st == nil {
		return
	}
	var next oxcfg.OWASignature
	if len(sigs) > 0 {
		if sigs[0].IsHTML {
			next.HTML = sigs[0].HTML
		} else {
			next.Text = sigs[0].HTML
		}
		next.AutoAddOnNew = sigs[0].HTML != ""
	}
	if err := st.SetOWASignature(next); err != nil {
		logError("owa-signature-fai-write", err, nil)
	}
}

func (s *Server) handleGetSignatures(w http.ResponseWriter, r *http.Request) {
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		sigs, err := readSigs(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		sigs = hydrateSigsFromOWAFAI(st, sigs)
		out := make([]signatureJSON, 0, len(sigs))
		for i, sig := range sigs {
			out = append(out, signatureJSON{Name: sig.Name, Body: sig.HTML, IsHTML: sig.IsHTML, Ord: i})
		}
		return map[string]any{"signatures": out}, false
	})
}

func (s *Server) handleGetSignature(w http.ResponseWriter, r *http.Request) {
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		sigs, err := readSigs(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		sigs = hydrateSigsFromOWAFAI(st, sigs)
		body := ""
		if len(sigs) > 0 {
			body = sigs[0].HTML
		}
		return map[string]any{"signature": body}, false
	})
}

func (s *Server) handlePostSignature(w http.ResponseWriter, r *http.Request) {
	var in signatureJSON
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		sigs, err := readSigs(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		updated := false
		for i := range sigs {
			if sigs[i].Name == in.Name {
				sigs[i].HTML, sigs[i].IsHTML = in.Body, in.IsHTML
				updated = true
				break
			}
		}
		if !updated {
			sigs = append(sigs, webmailSig{ID: randomHex()[:8], Name: in.Name, HTML: in.Body, IsHTML: in.IsHTML})
		}
		if err := putSetting(m, "signatures", sigs); err != nil {
			return settingsUnsaved(err), false
		}
		syncOWASignatureFAI(st, sigs)
		return map[string]any{"signature": in}, true
	})
}

func (s *Server) handleDeleteSignature(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		sigs, err := readSigs(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		kept := sigs[:0]
		for _, sig := range sigs {
			if sig.Name != name {
				kept = append(kept, sig)
			}
		}
		if err := putSetting(m, "signatures", kept); err != nil {
			return settingsUnsaved(err), false
		}
		syncOWASignatureFAI(st, kept)
		return map[string]bool{"ok": true}, true
	})
}

// ---- Templates / Canned Responses ----

const (
	maxPersonalTemplates = 200
	maxTemplateBodyLen   = 64 * 1024
)

type domainCannedReader interface {
	ListDomainCannedResponsesByDomain(domain string) ([]directory.CannedResponse, error)
}

type templateJSON struct {
	ID           int64  `json:"id,omitempty"`
	Name         string `json:"name"`
	Category     string `json:"category,omitempty"`
	Shortcut     string `json:"shortcut,omitempty"`
	Subject      string `json:"subject"`
	Body         string `json:"body"`
	IsHTML       bool   `json:"is_html"`
	Scope        string `json:"scope,omitempty"`
	OriginalName string `json:"originalName,omitempty"`
}

// readTemplates decodes the stored templates; like readSigs, a list that does not
// decode is an error rather than an empty list an edit would save over.
func readTemplates(m map[string]json.RawMessage) ([]templateJSON, error) {
	var t []templateJSON
	err := decodeSetting(m, "webmailTemplates", &t)
	return t, err
}

func normalizeTemplateInput(in templateJSON) (templateJSON, error) {
	cr := directory.CannedResponse{
		Name: in.Name, Category: in.Category, Shortcut: in.Shortcut,
		Subject: in.Subject, Body: in.Body, IsHTML: in.IsHTML,
	}
	if err := directory.ValidateCannedResponse(&cr); err != nil {
		return templateJSON{}, err
	}
	return templateJSON{
		Name:     cr.Name,
		Category: cr.Category,
		Shortcut: cr.Shortcut,
		Subject:  cr.Subject,
		Body:     cr.Body,
		IsHTML:   cr.IsHTML,
		Scope:    "personal",
	}, nil
}

func (s *Server) sharedDomainTemplates(email string) []templateJSON {
	rd, ok := s.auth.(domainCannedReader)
	if !ok {
		return []templateJSON{}
	}
	_, domain, hasAt := strings.Cut(strings.ToLower(strings.TrimSpace(email)), "@")
	if !hasAt || domain == "" {
		return []templateJSON{}
	}
	list, err := rd.ListDomainCannedResponsesByDomain(domain)
	if err != nil {
		logError("templates-shared-read", err, logging.Fields{"domain": domain})
		return []templateJSON{}
	}
	out := make([]templateJSON, 0, len(list))
	for i := range list {
		out = append(out, templateJSON{
			ID:       list[i].ID,
			Name:     list[i].Name,
			Category: list[i].Category,
			Shortcut: list[i].Shortcut,
			Subject:  list[i].Subject,
			Body:     list[i].Body,
			IsHTML:   list[i].IsHTML,
			Scope:    "domain",
		})
	}
	return out
}

func (s *Server) handleGetTemplates(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	shared := s.sharedDomainTemplates(c.Email)
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		ts, err := readTemplates(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		for i := range ts {
			if ts[i].Scope == "" {
				ts[i].Scope = "personal"
			}
		}
		return map[string]any{"templates": ts, "sharedTemplates": shared}, false
	})
}

func upsertTemplateList(ts []templateJSON, matchName string, next templateJSON) ([]templateJSON, settingsFailure, bool) {
	updatedIdx := -1
	for i := range ts {
		if ts[i].Name == matchName {
			updatedIdx = i
		} else if ts[i].Name == next.Name || (next.Shortcut != "" && ts[i].Shortcut == next.Shortcut) {
			return nil, settingsFailure{status: http.StatusBadRequest, msg: "duplicate template name or shortcut"}, false
		}
	}
	if updatedIdx >= 0 {
		ts[updatedIdx] = next
		return ts, settingsFailure{}, true
	}
	if len(ts) >= maxPersonalTemplates {
		return nil, settingsFailure{status: http.StatusBadRequest, msg: "template limit reached"}, false
	}
	return append(ts, next), settingsFailure{}, true
}

func (s *Server) handlePostTemplate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.session(r); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var in templateJSON
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	matchName := strings.TrimSpace(in.OriginalName)
	next, verr := normalizeTemplateInput(in)
	if verr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": verr.Error()})
		return
	}
	if matchName == "" {
		matchName = next.Name
	}
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		ts, err := readTemplates(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		nextList, fail, ok := upsertTemplateList(ts, matchName, next)
		if !ok {
			return fail, false
		}
		if err := putSetting(m, "webmailTemplates", nextList); err != nil {
			return settingsUnsaved(err), false
		}
		return map[string]any{"template": next}, true
	})
}

func (s *Server) handleDeleteTemplate(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "template name required"})
		return
	}
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		ts, err := readTemplates(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		kept := ts[:0]
		for _, t := range ts {
			if t.Name != name {
				kept = append(kept, t)
			}
		}
		if err := putSetting(m, "webmailTemplates", kept); err != nil {
			return settingsUnsaved(err), false
		}
		return map[string]bool{"ok": true}, true
	})
}

// ---- Profile ----

// userLocaleReader / userLocaleWriter are the narrow directory capabilities
// webmail uses to read and persist the caller's OWN timezone + language locale
// (the users.timezone / users.lang columns). SQLDirectory satisfies both; when a
// capability is absent the locale degrades to empty (follow-the-device) instead
// of failing.
type userLocaleReader interface {
	GetUser(string) (directory.UserDetail, bool, error)
}

type userLocaleWriter interface {
	SetUserLocale(username, timezone, lang string) (bool, error)
}

// userLocale returns the caller's persisted timezone + language locale from the
// directory, both empty when the capability or the user is unavailable.
func (s *Server) userLocale(email string) (timezone, locale string) {
	if rd, ok := s.auth.(userLocaleReader); ok {
		u, found, err := rd.GetUser(email)
		if err != nil {
			logError("profile-locale-read", err, nil)
		}
		if err == nil && found {
			return u.Timezone, u.Lang
		}
	}
	return "", ""
}

// callerZone is the zone the caller chose to see times in, the zone its date
// inputs mean. With no session or no chosen zone it is UTC, the zone the SPA
// shows times in then.
func (s *Server) callerZone(r *http.Request) *time.Location {
	c, ok := s.session(r)
	if !ok {
		return time.UTC
	}
	if loc := directory.UserZone(s.auth, c.Email); loc != nil {
		return loc
	}
	return time.UTC
}

// onboardedFlag reports whether the caller has completed first-run onboarding.
// The flag lives in the shared webmail settings blob; an absent flag means a
// fresh account that has not onboarded yet, so the onboarding gate still fires.
func onboardedFlag(st *objectstore.Store) bool {
	// An unreadable blob (recorded by sharedSettings) reads as not onboarded,
	// which shows onboarding again rather than skipping it.
	m, loaded := sharedSettings(st)
	if !loaded {
		return false
	}
	var done bool
	readSetting(m, "onboarded", &done)
	return done
}

func (s *Server) handleGetProfile(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	tz, locale := s.userLocale(c.Email)
	prof := map[string]any{"email": c.Email, "timezone": tz, "locale": locale}
	// The display name, title, department, and phone live in the directory's user
	// properties (keyed by full proptag), the same fields the GAL and Outlook show.
	if dir, ok := s.auth.(interface {
		GetUserProperties(string) (map[uint32]string, error)
	}); ok {
		if props, err := dir.GetUserProperties(c.Email); err == nil {
			for key, tag := range profileProps() {
				if v := props[uint32(tag)]; v != "" {
					prof[key] = v
				}
			}
		}
	}
	// Storage usage + quota limits + onboarding flag from the store.
	if st, err := objectstore.OpenExisting(c.Mailbox); err == nil {
		s.populateProfileQuota(prof, c.Email, st)
		prof["onboarded"] = onboardedFlag(st)
		closeStore(st)
	}
	writeJSON(w, http.StatusOK, prof)
}

func (s *Server) populateProfileQuota(prof map[string]any, email string, st *objectstore.Store) {
	used, uErr := st.MailboxSize()
	if uErr == nil {
		prof["quota_used"] = used
	}
	q, qErr := st.GetQuota()
	if qErr != nil {
		return
	}
	eff := objectstore.EffectiveQuotaBytes(q)
	thresholds := s.resolveQuotaThresholds(email)
	pct := computeQuotaPercent(used, eff)
	prof["quota_limit"] = eff
	prof["quota_warn"] = int64(q.StorageKB) * 1024
	prof["quota_prohibit_send"] = int64(q.SendKB) * 1024
	prof["quota_prohibit_receive"] = int64(q.ReceiveKB) * 1024
	prof["quota_percent"] = pct
	prof["quota_thresholds"] = thresholds
	prof["quota_warning_tier"] = highestCrossedTier(pct, eff, thresholds)
}

// profileProps maps the SPA's editable profile fields to their directory MAPI
// proptags, the cross-protocol properties the GAL and Outlook also read.
func profileProps() map[string]mapi.PropTag {
	return map[string]mapi.PropTag{
		"display_name":          mapi.PrDisplayName,
		"phonetic_display_name": mapi.PrAddressBookPhoneticDisplayName,
		"title":                 mapi.PrTitle,
		"department":            mapi.PrDepartmentName,
		"office":                mapi.PrOfficeLocation,
		"phone":                 mapi.PrBusinessTelephoneNumber,
	}
}

func (s *Server) handlePutProfile(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	// Updates are often partial (e.g. timezone only), so persist only the directory
	// fields actually present, an absent field is left untouched, never cleared.
	var prof struct {
		DisplayName         *string `json:"display_name"`
		PhoneticDisplayName *string `json:"phonetic_display_name"`
		Title               *string `json:"title"`
		Department          *string `json:"department"`
		Office              *string `json:"office"`
		Phone               *string `json:"phone"`
		Timezone            *string `json:"timezone"`
		Locale              *string `json:"locale"`
		Onboarded           *bool   `json:"onboarded"`
		// theme is presentation-only and client-persisted (cookie); the server
		// intentionally does not store it, so it is not decoded here.
	}
	if err := decodeJSON(r, &prof); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	props := map[uint32]string{}
	fields := []struct {
		tag   mapi.PropTag
		value *string
	}{
		{mapi.PrDisplayName, prof.DisplayName},
		{mapi.PrAddressBookPhoneticDisplayName, prof.PhoneticDisplayName},
		{mapi.PrTitle, prof.Title},
		{mapi.PrDepartmentName, prof.Department},
		{mapi.PrOfficeLocation, prof.Office},
		{mapi.PrBusinessTelephoneNumber, prof.Phone},
	}
	for i := range fields {
		if fields[i].value != nil {
			props[uint32(fields[i].tag)] = *fields[i].value
		}
	}
	if err := s.writeProfile(c, props, prof.Timezone, prof.Locale, prof.Onboarded); err != nil {
		if errors.Is(err, directory.ErrInvalidPref) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid timezone or language"})
			return
		}
		logError("profile-save", err, nil)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save profile"})
		return
	}
	// Return the re-read profile so the SPA reflects the persisted directory state.
	s.handleGetProfile(w, r)
}

// writeProfile stores the three field families of a profile change, each in its
// own store, stopping at the first that fails.
func (s *Server) writeProfile(c sessionClaims, props map[uint32]string, timezone, locale *string, onboarded *bool) error {
	if err := s.writeUserProperties(c.Email, props); err != nil {
		return err
	}
	if err := s.writeUserLocale(c.Email, timezone, locale); err != nil {
		return err
	}
	// The onboarded flag lives in the shared webmail settings blob (per-mailbox
	// store), set true when the user finishes the first-run onboarding step.
	if onboarded != nil {
		return s.setOnboardedFlag(c.Mailbox, *onboarded)
	}
	return nil
}

// writeUserProperties persists the directory-backed profile fields the request
// carried, when the directory supports writing them at all.
func (s *Server) writeUserProperties(email string, props map[uint32]string) error {
	if len(props) == 0 {
		return nil
	}
	setter, ok := s.auth.(interface {
		SetUserProperties(string, map[uint32]string) (bool, error)
	})
	if !ok {
		return nil
	}
	_, err := setter.SetUserProperties(email, props)
	return err
}

// writeUserLocale persists timezone and locale to the directory
// (users.timezone / users.lang) so they survive a reload and are available
// cross-protocol. The pair is read-merge-written: an absent field keeps its
// current value rather than clearing it.
func (s *Server) writeUserLocale(email string, timezone, locale *string) error {
	if timezone == nil && locale == nil {
		return nil
	}
	wr, ok := s.auth.(userLocaleWriter)
	if !ok {
		return nil
	}
	// The merge needs the stored pair: writing back a field that could not be read
	// would clear it.
	var tz, loc string
	if rd, ok := s.auth.(userLocaleReader); ok {
		u, _, err := rd.GetUser(email)
		if err != nil {
			return err
		}
		tz, loc = u.Timezone, u.Lang
	}
	if timezone != nil {
		tz = *timezone
	}
	if locale != nil {
		loc = *locale
	}
	_, err := wr.SetUserLocale(email, tz, loc)
	return err
}

// ---- Mailboxes ----

func (s *Server) handleGetMailboxes(w http.ResponseWriter, r *http.Request) {
	st, ok := s.openOwnMailStoreOnly(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	// The SPA lists these as the user's custom folders in the sidebar, so return
	// only user-created folders (id at/above the unassigned start); the built-in
	// folders are rendered from the SPA's own fixed navigation.
	names := []string{}
	listed := []userFolderJSON{}
	if folders, err := userFolders(st); err == nil {
		for _, f := range folders {
			names = append(names, f.DisplayName)
			listed = append(listed, userFolderEntry(st, f))
		}
	} else {
		logError("list-folders", err, nil)
	}
	folderRetention := collectFolderRetentionMap(st)
	writeJSON(w, http.StatusOK, map[string]any{
		"mailboxes":       names,
		"folders":         listed,
		"folderRetention": folderRetention,
	})
}

// userFolderJSON is one user folder as the SPA addresses it: its slug, its
// display name, and the slug of its parent when that is another user folder ("" at
// the top), so two folders of one name can be told apart by where they sit.
type userFolderJSON struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Parent        string `json:"parent"`
	PolicyTag     string `json:"policyTag,omitempty"`
	RetentionDays int32  `json:"retentionDays,omitempty"`
	ArchiveTag    string `json:"archiveTag,omitempty"`
	ArchiveDays   int32  `json:"archiveDays,omitempty"`
}

// userFolderEntry renders one user folder for the listing.
func userFolderEntry(st *objectstore.Store, f objectstore.FolderInfo) userFolderJSON {
	out := userFolderJSON{ID: customSlug(f.ID), Name: f.DisplayName}
	if f.ParentID != nil {
		if fid, ok := folderSlugFor(*f.ParentID); ok {
			out.Parent = fid
		}
	}
	if stamp, err := st.GetFolderRetention(f.ID); err == nil {
		out.PolicyTag = stamp.PolicyTag
		out.RetentionDays = stamp.RetentionPeriod
		out.ArchiveTag = stamp.ArchiveTag
		out.ArchiveDays = stamp.ArchivePeriod
	}
	return out
}

// folderSlugFor is the slug of a folder a listing names as a parent: a
// built-in folder's fixed slug, a user folder's id slug, and nothing for the
// folder-tree root or another system folder.
func folderSlugFor(fid int64) (string, bool) {
	if _, builtin := builtinSlugs[fid]; builtin || isUserFolderID(fid) {
		return slugOf(fid), true
	}
	return "", false
}

func (s *Server) handleGetSharedMailboxes(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	// Only the shared mailboxes the caller may actually open are returned (store
	// owner / folder grantee / delegate), each as the SPA's SharedMailbox object.
	boxes := []map[string]any{}
	if lister, ok := s.auth.(directory.SharedMailboxLister); ok {
		if list, err := lister.SharedMailboxes(c.Email); err == nil {
			for _, b := range list {
				if item, visible := s.sharedMailboxEntry(c.Email, b); visible {
					boxes = append(boxes, item)
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"shared_mailboxes": boxes})
}

func (s *Server) sharedMailboxEntry(caller string, b directory.SharedMailbox) (map[string]any, bool) {
	if nodeID, remote := s.remoteUserNode(b.Address); remote {
		probe, err := s.Bridge.ProbeSharedMailbox(context.Background(), nodeID, caller, b.Address)
		if err != nil || !probe.CanOpen {
			return nil, false
		}
	} else {
		st, err := objectstore.OpenExisting(b.StorePath)
		if err != nil {
			return nil, false
		}
		allowed := callerMayOpenShared(st, caller)
		closeStore(st)
		if !allowed {
			return nil, false
		}
	}
	return map[string]any{
		"owner":       b.Address,
		"mailbox":     b.Address,
		"displayName": b.Address,
		"rights":      "read",
		"sendGrant":   s.sendGrant(caller, b.Address),
	}, true
}

// sendGrant names the From grant the caller holds on a shared mailbox (send-as,
// on-behalf or none), the same decision the send gate applies, so the compose
// picker offers only identities a send will accept.
func (s *Server) sendGrant(caller, mailbox string) string {
	_, _, g := sendas.Resolve(s.accounts, caller, mailbox)
	return g.String()
}

// handleGetSharedAsOwner lists the shared mailboxes the caller OWNS (is a store
// owner of): the "share-out" view, the counterpart to /mailboxes/shared, which
// lists mailboxes shared TO the caller. It returns bare addresses under the
// shared_as_owner key, the shape the SPA reads. This path previously reused
// handleGetSharedMailboxes and so returned the wrong key with the shared-to-me
// data. Store paths are server-derived from the directory (never the request),
// so a forged caller cannot probe an arbitrary store.
func (s *Server) handleGetSharedAsOwner(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	owned := []string{}
	if lister, ok := s.auth.(directory.SharedMailboxLister); ok {
		list, err := lister.SharedMailboxes(c.Email)
		if err != nil {
			logError("shared-as-owner", err, logging.Fields{"user": c.Email})
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list shared mailboxes"})
			return
		}
		for _, b := range list {
			if s.ownsSharedMailbox(b, c.Email) {
				owned = append(owned, b.Address)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"shared_as_owner": owned})
}

// ownsSharedMailbox reports whether user is a store owner of b. A mailbox that
// cannot be read is recorded and counted as not owned.
func (s *Server) ownsSharedMailbox(b directory.SharedMailbox, user string) bool {
	if nodeID, remote := s.remoteUserNode(b.Address); remote {
		probe, err := s.Bridge.ProbeSharedMailbox(context.Background(), nodeID, user, b.Address)
		if err != nil {
			logError("shared-as-owner", err, logging.Fields{"mailbox": b.Address, "node_id": nodeID})
			return false
		}
		return probe.IsOwner
	}
	st, err := objectstore.OpenExisting(b.StorePath)
	if err != nil {
		logError("shared-as-owner", err, logging.Fields{"mailbox": b.Address})
		return false
	}
	defer closeStore(st)
	owner, err := st.IsStoreOwner(user)
	if err != nil {
		logError("shared-as-owner", err, logging.Fields{"mailbox": b.Address})
		return false
	}
	return owner
}

// handleGetIdentities returns the send-as addresses the caller owns directly: the
// primary login plus every alias/altname the directory binds to it. These are the
// "General send-as" identities the compose picker offers beyond shared mailboxes,
// and each is one the send gate (resolveSender) authorizes without a grant. The
// list always includes the caller, so a directory that cannot enumerate aliases
// still yields a usable (self-only) result rather than an empty one.
func (s *Server) handleGetIdentities(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	addrs := []string{c.Email}
	callerIDs := []string{c.Email}
	if id, isID := s.accounts.(directory.Identifier); isID {
		list, err := id.Identities(c.Email)
		if err != nil {
			// Offer only the caller's own address: an identity that could not be
			// checked is never offered, but the failure is recorded.
			logError("identities", err, logging.Fields{"user": c.Email})
		}
		for _, a := range list {
			a = strings.TrimSpace(a)
			if a == "" || strings.EqualFold(a, c.Email) {
				continue
			}
			addrs = append(addrs, a)
			callerIDs = append(callerIDs, a)
		}
	}
	if pf, isPF := s.accounts.(directory.PublicFolderMailSendAs); isPF {
		pfList, err := pf.ListSendAsPublicFolders(c.Email, callerIDs)
		if err != nil {
			logError("identities-public-folders", err, logging.Fields{"user": c.Email})
		}
		for i := range pfList {
			addrs = append(addrs, pfList[i].PrimaryEmail)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"identities": addrs})
}
