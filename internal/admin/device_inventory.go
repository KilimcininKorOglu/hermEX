package admin

import (
	"bytes"
	"encoding/csv"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/activesync"
	"hermex/internal/directory"
	"hermex/internal/easpolicy"
)

// DeviceInventoryRow is one MDM-compliant ActiveSync device record combining
// mailbox metadata, sync counts, remote-wipe state, and policy compliance.
type DeviceInventoryRow struct {
	User                string `json:"user"`
	Domain              string `json:"domain"`
	DeviceID            string `json:"deviceId"`
	DeviceType          string `json:"deviceType"`
	FriendlyName        string `json:"friendlyName,omitempty"`
	Model               string `json:"model,omitempty"`
	OS                  string `json:"os,omitempty"`
	OSLanguage          string `json:"osLanguage,omitempty"`
	IMEI                string `json:"imei,omitempty"`
	PhoneNumber         string `json:"phoneNumber,omitempty"`
	MobileOperator      string `json:"mobileOperator,omitempty"`
	EnableOutboundSMS   string `json:"enableOutboundSMS,omitempty"`
	ASVersion           string `json:"asVersion,omitempty"`
	UserAgent           string `json:"userAgent,omitempty"`
	HasRecoveryPassword bool   `json:"hasRecoveryPassword"`
	FirstSync           int64  `json:"firstSync"`
	LastSync            int64  `json:"lastSync"`
	FoldersSynced       int    `json:"foldersSynced"`
	WipeStatus          int    `json:"wipeStatus"`
	WipeState           string `json:"wipeState"`
	AckedPolicyKey      string `json:"ackedPolicyKey,omitempty"`
	ExpectedPolicyKey   string `json:"expectedPolicyKey"`
	PolicyCompliance    string `json:"policyCompliance"`
	PolicyUpdatedAt     int64  `json:"policyUpdatedAt,omitempty"`
}

// DeviceInventoryFilter narrows the device inventory across domains, users,
// compliance status, and OS substrings.
type DeviceInventoryFilter struct {
	Domain     string
	User       string
	Compliance string
	OS         string
}

type inventoryLoadContext struct {
	domainNames map[int64]string
	defPol      easpolicy.Policy
	users       []directory.UserInfo
	domPolCache map[string]easpolicy.Policy
}

func loadInventoryContext(dir Directory) (inventoryLoadContext, error) {
	domains, err := dir.ListDomains()
	if err != nil {
		return inventoryLoadContext{}, err
	}
	domainNames := make(map[int64]string, len(domains))
	for _, dom := range domains {
		domainNames[dom.ID] = dom.Name
	}
	defPol, err := dir.GetDefaultSyncPolicy()
	if err != nil {
		return inventoryLoadContext{}, err
	}
	users, err := dir.ListUsers()
	if err != nil {
		return inventoryLoadContext{}, err
	}
	return inventoryLoadContext{
		domainNames: domainNames,
		defPol:      defPol,
		users:       users,
		domPolCache: map[string]easpolicy.Policy{},
	}, nil
}

// BuildDeviceInventory collects MDM device inventory rows from directory and
// mailbox stores (across pods when ClusterMailboxStore is wired). When
// allDomains is false, only users whose DomainID appears in allowedDomains are
// read (fail-closed).
func BuildDeviceInventory(dir Directory, store MailboxStore, allDomains bool, allowedDomains map[int64]bool, f DeviceInventoryFilter) ([]DeviceInventoryRow, error) {
	if !allDomains && len(allowedDomains) == 0 {
		return []DeviceInventoryRow{}, nil
	}
	ctx, err := loadInventoryContext(dir)
	if err != nil {
		return nil, err
	}
	out := []DeviceInventoryRow{}
	for _, u := range ctx.users {
		domName := ctx.domainNames[u.DomainID]
		if !inventoryUserInScope(u, domName, allDomains, allowedDomains, f) {
			continue
		}
		rows, err := userDeviceInventoryRows(dir, store, u.Username, domName, ctx.defPol, ctx.domPolCache, f)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	slices.SortFunc(out, compareInventoryRows)
	return out, nil
}

func inventoryUserInScope(u directory.UserInfo, domName string, allDomains bool, allowedDomains map[int64]bool, f DeviceInventoryFilter) bool {
	if !allDomains && !allowedDomains[u.DomainID] {
		return false
	}
	return inventoryUserMatchesFilter(u.Username, domName, f)
}

func inventoryUserMatchesFilter(username, domain string, f DeviceInventoryFilter) bool {
	if f.Domain != "" && !strings.EqualFold(strings.TrimSpace(f.Domain), domain) {
		return false
	}
	if f.User != "" && !strings.Contains(strings.ToLower(username), strings.ToLower(strings.TrimSpace(f.User))) {
		return false
	}
	return true
}

func userDeviceInventoryRows(dir Directory, store MailboxStore, username, domName string, defPol easpolicy.Policy, domPolCache map[string]easpolicy.Policy, f DeviceInventoryFilter) ([]DeviceInventoryRow, error) {
	detail, ok, err := dir.GetUser(username)
	if err != nil {
		return nil, err
	}
	if !ok || detail.Maildir == "" {
		return nil, nil
	}
	devs, err := store.ListDevices(detail.Maildir)
	if err != nil {
		return nil, err
	}
	if len(devs) == 0 {
		return nil, nil
	}
	expectedKey, err := resolveExpectedPolicyKey(dir, store, domName, detail.Maildir, defPol, domPolCache)
	if err != nil {
		return nil, err
	}
	return projectUserDeviceRows(username, domName, devs, expectedKey, f), nil
}

func resolveExpectedPolicyKey(dir Directory, store MailboxStore, domName, maildir string, defPol easpolicy.Policy, domPolCache map[string]easpolicy.Policy) (string, error) {
	domPol, cached := domPolCache[domName]
	if !cached && domName != "" {
		p, err := dir.GetDomainSyncPolicy(domName)
		if err != nil {
			return "", err
		}
		domPol = p
		domPolCache[domName] = p
	}
	mbPol, err := store.GetSyncPolicy(maildir)
	if err != nil {
		return "", err
	}
	return easpolicy.Key(easpolicy.Merge(easpolicy.Merge(defPol, domPol), mbPol)), nil
}

func projectUserDeviceRows(username, domName string, devs []activesync.DeviceInfo, expectedKey string, f DeviceInventoryFilter) []DeviceInventoryRow {
	var out []DeviceInventoryRow
	for _, d := range devs {
		compliance := activesync.ResolveComplianceStatus(d, expectedKey)
		if !deviceRowMatchesFilter(d, compliance, f) {
			continue
		}
		user := d.DeviceUser
		if user == "" {
			user = username
		}
		out = append(out, DeviceInventoryRow{
			User:                user,
			Domain:              domName,
			DeviceID:            d.DeviceID,
			DeviceType:          d.DeviceType,
			FriendlyName:        d.FriendlyName,
			Model:               d.Model,
			OS:                  d.OS,
			OSLanguage:          d.OSLanguage,
			IMEI:                d.IMEI,
			PhoneNumber:         d.PhoneNumber,
			MobileOperator:      d.MobileOperator,
			EnableOutboundSMS:   d.EnableOutboundSMS,
			ASVersion:           d.ASVersion,
			UserAgent:           d.UserAgent,
			HasRecoveryPassword: d.HasRecoveryPassword,
			FirstSync:           d.FirstSync,
			LastSync:            d.LastSync,
			FoldersSynced:       d.FoldersSynced,
			WipeStatus:          d.WipeStatus,
			WipeState:           wipeStateToken(d.WipeStatus),
			AckedPolicyKey:      d.AckedPolicyKey,
			ExpectedPolicyKey:   expectedKey,
			PolicyCompliance:    compliance,
			PolicyUpdatedAt:     d.PolicyUpdatedAt,
		})
	}
	return out
}

func deviceRowMatchesFilter(d activesync.DeviceInfo, compliance string, f DeviceInventoryFilter) bool {
	if f.Compliance != "" && !strings.EqualFold(strings.TrimSpace(f.Compliance), compliance) {
		return false
	}
	if f.OS != "" && !strings.Contains(strings.ToLower(d.OS), strings.ToLower(strings.TrimSpace(f.OS))) {
		return false
	}
	return true
}

func wipeStateToken(status int) string {
	switch status {
	case activesync.WipeStatusOK:
		return "ok"
	case activesync.WipeStatusPending:
		return "wipe_pending"
	case activesync.WipeStatusRequested:
		return "wipe_requested"
	case activesync.WipeStatusWiped:
		return "wiped"
	case activesync.WipeStatusAccountPending:
		return "account_wipe_pending"
	case activesync.WipeStatusAccountRequested:
		return "account_wipe_requested"
	case activesync.WipeStatusAccountWiped:
		return "account_wiped"
	default:
		return "unknown"
	}
}

func compareInventoryRows(a, b DeviceInventoryRow) int {
	if c := strings.Compare(a.Domain, b.Domain); c != 0 {
		return c
	}
	if c := strings.Compare(a.User, b.User); c != 0 {
		return c
	}
	return strings.Compare(a.DeviceID, b.DeviceID)
}

// RenderDeviceInventoryCSV encodes inventory rows as RFC 4180 CRLF CSV with
// CWE-1236 spreadsheet formula neutralization.
func RenderDeviceInventoryCSV(rows []DeviceInventoryRow) ([]byte, error) {
	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	cw.UseCRLF = true
	header := []string{
		"user", "domain", "device_id", "device_type", "friendly_name", "model",
		"os", "os_language", "imei", "phone_number", "mobile_operator",
		"enable_outbound_sms", "as_version", "user_agent", "has_recovery_password",
		"first_sync_utc", "last_sync_utc", "folders_synced", "wipe_state",
		"acked_policy_key", "expected_policy_key", "policy_compliance",
	}
	if err := cw.Write(header); err != nil {
		return nil, err
	}
	for _, r := range rows {
		if err := cw.Write(deviceInventoryCSVRow(r)); err != nil {
			return nil, err
		}
	}
	cw.Flush()
	return buf.Bytes(), cw.Error()
}

func deviceInventoryCSVRow(r DeviceInventoryRow) []string {
	return []string{
		CSVSafeCell(r.User),
		CSVSafeCell(r.Domain),
		CSVSafeCell(r.DeviceID),
		CSVSafeCell(r.DeviceType),
		CSVSafeCell(r.FriendlyName),
		CSVSafeCell(r.Model),
		CSVSafeCell(r.OS),
		CSVSafeCell(r.OSLanguage),
		CSVSafeCell(r.IMEI),
		CSVSafeCell(r.PhoneNumber),
		CSVSafeCell(r.MobileOperator),
		CSVSafeCell(r.EnableOutboundSMS),
		CSVSafeCell(r.ASVersion),
		CSVSafeCell(r.UserAgent),
		strconv.FormatBool(r.HasRecoveryPassword),
		formatUnixRFC3339(r.FirstSync),
		formatUnixRFC3339(r.LastSync),
		strconv.Itoa(r.FoldersSynced),
		CSVSafeCell(r.WipeState),
		CSVSafeCell(r.AckedPolicyKey),
		CSVSafeCell(r.ExpectedPolicyKey),
		CSVSafeCell(r.PolicyCompliance),
	}
}

func formatUnixRFC3339(ts int64) string {
	if ts <= 0 {
		return ""
	}
	return time.Unix(ts, 0).UTC().Format(time.RFC3339)
}

func parseDeviceInventoryFilter(r *http.Request) DeviceInventoryFilter {
	q := r.URL.Query()
	return DeviceInventoryFilter{
		Domain:     strings.TrimSpace(q.Get("domain")),
		User:       strings.TrimSpace(q.Get("user")),
		Compliance: strings.TrimSpace(q.Get("compliance")),
		OS:         strings.TrimSpace(q.Get("os")),
	}
}

func (s *Server) inventoryRowsForCaller(r *http.Request) ([]DeviceInventoryRow, bool, bool, error) {
	cl := claimsOf(r)
	all, allowed := s.scopedReadDomains(cl.UserID)
	if !all && len(allowed) == 0 {
		return nil, false, false, nil
	}
	rows, err := BuildDeviceInventory(s.dir, s.store, all, allowed, parseDeviceInventoryFilter(r))
	return rows, all, true, err
}

func (s *Server) handleGetDeviceInventory(w http.ResponseWriter, r *http.Request) {
	rows, all, permitted, err := s.inventoryRowsForCaller(r)
	if err != nil {
		s.fail(w, "could not read device inventory", err, http.StatusInternalServerError)
		return
	}
	if !permitted {
		http.Error(w, "forbidden: requires system or domain read authority", http.StatusForbidden)
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	switch format {
	case "", "json":
		writeJSON(w, map[string]any{"devices": normalizeNilSlice(rows), "total": len(rows)})
	case "csv":
		s.recordDeviceInventoryExportAudit(r, "csv", len(rows), all)
		s.writeDeviceInventoryCSV(w, rows)
	default:
		http.Error(w, "format must be json or csv", http.StatusBadRequest)
	}
}

func (s *Server) handleExportDeviceInventory(w http.ResponseWriter, r *http.Request) {
	rows, all, permitted, err := s.inventoryRowsForCaller(r)
	if err != nil {
		s.fail(w, "could not read device inventory", err, http.StatusInternalServerError)
		return
	}
	if !permitted {
		http.Error(w, "forbidden: requires system or domain read authority", http.StatusForbidden)
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	switch format {
	case "csv":
		s.recordDeviceInventoryExportAudit(r, "csv", len(rows), all)
		s.writeDeviceInventoryCSV(w, rows)
	case "json":
		s.recordDeviceInventoryExportAudit(r, "json", len(rows), all)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="hermex-device-inventory.json"`)
		writeJSON(w, map[string]any{"devices": normalizeNilSlice(rows), "total": len(rows)})
	default:
		http.Error(w, "format must be json or csv", http.StatusBadRequest)
	}
}

func (s *Server) writeDeviceInventoryCSV(w http.ResponseWriter, rows []DeviceInventoryRow) {
	data, err := RenderDeviceInventoryCSV(rows)
	if err != nil {
		s.fail(w, "could not encode device inventory CSV", err, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="hermex-device-inventory.csv"`)
	w.WriteHeader(http.StatusOK)
	if n, wErr := w.Write(data); wErr != nil || n < 0 {
		return
	}
}

func (s *Server) recordDeviceInventoryExportAudit(r *http.Request, format string, count int, allScopes bool) {
	s.recordAudit(r, directory.AuditEvent{
		Category:   "audit",
		Action:     "devices.inventory.export",
		Outcome:    directory.AuditOutcomeSuccess,
		ActorType:  directory.AuditActorAdmin,
		TargetType: "device_inventory",
		Target:     format,
		DetailsJSON: encodeSanitizedDetails(map[string]any{
			"format":     format,
			"exported":   count,
			"all_scopes": allScopes,
		}),
	})
}

type inventoryViewRow struct {
	DeviceInventoryRow
	LastSyncView  stamp
	FirstSyncView stamp
	StatusLabel   string
	ComplianceKey string
}

func complianceLabelKey(status string) string {
	switch status {
	case activesync.PolicyComplianceCompliant:
		return "deviceInventory.compCompliant"
	case activesync.PolicyCompliancePending:
		return "deviceInventory.compPending"
	case activesync.PolicyComplianceNotCompliant:
		return "deviceInventory.compNotCompliant"
	case activesync.PolicyComplianceExternallyManaged:
		return "deviceInventory.compExternal"
	case activesync.PolicyComplianceWipePending:
		return "deviceInventory.compWipePending"
	case activesync.PolicyComplianceWiped:
		return "deviceInventory.compWiped"
	default:
		return "deviceInventory.compNoPolicy"
	}
}

func buildInventoryExportQuery(f DeviceInventoryFilter) string {
	vals := url.Values{}
	if f.Domain != "" {
		vals.Set("domain", f.Domain)
	}
	if f.User != "" {
		vals.Set("user", f.User)
	}
	if f.Compliance != "" {
		vals.Set("compliance", f.Compliance)
	}
	if f.OS != "" {
		vals.Set("os", f.OS)
	}
	if enc := vals.Encode(); enc != "" {
		return "&" + enc
	}
	return ""
}

func (s *Server) canReadDeviceInventory(userID int64) bool {
	all, allowed := s.scopedReadDomains(userID)
	return all || len(allowed) > 0
}

func (s *Server) handleUIDeviceInventory(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadDeviceInventory, w, r)
	if !ok {
		return
	}
	all, allowed := s.scopedReadDomains(cl.UserID)
	f := parseDeviceInventoryFilter(r)
	data := map[string]any{
		"Nav":         "deviceinventory",
		"CSRF":        csrfCookieValue(r),
		"Filter":      f,
		"ExportQuery": buildInventoryExportQuery(f),
	}
	rows, err := BuildDeviceInventory(s.dir, s.store, all, allowed, f)
	if err != nil {
		data["Error"] = s.notice("deviceInventory.unread", err)
		s.render(w, r, "device_inventory.html", data)
		return
	}
	clk := requestClock(r)
	views := make([]inventoryViewRow, 0, len(rows))
	for _, row := range rows {
		views = append(views, inventoryViewRow{
			DeviceInventoryRow: row,
			LastSyncView:       clk.unix(row.LastSync),
			FirstSyncView:      clk.unix(row.FirstSync),
			StatusLabel:        wipeStatusLabel(row.WipeStatus),
			ComplianceKey:      complianceLabelKey(row.PolicyCompliance),
		})
	}
	data["Devices"] = views
	data["Total"] = len(views)
	s.render(w, r, "device_inventory.html", data)
}
