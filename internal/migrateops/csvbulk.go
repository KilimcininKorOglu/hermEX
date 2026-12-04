package migrateops

import (
	"crypto/rand"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

const (
	// MaxCSVRows limits one CSV bulk operation per operator safety policy.
	MaxCSVRows        = 10000
	genPasswordLength = 16
)

// BulkDirectory abstracts directory and store provisioning for CSV bulk imports.
type BulkDirectory interface {
	CreateUser(username, password, maildir string) (int64, error)
	SetUserProperties(username string, props map[uint32]string) (bool, error)
	RequirePasswordChange(username string, required bool) (bool, error)
	CreateAlias(alias, main string) error
	EnsureMailbox(maildir string) error
	SetQuota(maildir string, q objectstore.QuotaLimits) error
}

// CSVBulkOptions configures domain scoping, dry-run validation, and mailbox paths.
type CSVBulkOptions struct {
	DryRun            bool
	MinPasswordLength int
	MaildirFor        func(email string) string
	AllowedDomain     func(domain string) bool
}

// BulkRowResult records the outcome for one CSV data row.
type BulkRowResult struct {
	Row               int    `json:"row"`
	Target            string `json:"target"`
	Status            string `json:"status"`
	GeneratedPassword string `json:"generated_password,omitempty"`
	Error             string `json:"error,omitempty"`
}

// BulkSummary summarizes an RFC 4180 CSV bulk import run.
type BulkSummary struct {
	DryRun  bool            `json:"dry_run"`
	Total   int             `json:"total"`
	Created int             `json:"created"`
	Failed  int             `json:"failed"`
	Rows    []BulkRowResult `json:"rows"`
}

// ImportUsersCSV parses RFC 4180 CSV user records and provisions mailboxes,
// optional quotas, initial profile properties, and auto-generated passwords.
func ImportUsersCSV(dir BulkDirectory, r io.Reader, opt CSVBulkOptions) (BulkSummary, error) {
	colIdx, records, err := parseBoundedCSV(r, []string{"email"})
	if err != nil {
		return BulkSummary{}, err
	}
	opt = normalizeBulkOpt(opt)
	sum := BulkSummary{DryRun: opt.DryRun, Total: len(records)}
	for i, rec := range records {
		res := processUserCSVRow(dir, i+2, colIdx, rec, opt)
		if res.Status == "error" {
			sum.Failed++
		} else {
			sum.Created++
		}
		sum.Rows = append(sum.Rows, res)
	}
	return sum, nil
}

// ImportAliasesCSV parses RFC 4180 CSV alias records (alias,main) and creates
// domain-scoped aliases.
func ImportAliasesCSV(dir BulkDirectory, r io.Reader, opt CSVBulkOptions) (BulkSummary, error) {
	colIdx, records, err := parseBoundedCSV(r, []string{"alias", "main"})
	if err != nil {
		return BulkSummary{}, err
	}
	opt = normalizeBulkOpt(opt)
	sum := BulkSummary{DryRun: opt.DryRun, Total: len(records)}
	for i, rec := range records {
		res := processAliasCSVRow(dir, i+2, colIdx, rec, opt)
		if res.Status == "error" {
			sum.Failed++
		} else {
			sum.Created++
		}
		sum.Rows = append(sum.Rows, res)
	}
	return sum, nil
}

func normalizeBulkOpt(opt CSVBulkOptions) CSVBulkOptions {
	if opt.MinPasswordLength <= 0 {
		opt.MinPasswordLength = 8
	}
	return opt
}

func parseBoundedCSV(r io.Reader, required []string) (map[string]int, [][]string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, (32<<20)+1))
	if err != nil {
		return nil, nil, err
	}
	if len(raw) > 32<<20 {
		return nil, nil, fmt.Errorf("csv exceeds 32 MiB limit")
	}
	text := strings.TrimPrefix(string(raw), "\xEF\xBB\xBF")
	cr := csv.NewReader(strings.NewReader(text))
	cr.TrimLeadingSpace = true
	all, err := cr.ReadAll()
	if err != nil {
		return nil, nil, fmt.Errorf("parse csv: %w", err)
	}
	if len(all) < 2 {
		return nil, nil, fmt.Errorf("csv requires a header row and at least one data row")
	}
	if len(all)-1 > MaxCSVRows {
		return nil, nil, fmt.Errorf("csv exceeds maximum %d data rows", MaxCSVRows)
	}
	idx, err := mapRequiredHeaders(all[0], required)
	if err != nil {
		return nil, nil, err
	}
	return idx, all[1:], nil
}

func mapRequiredHeaders(header, required []string) (map[string]int, error) {
	idx := map[string]int{}
	for i, h := range header {
		idx[strings.ToLower(strings.TrimSpace(h))] = i
	}
	for _, req := range required {
		if _, ok := idx[req]; !ok {
			return nil, fmt.Errorf("missing required CSV header column %q", req)
		}
	}
	return idx, nil
}

func csvField(rec []string, idx map[string]int, name string) string {
	pos, ok := idx[name]
	if !ok || pos >= len(rec) {
		return ""
	}
	return strings.TrimSpace(rec[pos])
}

func emailDomainPart(addr string) (string, bool) {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 || strings.ContainsAny(addr, " \t\r\n") {
		return "", false
	}
	return strings.ToLower(addr[at+1:]), true
}

type parsedUserRow struct {
	email     string
	pass      string
	genPass   string
	dispName  string
	given     string
	surname   string
	quotaMB   uint64
	hasQuota  bool
	chgPasswd bool
}

func parseAndValidateUserRow(idx map[string]int, rec []string, opt CSVBulkOptions) (parsedUserRow, error) {
	email := strings.ToLower(csvField(rec, idx, "email"))
	dom, ok := emailDomainPart(email)
	if !ok {
		return parsedUserRow{}, fmt.Errorf("invalid email address %q", email)
	}
	if opt.AllowedDomain != nil && !opt.AllowedDomain(dom) {
		return parsedUserRow{}, fmt.Errorf("forbidden: domain %q outside scope", dom)
	}
	pass, genPass, err := resolveRowPassword(csvField(rec, idx, "password"), opt.MinPasswordLength)
	if err != nil {
		return parsedUserRow{}, err
	}
	qMB, hasQ, err := parseOptionalUint(csvField(rec, idx, "quota_mb"))
	if err != nil {
		return parsedUserRow{}, fmt.Errorf("invalid quota_mb: %w", err)
	}
	chg := genPass != "" || parseCSVBool(csvField(rec, idx, "chgpasswd"))
	return parsedUserRow{
		email:     email,
		pass:      pass,
		genPass:   genPass,
		dispName:  csvField(rec, idx, "display_name"),
		given:     csvField(rec, idx, "given_name"),
		surname:   csvField(rec, idx, "surname"),
		quotaMB:   qMB,
		hasQuota:  hasQ,
		chgPasswd: chg,
	}, nil
}

func resolveRowPassword(raw string, minLen int) (pass, gen string, err error) {
	if raw == "" {
		g, gErr := generateStrongPassword(max(minLen, genPasswordLength))
		return g, g, gErr
	}
	if len(raw) < minLen {
		return "", "", fmt.Errorf("password shorter than %d characters", minLen)
	}
	return raw, "", nil
}

func parseOptionalUint(raw string) (uint64, bool, error) {
	if raw == "" {
		return 0, false, nil
	}
	v, err := strconv.ParseUint(raw, 10, 32)
	return v, err == nil, err
}

func parseCSVBool(raw string) bool {
	switch strings.ToLower(raw) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func processUserCSVRow(dir BulkDirectory, rowNum int, idx map[string]int, rec []string, opt CSVBulkOptions) BulkRowResult {
	u, err := parseAndValidateUserRow(idx, rec, opt)
	if err != nil {
		return BulkRowResult{Row: rowNum, Target: csvField(rec, idx, "email"), Status: "error", Error: err.Error()}
	}
	if opt.DryRun {
		return BulkRowResult{Row: rowNum, Target: u.email, Status: "dry_run", GeneratedPassword: u.genPass}
	}
	if err := provisionCSVUser(dir, u, opt); err != nil {
		return BulkRowResult{Row: rowNum, Target: u.email, Status: "error", Error: err.Error()}
	}
	return BulkRowResult{Row: rowNum, Target: u.email, Status: "created", GeneratedPassword: u.genPass}
}

func provisionCSVUser(dir BulkDirectory, u parsedUserRow, opt CSVBulkOptions) error {
	props, err := directory.InitialContactProps(u.dispName, u.given, u.surname, "")
	if err != nil {
		return err
	}
	var maildir string
	if opt.MaildirFor != nil {
		maildir = opt.MaildirFor(u.email)
	}
	if _, err := dir.CreateUser(u.email, u.pass, maildir); err != nil {
		var shortErr *directory.PasswordTooShortError
		if errors.As(err, &shortErr) {
			return fmt.Errorf("password policy requires >= %d chars", shortErr.Min)
		}
		return err
	}
	if err := applyUserProvisionDetails(dir, u, props, maildir); err != nil {
		return err
	}
	return nil
}

func applyUserProvisionDetails(dir BulkDirectory, u parsedUserRow, props map[uint32]string, maildir string) error {
	if len(props) > 0 {
		if _, err := dir.SetUserProperties(u.email, props); err != nil {
			return err
		}
	}
	if u.chgPasswd {
		if _, err := dir.RequirePasswordChange(u.email, true); err != nil {
			return err
		}
	}
	if maildir != "" {
		if err := dir.EnsureMailbox(maildir); err != nil {
			return err
		}
		if u.hasQuota {
			// #nosec G115 -- parseOptionalUint parses bitSize 32, and quota in KiB fits u.quotaMB*1024 inside uint32
			return dir.SetQuota(maildir, objectstore.QuotaLimits{StorageKB: uint32(u.quotaMB) * 1024})
		}
	}
	return nil
}

func processAliasCSVRow(dir BulkDirectory, rowNum int, idx map[string]int, rec []string, opt CSVBulkOptions) BulkRowResult {
	alias := strings.ToLower(csvField(rec, idx, "alias"))
	mainAddr := strings.ToLower(csvField(rec, idx, "main"))
	domA, okA := emailDomainPart(alias)
	domM, okM := emailDomainPart(mainAddr)
	if !okA || !okM {
		return BulkRowResult{Row: rowNum, Target: alias, Status: "error", Error: "invalid alias or main email"}
	}
	if badDom, denied := outOfScopeDomain(opt.AllowedDomain, domA, domM); denied {
		return BulkRowResult{Row: rowNum, Target: alias, Status: "error", Error: fmt.Sprintf("forbidden: domain %q outside scope", badDom)}
	}
	if opt.DryRun {
		return BulkRowResult{Row: rowNum, Target: alias, Status: "dry_run"}
	}
	if err := dir.CreateAlias(alias, mainAddr); err != nil {
		return BulkRowResult{Row: rowNum, Target: alias, Status: "error", Error: err.Error()}
	}
	return BulkRowResult{Row: rowNum, Target: alias, Status: "created"}
}

func outOfScopeDomain(allowed func(string) bool, domains ...string) (string, bool) {
	if allowed == nil {
		return "", false
	}
	for _, dom := range domains {
		if !allowed(dom) {
			return dom, true
		}
	}
	return "", false
}

func generateStrongPassword(n int) (string, error) {
	const charset = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*"
	out := make([]byte, n)
	maxIdx := big.NewInt(int64(len(charset)))
	for i := range n {
		idx, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", err
		}
		out[i] = charset[idx.Int64()]
	}
	return string(out), nil
}
