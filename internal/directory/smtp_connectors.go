package directory

import (
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Supported SMTP connector types and bounds.
const (
	ConnectorOutboundPartner = "outbound_partner"
	ConnectorInboundPartner  = "inbound_partner"
	ConnectorDirectSend      = "direct_send"

	MaxSMTPConnectorNameLen    = 128
	MaxSMTPConnectorPriority   = 10000
	MaxSMTPConnectorListLen    = 200
	MaxSMTPConnectorHourlyCap  = 1_000_000
	smtpConnectorUsageKeepSecs = 48 * 3600
)

var (
	// ErrInvalidSMTPConnector reports a malformed or unsafe SMTP connector definition.
	ErrInvalidSMTPConnector = errors.New("directory: invalid SMTP connector configuration")
	// ErrSMTPConnectorNotFound reports that no connector exists with the requested ID.
	ErrSMTPConnectorNotFound = errors.New("directory: SMTP connector not found")
	// ErrSMTPConnectorCertRejected reports a missing or unpinned TLS peer certificate.
	ErrSMTPConnectorCertRejected = errors.New("directory: peer TLS certificate does not match connector pin")
)

// SMTPConnector defines one partner or Direct Send SMTP connector policy.
// SmarthostPassword is never serialized to JSON responses.
type SMTPConnector struct {
	ID                 int64    `json:"id"`
	Name               string   `json:"name"`
	ConnectorType      string   `json:"connector_type"`
	Enabled            bool     `json:"enabled"`
	Priority           int      `json:"priority"`
	OrgID              int64    `json:"org_id"`
	DomainID           int64    `json:"domain_id"`
	DomainName         string   `json:"domain_name,omitempty"`
	MatchDomains       []string `json:"match_domains"`
	SourceCIDRs        []string `json:"source_cidrs"`
	AllowedSenders     []string `json:"allowed_senders"`
	AllowedRecipients  []string `json:"allowed_recipients"`
	SmarthostHost      string   `json:"smarthost_host"`
	SmarthostPort      int      `json:"smarthost_port"`
	SmarthostEncrypt   string   `json:"smarthost_encryption"`
	SmarthostUsername  string   `json:"smarthost_username"`
	SmarthostPassword  string   `json:"-"`
	PasswordSet        bool     `json:"password_set"`
	RequireTLS         bool     `json:"require_tls"`
	RequireAuth        bool     `json:"require_auth"`
	RequireCert        bool     `json:"require_cert"`
	CertFingerprints   []string `json:"cert_fingerprints"`
	CertSANs           []string `json:"cert_sans"`
	AllowExternalRelay bool     `json:"allow_external_relay"`
	HourlyQuota        int      `json:"hourly_quota"`
	Note               string   `json:"note"`
	CreatedAt          int64    `json:"created_at"`
	UpdatedAt          int64    `json:"updated_at"`
}

// SMTPConnectorInput carries create/update inputs for one SMTP connector.
// KeepExistingPassword preserves the stored wrapped secret on update when SmarthostPassword is empty.
type SMTPConnectorInput struct {
	Name                 string   `json:"name"`
	ConnectorType        string   `json:"connector_type"`
	Enabled              bool     `json:"enabled"`
	Priority             int      `json:"priority"`
	OrgID                int64    `json:"org_id"`
	DomainID             int64    `json:"domain_id"`
	MatchDomains         []string `json:"match_domains"`
	SourceCIDRs          []string `json:"source_cidrs"`
	AllowedSenders       []string `json:"allowed_senders"`
	AllowedRecipients    []string `json:"allowed_recipients"`
	SmarthostHost        string   `json:"smarthost_host"`
	SmarthostPort        int      `json:"smarthost_port"`
	SmarthostEncrypt     string   `json:"smarthost_encryption"`
	SmarthostUsername    string   `json:"smarthost_username"`
	SmarthostPassword    string   `json:"smarthost_password,omitempty"`
	KeepExistingPassword bool     `json:"keep_existing_password,omitempty"`
	RequireTLS           bool     `json:"require_tls"`
	RequireAuth          bool     `json:"require_auth"`
	RequireCert          bool     `json:"require_cert"`
	CertFingerprints     []string `json:"cert_fingerprints"`
	CertSANs             []string `json:"cert_sans"`
	AllowExternalRelay   bool     `json:"allow_external_relay"`
	HourlyQuota          int      `json:"hourly_quota"`
	Note                 string   `json:"note"`
}

// ValidSMTPConnectorType reports whether t is a supported SMTP connector kind.
func ValidSMTPConnectorType(t string) bool {
	switch t {
	case ConnectorOutboundPartner, ConnectorInboundPartner, ConnectorDirectSend:
		return true
	default:
		return false
	}
}

func normalizeDomainList(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(entry), "."))
		if clean == "" {
			continue
		}
		check := clean
		if strings.HasPrefix(clean, "*.") {
			check = strings.TrimPrefix(clean, "*.")
		}
		if check == "" || !strings.Contains(check, ".") || strings.Contains(check, "*") || !validHost(check) {
			return nil, fmt.Errorf("%w: invalid domain pattern %q", ErrInvalidSMTPConnector, entry)
		}
		if !slices.Contains(out, clean) {
			out = append(out, clean)
		}
	}
	if len(out) > MaxSMTPConnectorListLen {
		return nil, fmt.Errorf("%w: domain list exceeds %d entries", ErrInvalidSMTPConnector, MaxSMTPConnectorListLen)
	}
	return out, nil
}

func normalizeCIDRList(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		clean := strings.TrimSpace(entry)
		if clean == "" {
			continue
		}
		prefix, err := parseAddrOrPrefix(clean)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid IP/CIDR %q", ErrInvalidSMTPConnector, entry)
		}
		norm := prefix.Masked().String()
		if !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	if len(out) > MaxSMTPConnectorListLen {
		return nil, fmt.Errorf("%w: CIDR list exceeds %d entries", ErrInvalidSMTPConnector, MaxSMTPConnectorListLen)
	}
	return out, nil
}

func parseAddrOrPrefix(raw string) (netip.Prefix, error) {
	if strings.Contains(raw, "/") {
		return netip.ParsePrefix(raw)
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func normalizeFingerprintList(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		clean := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(entry), ":", ""), " ", ""))
		if clean == "" {
			continue
		}
		if len(clean) != sha256.Size*2 {
			return nil, fmt.Errorf("%w: invalid SHA-256 fingerprint %q", ErrInvalidSMTPConnector, entry)
		}
		if _, err := hex.DecodeString(clean); err != nil {
			return nil, fmt.Errorf("%w: invalid hex fingerprint %q", ErrInvalidSMTPConnector, entry)
		}
		if !slices.Contains(out, clean) {
			out = append(out, clean)
		}
	}
	if len(out) > MaxSMTPConnectorListLen {
		return nil, fmt.Errorf("%w: fingerprint list exceeds %d entries", ErrInvalidSMTPConnector, MaxSMTPConnectorListLen)
	}
	return out, nil
}

func normalizeSenderList(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		clean := strings.ToLower(strings.TrimSpace(entry))
		if clean == "" {
			continue
		}
		if strings.HasPrefix(clean, "@") {
			if !strings.Contains(clean[1:], ".") || !validHost(clean[1:]) {
				return nil, fmt.Errorf("%w: invalid sender domain %q", ErrInvalidSMTPConnector, entry)
			}
		} else if !strings.Contains(clean, "@") || strings.ContainsAny(clean, " \t\r\n<>") {
			return nil, fmt.Errorf("%w: invalid sender entry %q", ErrInvalidSMTPConnector, entry)
		}
		if !slices.Contains(out, clean) {
			out = append(out, clean)
		}
	}
	if len(out) > MaxSMTPConnectorListLen {
		return nil, fmt.Errorf("%w: sender list exceeds %d entries", ErrInvalidSMTPConnector, MaxSMTPConnectorListLen)
	}
	return out, nil
}

func validateConnectorScalarFields(in SMTPConnectorInput) error {
	if len(in.Name) == 0 || len(in.Name) > MaxSMTPConnectorNameLen || !ValidSMTPConnectorType(in.ConnectorType) {
		return fmt.Errorf("%w: name or connector_type invalid", ErrInvalidSMTPConnector)
	}
	if in.Priority < 0 || in.Priority > MaxSMTPConnectorPriority || in.HourlyQuota < 0 || in.HourlyQuota > MaxSMTPConnectorHourlyCap {
		return fmt.Errorf("%w: priority or hourly_quota out of range", ErrInvalidSMTPConnector)
	}
	return validateConnectorEncAndScope(in)
}

func validateConnectorEncAndScope(in SMTPConnectorInput) error {
	if !validGatewayEncryption(in.SmarthostEncrypt) {
		return fmt.Errorf("%w: unknown smarthost_encryption %q", ErrInvalidSMTPConnector, in.SmarthostEncrypt)
	}
	if in.OrgID < 0 || in.DomainID < 0 {
		return fmt.Errorf("%w: negative scope ID", ErrInvalidSMTPConnector)
	}
	return nil
}

func normalizeSMTPConnectorInput(in SMTPConnectorInput) (SMTPConnectorInput, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.ConnectorType = strings.ToLower(strings.TrimSpace(in.ConnectorType))
	in.SmarthostHost = strings.TrimSpace(in.SmarthostHost)
	in.SmarthostEncrypt = strings.ToLower(strings.TrimSpace(in.SmarthostEncrypt))
	if in.SmarthostEncrypt == "" {
		in.SmarthostEncrypt = GatewaySTARTTLS
	}
	in.Note = trimTo(in.Note, 255)
	if err := validateConnectorScalarFields(in); err != nil {
		return SMTPConnectorInput{}, err
	}
	return normalizeConnectorListsAndRules(in)
}

func normalizeConnectorListsAndRules(in SMTPConnectorInput) (SMTPConnectorInput, error) {
	var err error
	if in.MatchDomains, err = normalizeDomainList(in.MatchDomains); err != nil {
		return SMTPConnectorInput{}, err
	}
	if in.SourceCIDRs, err = normalizeCIDRList(in.SourceCIDRs); err != nil {
		return SMTPConnectorInput{}, err
	}
	if in.AllowedSenders, err = normalizeSenderList(in.AllowedSenders); err != nil {
		return SMTPConnectorInput{}, err
	}
	if in.AllowedRecipients, err = normalizeDomainList(in.AllowedRecipients); err != nil {
		return SMTPConnectorInput{}, err
	}
	if in.CertFingerprints, err = normalizeFingerprintList(in.CertFingerprints); err != nil {
		return SMTPConnectorInput{}, err
	}
	if in.CertSANs, err = normalizeDomainList(in.CertSANs); err != nil {
		return SMTPConnectorInput{}, err
	}
	return in, validateConnectorPolicyRules(in)
}

func validateConnectorPolicyRules(in SMTPConnectorInput) error {
	if in.RequireCert && len(in.CertFingerprints) == 0 && len(in.CertSANs) == 0 {
		return fmt.Errorf("%w: require_cert needs at least one cert_fingerprints or cert_sans entry", ErrInvalidSMTPConnector)
	}
	if in.SmarthostHost != "" && (!validHost(in.SmarthostHost) || in.SmarthostPort <= 0 || in.SmarthostPort > 65535) {
		return fmt.Errorf("%w: invalid smarthost host or port", ErrInvalidSMTPConnector)
	}
	return validateConnectorTypeRules(in)
}

func validateConnectorTypeRules(in SMTPConnectorInput) error {
	switch in.ConnectorType {
	case ConnectorOutboundPartner:
		if len(in.MatchDomains) == 0 {
			return fmt.Errorf("%w: outbound_partner requires match_domains", ErrInvalidSMTPConnector)
		}
	case ConnectorInboundPartner:
		if len(in.SourceCIDRs) == 0 && len(in.MatchDomains) == 0 {
			return fmt.Errorf("%w: inbound_partner requires source_cidrs or match_domains", ErrInvalidSMTPConnector)
		}
	case ConnectorDirectSend:
		return validateDirectSendRules(in)
	}
	return nil
}

func validateDirectSendRules(in SMTPConnectorInput) error {
	if !in.RequireAuth && len(in.SourceCIDRs) == 0 {
		return fmt.Errorf("%w: anonymous direct_send requires source_cidrs", ErrInvalidSMTPConnector)
	}
	if in.AllowExternalRelay && len(in.AllowedRecipients) == 0 {
		return fmt.Errorf("%w: direct_send with allow_external_relay requires allowed_recipients", ErrInvalidSMTPConnector)
	}
	return nil
}

// MatchConnectorDomain matches domain against an exact hostname or "*.suffix" wildcard.
func MatchConnectorDomain(pattern, domain string) bool {
	p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if p == "" || d == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suffix := strings.TrimPrefix(p, "*.")
		return d == suffix || strings.HasSuffix(d, "."+suffix)
	}
	return d == p
}

// MatchConnectorCIDR reports whether remoteIP falls inside any configured IP/CIDR entry.
func MatchConnectorCIDR(cidrs []string, remoteIP string) bool {
	if len(cidrs) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(remoteIP))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, entry := range cidrs {
		pfx, pErr := parseAddrOrPrefix(entry)
		if pErr == nil && pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// VerifyPinnedCertificate enforces SHA-256 leaf fingerprint and/or DNS SAN pinning.
func VerifyPinnedCertificate(certs []*x509.Certificate, fingerprints, sans []string, requireCert bool) error {
	if !requireCert {
		return nil
	}
	if len(certs) == 0 || certs[0] == nil {
		return fmt.Errorf("%w: no peer certificate presented", ErrSMTPConnectorCertRejected)
	}
	leaf := certs[0]
	if len(fingerprints) > 0 {
		sum := sha256.Sum256(leaf.Raw)
		got := hex.EncodeToString(sum[:])
		if !slices.Contains(fingerprints, got) {
			return fmt.Errorf("%w: fingerprint mismatch", ErrSMTPConnectorCertRejected)
		}
	}
	if len(sans) > 0 && !certMatchesAnySAN(leaf, sans) {
		return fmt.Errorf("%w: SAN mismatch", ErrSMTPConnectorCertRejected)
	}
	return nil
}

func certMatchesAnySAN(leaf *x509.Certificate, allowed []string) bool {
	for _, dns := range leaf.DNSNames {
		for _, pat := range allowed {
			if MatchConnectorDomain(pat, dns) {
				return true
			}
		}
	}
	return false
}

func marshalConnectorList(items []string) string {
	if items == nil {
		items = []string{}
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func unmarshalConnectorList(raw string) []string {
	out := []string{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []string{}
	}
	return out
}

const smtpConnectorSelectCols = `
	c.id, c.name, c.connector_type, c.enabled, c.priority, c.org_id, c.domain_id, COALESCE(d.domainname, ''),
	c.match_domains_json, c.source_cidrs_json, c.allowed_senders_json, c.allowed_recipients_json,
	c.smarthost_host, c.smarthost_port, c.smarthost_encryption, c.smarthost_username, c.smarthost_password,
	c.require_tls, c.require_auth, c.require_cert, c.cert_fingerprints_json, c.cert_sans_json,
	c.allow_external_relay, c.hourly_quota, c.note, c.created_at, c.updated_at`

func (d *SQLDirectory) scanSMTPConnector(scan func(dest ...any) error) (SMTPConnector, error) {
	var c SMTPConnector
	var en, reqTLS, reqAuth, reqCert, allowExt int
	var matchJSON, cidrJSON, sendJSON, rcptJSON, fpJSON, sanJSON, storedPass string
	err := scan(
		&c.ID, &c.Name, &c.ConnectorType, &en, &c.Priority, &c.OrgID, &c.DomainID, &c.DomainName,
		&matchJSON, &cidrJSON, &sendJSON, &rcptJSON,
		&c.SmarthostHost, &c.SmarthostPort, &c.SmarthostEncrypt, &c.SmarthostUsername, &storedPass,
		&reqTLS, &reqAuth, &reqCert, &fpJSON, &sanJSON,
		&allowExt, &c.HourlyQuota, &c.Note, &c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		return SMTPConnector{}, err
	}
	c.Enabled = en != 0
	c.RequireTLS = reqTLS != 0
	c.RequireAuth = reqAuth != 0
	c.RequireCert = reqCert != 0
	c.AllowExternalRelay = allowExt != 0
	c.MatchDomains = unmarshalConnectorList(matchJSON)
	c.SourceCIDRs = unmarshalConnectorList(cidrJSON)
	c.AllowedSenders = unmarshalConnectorList(sendJSON)
	c.AllowedRecipients = unmarshalConnectorList(rcptJSON)
	c.CertFingerprints = unmarshalConnectorList(fpJSON)
	c.CertSANs = unmarshalConnectorList(sanJSON)
	if storedPass != "" {
		unwrapped, uErr := d.unwrapKey(wrapGateway, storedPass)
		if uErr != nil {
			return SMTPConnector{}, uErr
		}
		c.SmarthostPassword = unwrapped.plain
		c.PasswordSet = unwrapped.plain != ""
	}
	return c, nil
}

// ListSMTPConnectors returns stored connectors optionally filtered by connector_type.
func (d *SQLDirectory) ListSMTPConnectors(connectorType string) (out []SMTPConnector, err error) {
	out = []SMTPConnector{}
	q := `SELECT ` + smtpConnectorSelectCols + ` FROM smtp_connectors c LEFT JOIN domains d ON d.id = c.domain_id`
	args := []any{}
	if t := strings.ToLower(strings.TrimSpace(connectorType)); t != "" {
		q += ` WHERE c.connector_type = ?`
		args = append(args, t)
	}
	q += ` ORDER BY c.priority ASC, c.id ASC`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, sErr := d.scanSMTPConnector(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ListActiveSMTPConnectors returns enabled connectors ordered by priority for live MTA/relay polls.
func (d *SQLDirectory) ListActiveSMTPConnectors() (out []SMTPConnector, err error) {
	out = []SMTPConnector{}
	q := `SELECT ` + smtpConnectorSelectCols + `
		FROM smtp_connectors c
		LEFT JOIN domains d ON d.id = c.domain_id
		WHERE c.enabled = 1
		ORDER BY c.priority ASC, c.id ASC`
	rows, err := d.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, sErr := d.scanSMTPConnector(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetSMTPConnector returns one SMTP connector by ID.
func (d *SQLDirectory) GetSMTPConnector(id int64) (SMTPConnector, bool, error) {
	row := d.db.QueryRow(
		`SELECT `+smtpConnectorSelectCols+` FROM smtp_connectors c LEFT JOIN domains d ON d.id = c.domain_id WHERE c.id = ?`,
		id,
	)
	item, err := d.scanSMTPConnector(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return SMTPConnector{}, false, nil
	}
	if err != nil {
		return SMTPConnector{}, false, err
	}
	return item, true, nil
}

// CreateSMTPConnector validates and inserts a new SMTP connector.
func (d *SQLDirectory) CreateSMTPConnector(in SMTPConnectorInput) (SMTPConnector, error) {
	norm, err := normalizeSMTPConnectorInput(in)
	if err != nil {
		return SMTPConnector{}, err
	}
	wrapped, err := d.wrapKey(wrapGateway, norm.SmarthostPassword)
	if err != nil {
		return SMTPConnector{}, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO smtp_connectors (
		   name, connector_type, enabled, priority, org_id, domain_id,
		   match_domains_json, source_cidrs_json, allowed_senders_json, allowed_recipients_json,
		   smarthost_host, smarthost_port, smarthost_encryption, smarthost_username, smarthost_password,
		   require_tls, require_auth, require_cert, cert_fingerprints_json, cert_sans_json,
		   allow_external_relay, hourly_quota, note, created_at, updated_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		norm.Name, norm.ConnectorType, boolInt(norm.Enabled), norm.Priority, norm.OrgID, norm.DomainID,
		marshalConnectorList(norm.MatchDomains), marshalConnectorList(norm.SourceCIDRs),
		marshalConnectorList(norm.AllowedSenders), marshalConnectorList(norm.AllowedRecipients),
		norm.SmarthostHost, norm.SmarthostPort, norm.SmarthostEncrypt, norm.SmarthostUsername, wrapped,
		boolInt(norm.RequireTLS), boolInt(norm.RequireAuth), boolInt(norm.RequireCert),
		marshalConnectorList(norm.CertFingerprints), marshalConnectorList(norm.CertSANs),
		boolInt(norm.AllowExternalRelay), norm.HourlyQuota, norm.Note, now, now,
	)
	if err != nil {
		return SMTPConnector{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return SMTPConnector{}, err
	}
	created, found, err := d.GetSMTPConnector(id)
	if err != nil || !found {
		return SMTPConnector{}, fmt.Errorf("directory: created smtp connector missing: %w", err)
	}
	return created, nil
}

// UpdateSMTPConnector validates and updates an existing SMTP connector.
func (d *SQLDirectory) UpdateSMTPConnector(id int64, in SMTPConnectorInput) (SMTPConnector, bool, error) {
	cur, found, err := d.GetSMTPConnector(id)
	if err != nil || !found {
		return SMTPConnector{}, false, err
	}
	norm, err := normalizeSMTPConnectorInput(in)
	if err != nil {
		return SMTPConnector{}, false, err
	}
	plainPass := norm.SmarthostPassword
	if plainPass == "" && norm.KeepExistingPassword {
		plainPass = cur.SmarthostPassword
	}
	wrapped, err := d.wrapKey(wrapGateway, plainPass)
	if err != nil {
		return SMTPConnector{}, false, err
	}
	_, err = d.db.Exec(
		`UPDATE smtp_connectors SET
		   name = ?, connector_type = ?, enabled = ?, priority = ?, org_id = ?, domain_id = ?,
		   match_domains_json = ?, source_cidrs_json = ?, allowed_senders_json = ?, allowed_recipients_json = ?,
		   smarthost_host = ?, smarthost_port = ?, smarthost_encryption = ?, smarthost_username = ?, smarthost_password = ?,
		   require_tls = ?, require_auth = ?, require_cert = ?, cert_fingerprints_json = ?, cert_sans_json = ?,
		   allow_external_relay = ?, hourly_quota = ?, note = ?, updated_at = ?
		 WHERE id = ?`,
		norm.Name, norm.ConnectorType, boolInt(norm.Enabled), norm.Priority, norm.OrgID, norm.DomainID,
		marshalConnectorList(norm.MatchDomains), marshalConnectorList(norm.SourceCIDRs),
		marshalConnectorList(norm.AllowedSenders), marshalConnectorList(norm.AllowedRecipients),
		norm.SmarthostHost, norm.SmarthostPort, norm.SmarthostEncrypt, norm.SmarthostUsername, wrapped,
		boolInt(norm.RequireTLS), boolInt(norm.RequireAuth), boolInt(norm.RequireCert),
		marshalConnectorList(norm.CertFingerprints), marshalConnectorList(norm.CertSANs),
		boolInt(norm.AllowExternalRelay), norm.HourlyQuota, norm.Note, time.Now().Unix(), id,
	)
	if err != nil {
		return SMTPConnector{}, false, err
	}
	updated, exists, err := d.GetSMTPConnector(id)
	return updated, exists, err
}

// DeleteSMTPConnector removes one connector and its usage buckets.
func (d *SQLDirectory) DeleteSMTPConnector(id int64) (bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(`DELETE FROM smtp_connector_usage WHERE connector_id = ?`, id); err != nil {
		return false, err
	}
	res, err := tx.Exec(`DELETE FROM smtp_connectors WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n > 0, nil
}

// ConsumeSMTPConnectorQuota atomically checks and increments hourly Direct Send usage.
func (d *SQLDirectory) ConsumeSMTPConnectorQuota(id int64, limit int, now time.Time) (allowed bool, err error) {
	if limit <= 0 {
		return true, nil
	}
	bucket := now.UTC().Unix() / 3600 * 3600
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(
		`INSERT IGNORE INTO smtp_connector_usage (connector_id, hour_bucket, sent_count) VALUES (?, ?, 0)`,
		id, bucket,
	); err != nil {
		return false, err
	}
	res, err := tx.Exec(
		`UPDATE smtp_connector_usage SET sent_count = sent_count + 1
		  WHERE connector_id = ? AND hour_bucket = ? AND sent_count < ?`,
		id, bucket, limit,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if _, pErr := tx.Exec(`DELETE FROM smtp_connector_usage WHERE hour_bucket < ?`, bucket-smtpConnectorUsageKeepSecs); pErr != nil {
		return false, pErr
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n > 0, nil
}
