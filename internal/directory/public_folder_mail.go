package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// PublicFolderMailConfig stores SMTP routing, alias, Send As, and delivery policy
// settings for one mail-enabled public folder.
type PublicFolderMailConfig struct {
	ID               int64    `json:"id"`
	DomainID         int64    `json:"domain_id"`
	DomainName       string   `json:"domain"`
	FolderID         int64    `json:"folder_id"`
	PrimaryEmail     string   `json:"primary_email"`
	DisplayName      string   `json:"display_name,omitempty"`
	Aliases          []string `json:"aliases"`
	Enabled          bool     `json:"enabled"`
	RequireAuth      bool     `json:"require_auth"`
	HiddenFromGAL    bool     `json:"hidden_from_gal"`
	CopySentToFolder bool     `json:"copy_sent_to_folder"`
	SendAsUsers      []string `json:"send_as_users"`
	CreatedAt        int64    `json:"created_at"`
	UpdatedAt        int64    `json:"updated_at"`
}

// PublicFolderMailResolver resolves mail-enabled public folder addresses for MTA delivery.
type PublicFolderMailResolver interface {
	ResolvePublicFolderMail(addr string) (PublicFolderMailConfig, bool, error)
}

// PublicFolderMailSendAs checks explicit Send As grants for mail-enabled public folders.
type PublicFolderMailSendAs interface {
	CheckPublicFolderSendAs(caller, addr string, callerIDs []string) (PublicFolderMailConfig, bool, error)
	ListSendAsPublicFolders(caller string, callerIDs []string) ([]PublicFolderMailConfig, error)
}

// PublicFolderMailStore is the optional directory capability backing Admin/CLI/MCP management.
type PublicFolderMailStore interface {
	ListPublicFolderMailConfigs(domainName string) ([]PublicFolderMailConfig, error)
	GetPublicFolderMailConfig(domainName string, folderID int64) (PublicFolderMailConfig, bool, error)
	SetPublicFolderMailConfig(in PublicFolderMailConfig) (PublicFolderMailConfig, error)
	DeletePublicFolderMailConfig(domainName string, folderID int64) (bool, error)
	ResolvePublicFolderMail(addr string) (PublicFolderMailConfig, bool, error)
}

// ValidatePublicFolderMailConfig normalizes and validates fields before persistence.
func ValidatePublicFolderMailConfig(in PublicFolderMailConfig) (PublicFolderMailConfig, error) {
	in.DomainName = strings.ToLower(strings.TrimSpace(in.DomainName))
	in.PrimaryEmail = strings.ToLower(strings.TrimSpace(in.PrimaryEmail))
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	if in.DomainName == "" || ValidateDomain(in.DomainName) != nil {
		return PublicFolderMailConfig{}, errors.New("directory: valid domain is required")
	}
	if in.FolderID < 256 {
		return PublicFolderMailConfig{}, errors.New("directory: structural public folder cannot be mail-enabled")
	}
	if err := validRoutableAddress(in.PrimaryEmail, "public folder primary email"); err != nil {
		return PublicFolderMailConfig{}, err
	}
	if anyControlBreak(in.DisplayName, in.PrimaryEmail) {
		return PublicFolderMailConfig{}, errors.New("directory: control characters not allowed in public folder mail config")
	}
	aliases, err := normalizeUniquePFAddrs(in.Aliases, in.PrimaryEmail, "public folder alias")
	if err != nil {
		return PublicFolderMailConfig{}, err
	}
	sendAs, err := normalizeUniquePFAddrs(in.SendAsUsers, "", "send-as user")
	if err != nil {
		return PublicFolderMailConfig{}, err
	}
	in.Aliases = aliases
	in.SendAsUsers = sendAs
	return in, nil
}

func normalizeUniquePFAddrs(raw []string, skip, label string) ([]string, error) {
	out := make([]string, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	if skip != "" {
		seen[skip] = true
	}
	for _, item := range raw {
		clean := strings.ToLower(strings.TrimSpace(item))
		if clean == "" || seen[clean] {
			continue
		}
		if err := validRoutableAddress(clean, label); err != nil {
			return nil, err
		}
		seen[clean] = true
		out = append(out, clean)
	}
	return out, nil
}

// ListPublicFolderMailConfigs returns every mail-enabled config belonging to domainName.
func (d *SQLDirectory) ListPublicFolderMailConfigs(domainName string) (out []PublicFolderMailConfig, err error) {
	dom := strings.ToLower(strings.TrimSpace(domainName))
	rows, err := d.db.Query(`
		SELECT c.id, c.domain_id, d.domainname, c.folder_id, c.primary_email, c.display_name,
		       c.enabled, c.require_auth, c.hidden_from_gal, c.copy_sent_to_folder,
		       c.send_as_users_json, c.created_at, c.updated_at
		  FROM public_folder_mail_configs c
		  JOIN domains d ON d.id = c.domain_id
		 WHERE d.domainname = ?
		 ORDER BY c.folder_id ASC`, dom)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []PublicFolderMailConfig{}
	for rows.Next() {
		cfg, sErr := scanPFMailConfig(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, cfg)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		aliases, aErr := d.listPFMailAliases(out[i].ID)
		if aErr != nil {
			return nil, aErr
		}
		out[i].Aliases = aliases
	}
	return out, nil
}

// GetPublicFolderMailConfig loads one folder's mail config by domain and folder ID.
func (d *SQLDirectory) GetPublicFolderMailConfig(domainName string, folderID int64) (PublicFolderMailConfig, bool, error) {
	dom := strings.ToLower(strings.TrimSpace(domainName))
	row := d.db.QueryRow(`
		SELECT c.id, c.domain_id, d.domainname, c.folder_id, c.primary_email, c.display_name,
		       c.enabled, c.require_auth, c.hidden_from_gal, c.copy_sent_to_folder,
		       c.send_as_users_json, c.created_at, c.updated_at
		  FROM public_folder_mail_configs c
		  JOIN domains d ON d.id = c.domain_id
		 WHERE d.domainname = ? AND c.folder_id = ?`, dom, folderID)
	cfg, err := scanPFMailConfig(row)
	if errors.Is(err, sql.ErrNoRows) {
		return PublicFolderMailConfig{}, false, nil
	}
	if err != nil {
		return PublicFolderMailConfig{}, false, err
	}
	aliases, err := d.listPFMailAliases(cfg.ID)
	if err != nil {
		return PublicFolderMailConfig{}, false, err
	}
	cfg.Aliases = aliases
	return cfg, true, nil
}

// ResolvePublicFolderMail resolves an email address (primary, alias, or active domain alias)
// to an enabled mail-enabled public folder config.
func (d *SQLDirectory) ResolvePublicFolderMail(addr string) (PublicFolderMailConfig, bool, error) {
	clean := strings.ToLower(strings.TrimSpace(addr))
	if clean == "" || !strings.Contains(clean, "@") {
		return PublicFolderMailConfig{}, false, nil
	}
	cfg, found, err := d.resolvePFMailDirect(clean)
	if err != nil || found {
		return cfg, found, err
	}
	rewritten, ok, rErr := d.rewriteDomainAlias(clean)
	if rErr != nil || !ok {
		return PublicFolderMailConfig{}, false, rErr
	}
	return d.resolvePFMailDirect(rewritten)
}

func (d *SQLDirectory) resolvePFMailDirect(addr string) (PublicFolderMailConfig, bool, error) {
	row := d.db.QueryRow(`
		SELECT c.id, c.domain_id, d.domainname, c.folder_id, c.primary_email, c.display_name,
		       c.enabled, c.require_auth, c.hidden_from_gal, c.copy_sent_to_folder,
		       c.send_as_users_json, c.created_at, c.updated_at
		  FROM public_folder_mail_configs c
		  JOIN domains d ON d.id = c.domain_id
		  LEFT JOIN public_folder_mail_aliases a ON a.config_id = c.id
		 WHERE c.enabled = 1 AND d.domain_status = 0
		   AND (c.primary_email = ? OR a.address = ?)
		 LIMIT 1`, addr, addr)
	cfg, err := scanPFMailConfig(row)
	if errors.Is(err, sql.ErrNoRows) {
		return PublicFolderMailConfig{}, false, nil
	}
	if err != nil {
		return PublicFolderMailConfig{}, false, err
	}
	aliases, err := d.listPFMailAliases(cfg.ID)
	if err != nil {
		return PublicFolderMailConfig{}, false, err
	}
	cfg.Aliases = aliases
	return cfg, true, nil
}

// SetPublicFolderMailConfig validates addresses, domain/org scoping, and global uniqueness,
// then upserts the config and replaces its aliases in a single transaction.
func (d *SQLDirectory) SetPublicFolderMailConfig(in PublicFolderMailConfig) (out PublicFolderMailConfig, err error) {
	cfg, err := ValidatePublicFolderMailConfig(in)
	if err != nil {
		return PublicFolderMailConfig{}, err
	}
	domID, err := d.domainIDByName(cfg.DomainName)
	if err != nil {
		return PublicFolderMailConfig{}, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return PublicFolderMailConfig{}, err
	}
	defer rollbackTx(tx, &err)

	existingID, err := lookupExistingPFMailID(tx, domID, cfg.FolderID)
	if err != nil {
		return PublicFolderMailConfig{}, err
	}
	if err := checkPFMailAddresses(tx, cfg, domID, existingID); err != nil {
		return PublicFolderMailConfig{}, err
	}
	cfgID, err := upsertPFMailRow(tx, cfg, domID, existingID)
	if err != nil {
		return PublicFolderMailConfig{}, err
	}
	if err := replacePFMailAliases(tx, cfgID, cfg.Aliases); err != nil {
		return PublicFolderMailConfig{}, err
	}
	if err = tx.Commit(); err != nil {
		return PublicFolderMailConfig{}, err
	}
	saved, _, err := d.GetPublicFolderMailConfig(cfg.DomainName, cfg.FolderID)
	return saved, err
}

func (d *SQLDirectory) domainIDByName(domainName string) (int64, error) {
	var domID int64
	err := d.db.QueryRow(`SELECT id FROM domains WHERE domainname = ?`, domainName).Scan(&domID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("directory: domain %q not found", domainName)
	}
	return domID, err
}

func lookupExistingPFMailID(tx *sql.Tx, domainID, folderID int64) (int64, error) {
	var id int64
	err := tx.QueryRow(`SELECT id FROM public_folder_mail_configs WHERE domain_id = ? AND folder_id = ?`, domainID, folderID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

func checkPFMailAddresses(tx *sql.Tx, cfg PublicFolderMailConfig, domainID, existingID int64) error {
	all := append([]string{cfg.PrimaryEmail}, cfg.Aliases...)
	for _, addr := range all {
		if err := checkDomainInSameOrg(tx, AddressDomain(addr), domainID); err != nil {
			return err
		}
		if err := checkPFAddressAvailable(tx, addr, existingID); err != nil {
			return err
		}
	}
	return nil
}

func checkDomainInSameOrg(q rowQuerier, addrDomain string, targetDomainID int64) error {
	var one int
	err := q.QueryRow(`
		SELECT 1 FROM domains a, domains t
		 WHERE a.domainname = ? AND t.id = ?
		   AND (a.id = t.id OR (a.org_id <> 0 AND a.org_id = t.org_id))`,
		strings.ToLower(strings.TrimSpace(addrDomain)), targetDomainID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %s is outside the folder's organization", ErrAliasNotLocal, addrDomain)
	}
	return err
}

func checkPFAddressAvailable(q rowQuerier, addr string, excludeCfgID int64) error {
	var kind string
	err := q.QueryRow(`
SELECT 'an account' FROM users WHERE username = ?
UNION
SELECT 'an alternative name' FROM altnames WHERE altname = ?
UNION
SELECT 'an alias' FROM aliases WHERE aliasname = ? AND (expires_at = 0 OR expires_at > ?)
UNION
SELECT 'a masked email' FROM masked_emails WHERE email = ?
UNION
SELECT 'a spam trap' FROM spam_traps WHERE address = ?
UNION
SELECT 'a public folder address' FROM public_folder_mail_configs WHERE primary_email = ? AND id <> ?
UNION
SELECT 'a public folder alias' FROM public_folder_mail_aliases WHERE address = ? AND config_id <> ?
LIMIT 1`,
		addr, addr, addr, time.Now().Unix(), addr, addr, addr, excludeCfgID, addr, excludeCfgID).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("directory: %s is already %s", addr, kind)
}

func upsertPFMailRow(tx *sql.Tx, cfg PublicFolderMailConfig, domID, existingID int64) (int64, error) {
	sendAsBytes, err := json.Marshal(cfg.SendAsUsers)
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC().Unix()
	if existingID > 0 {
		if _, err := tx.Exec(`
			UPDATE public_folder_mail_configs
			   SET primary_email = ?, display_name = ?, enabled = ?, require_auth = ?,
			       hidden_from_gal = ?, copy_sent_to_folder = ?, send_as_users_json = ?, updated_at = ?
			 WHERE id = ?`,
			cfg.PrimaryEmail, cfg.DisplayName, boolToInt(cfg.Enabled), boolToInt(cfg.RequireAuth),
			boolToInt(cfg.HiddenFromGAL), boolToInt(cfg.CopySentToFolder), string(sendAsBytes), now, existingID); err != nil {
			return 0, err
		}
		return existingID, nil
	}
	res, err := tx.Exec(`
		INSERT INTO public_folder_mail_configs (
			domain_id, folder_id, primary_email, display_name, enabled, require_auth,
			hidden_from_gal, copy_sent_to_folder, send_as_users_json, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		domID, cfg.FolderID, cfg.PrimaryEmail, cfg.DisplayName, boolToInt(cfg.Enabled), boolToInt(cfg.RequireAuth),
		boolToInt(cfg.HiddenFromGAL), boolToInt(cfg.CopySentToFolder), string(sendAsBytes), now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func replacePFMailAliases(tx *sql.Tx, cfgID int64, aliases []string) error {
	if _, err := tx.Exec(`DELETE FROM public_folder_mail_aliases WHERE config_id = ?`, cfgID); err != nil {
		return err
	}
	for _, a := range aliases {
		if _, err := tx.Exec(`INSERT INTO public_folder_mail_aliases (config_id, address) VALUES (?, ?)`, cfgID, a); err != nil {
			return err
		}
	}
	return nil
}

// DeletePublicFolderMailConfig removes mail configuration and aliases for a folder.
func (d *SQLDirectory) DeletePublicFolderMailConfig(domainName string, folderID int64) (bool, error) {
	dom := strings.ToLower(strings.TrimSpace(domainName))
	res, err := d.db.Exec(`
		DELETE c FROM public_folder_mail_configs c
		  JOIN domains d ON d.id = c.domain_id
		 WHERE d.domainname = ? AND c.folder_id = ?`, dom, folderID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// CheckPublicFolderSendAs authorizes caller (via any identity in callerIDs) to send as addr
// when addr resolves to an enabled mail-enabled public folder in the same organization
// whose explicit send_as_users list includes the caller.
func (d *SQLDirectory) CheckPublicFolderSendAs(caller, addr string, callerIDs []string) (PublicFolderMailConfig, bool, error) {
	cfg, found, err := d.ResolvePublicFolderMail(addr)
	if err != nil || !found || !cfg.Enabled {
		return PublicFolderMailConfig{}, false, err
	}
	reach, err := d.sameOrgDomains(AddressDomain(caller), cfg.DomainName)
	if err != nil || !reach {
		return PublicFolderMailConfig{}, false, err
	}
	if pfGrantsCaller(cfg.SendAsUsers, caller, callerIDs) {
		return cfg, true, nil
	}
	return PublicFolderMailConfig{}, false, nil
}

// ListSendAsPublicFolders returns all enabled mail-enabled public folders the caller may send as.
func (d *SQLDirectory) ListSendAsPublicFolders(caller string, callerIDs []string) (out []PublicFolderMailConfig, err error) {
	dom := AddressDomain(caller)
	if dom == "" {
		return nil, nil
	}
	rows, err := d.db.Query(`
		SELECT c.id, c.domain_id, d.domainname, c.folder_id, c.primary_email, c.display_name,
		       c.enabled, c.require_auth, c.hidden_from_gal, c.copy_sent_to_folder,
		       c.send_as_users_json, c.created_at, c.updated_at
		  FROM public_folder_mail_configs c
		  JOIN domains d ON d.id = c.domain_id
		  JOIN domains u ON u.domainname = ?
		 WHERE c.enabled = 1 AND d.domain_status = 0
		   AND (d.id = u.id OR (d.org_id <> 0 AND d.org_id = u.org_id))
		 ORDER BY c.primary_email ASC`, dom)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []PublicFolderMailConfig{}
	for rows.Next() {
		cfg, sErr := scanPFMailConfig(rows)
		if sErr != nil {
			return nil, sErr
		}
		if pfGrantsCaller(cfg.SendAsUsers, caller, callerIDs) {
			out = append(out, cfg)
		}
	}
	return out, rows.Err()
}

func (d *SQLDirectory) sameOrgDomains(domA, domB string) (bool, error) {
	var one int
	err := d.db.QueryRow(`
		SELECT 1 FROM domains a, domains b
		 WHERE a.domainname = ? AND b.domainname = ?
		   AND (a.id = b.id OR (a.org_id <> 0 AND a.org_id = b.org_id))`,
		strings.ToLower(strings.TrimSpace(domA)), strings.ToLower(strings.TrimSpace(domB))).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func pfGrantsCaller(sendAsUsers []string, caller string, callerIDs []string) bool {
	cLow := strings.ToLower(strings.TrimSpace(caller))
	for _, g := range sendAsUsers {
		gLow := strings.ToLower(strings.TrimSpace(g))
		if gLow == "" {
			continue
		}
		if gLow == cLow || slices.ContainsFunc(callerIDs, func(id string) bool {
			return strings.EqualFold(strings.TrimSpace(id), gLow)
		}) {
			return true
		}
	}
	return false
}

func (d *SQLDirectory) listPFMailAliases(cfgID int64) (out []string, err error) {
	rows, err := d.db.Query(`SELECT address FROM public_folder_mail_aliases WHERE config_id = ? ORDER BY address ASC`, cfgID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []string{}
	for rows.Next() {
		var addr string
		if err := rows.Scan(&addr); err != nil {
			return nil, err
		}
		out = append(out, addr)
	}
	return out, rows.Err()
}

func scanPFMailConfig(s rowScanner) (PublicFolderMailConfig, error) {
	var cfg PublicFolderMailConfig
	var rawSendAs string
	err := s.Scan(
		&cfg.ID, &cfg.DomainID, &cfg.DomainName, &cfg.FolderID, &cfg.PrimaryEmail, &cfg.DisplayName,
		&cfg.Enabled, &cfg.RequireAuth, &cfg.HiddenFromGAL, &cfg.CopySentToFolder,
		&rawSendAs, &cfg.CreatedAt, &cfg.UpdatedAt,
	)
	if err != nil {
		return PublicFolderMailConfig{}, err
	}
	cfg.Aliases = []string{}
	cfg.SendAsUsers = []string{}
	if strings.TrimSpace(rawSendAs) != "" {
		if jErr := json.Unmarshal([]byte(rawSendAs), &cfg.SendAsUsers); jErr != nil {
			return PublicFolderMailConfig{}, jErr
		}
	}
	return cfg, nil
}
