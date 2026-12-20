package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Server describes one backend mailbox pod entry stored in the cluster registry.
type Server struct {
	ID                int    `json:"id"`
	Name              string `json:"name"`
	Hostname          string `json:"hostname"`
	InternalHTTPURL   string `json:"internal_http_url"`
	InternalIMAPAddr  string `json:"internal_imap_addr"`
	InternalPOP3Addr  string `json:"internal_pop3_addr"`
	InternalSieveAddr string `json:"internal_sieve_addr"`
	InternalSMTPAddr  string `json:"internal_smtp_addr"`
	InternalLMTPAddr  string `json:"internal_lmtp_addr"`
	Enabled           bool   `json:"enabled"`
	IsDefault         bool   `json:"is_default"`
	Weight            int    `json:"weight"`
	Notes             string `json:"notes"`
	DrainState        string `json:"drain_state"`
	DrainReason       string `json:"drain_reason,omitempty"`
	DrainStartedAt    int64  `json:"drain_started_at,omitempty"`
	DrainUpdatedAt    int64  `json:"drain_updated_at,omitempty"`
	DrainActor        string `json:"drain_actor,omitempty"`
	UpdatedAt         int64  `json:"updated_at"`
}

// ValidateServer verifies node bounds, endpoint syntax, and metadata constraints.
func ValidateServer(s Server) error {
	if err := validateServerIdentity(s); err != nil {
		return err
	}
	if err := validateServerHost(s.Hostname); err != nil {
		return err
	}
	if err := validateServerHTTPURL(s.InternalHTTPURL); err != nil {
		return err
	}
	if err := validateServerEndpoints(s); err != nil {
		return err
	}
	return validateServerMeta(s)
}

func validateServerIdentity(s Server) error {
	if s.ID < 0 || s.ID > 255 {
		return fmt.Errorf("directory: server id %d is outside 0..255", s.ID)
	}
	name := strings.TrimSpace(s.Name)
	if name == "" || len(name) > 64 {
		return errors.New("directory: server name must be 1..64 characters")
	}
	return nil
}

func validateServerMeta(s Server) error {
	if s.Weight < 0 || s.Weight > 65535 {
		return fmt.Errorf("directory: server weight %d is outside 0..65535", s.Weight)
	}
	if len(s.Notes) > 512 {
		return errors.New("directory: server notes exceed 512 bytes")
	}
	return nil
}

func validateServerHost(raw string) error {
	host := strings.TrimSpace(raw)
	if len(host) > 255 {
		return errors.New("directory: server hostname exceeds 255 bytes")
	}
	if strings.ContainsAny(host, " \t\r\n") {
		return fmt.Errorf("directory: invalid server hostname %q", raw)
	}
	return nil
}

func validateServerHTTPURL(raw string) error {
	uStr := strings.TrimSpace(raw)
	if uStr == "" {
		return nil
	}
	if len(uStr) > 255 {
		return errors.New("directory: internal_http_url exceeds 255 bytes")
	}
	u, err := url.Parse(uStr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("directory: invalid internal_http_url %q", raw)
	}
	return nil
}

func validateServerEndpoints(s Server) error {
	addrs := []string{
		s.InternalIMAPAddr, s.InternalPOP3Addr, s.InternalSieveAddr,
		s.InternalSMTPAddr, s.InternalLMTPAddr,
	}
	for idx := range addrs {
		if err := validateHostPortAddr(addrs[idx]); err != nil {
			return err
		}
	}
	return nil
}

func validateHostPortAddr(raw string) error {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return nil
	}
	if len(addr) > 128 {
		return errors.New("directory: internal address exceeds 128 bytes")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(host) == "" {
		return fmt.Errorf("directory: invalid host:port %q", raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("directory: invalid port in %q", raw)
	}
	return nil
}

const serverSelectCols = `id, name, hostname, internal_http_url, internal_imap_addr, internal_pop3_addr, internal_sieve_addr, internal_smtp_addr, internal_lmtp_addr, enabled, is_default, weight, notes, drain_state, drain_reason, drain_started_at, drain_updated_at, drain_actor, updated_at`

func scanServer(scan func(dest ...any) error) (Server, error) {
	var s Server
	var enabledInt, defInt int
	err := scan(
		&s.ID, &s.Name, &s.Hostname, &s.InternalHTTPURL,
		&s.InternalIMAPAddr, &s.InternalPOP3Addr, &s.InternalSieveAddr,
		&s.InternalSMTPAddr, &s.InternalLMTPAddr,
		&enabledInt, &defInt, &s.Weight, &s.Notes,
		&s.DrainState, &s.DrainReason, &s.DrainStartedAt, &s.DrainUpdatedAt, &s.DrainActor,
		&s.UpdatedAt,
	)
	if err != nil {
		return Server{}, err
	}
	s.Enabled = enabledInt != 0
	s.IsDefault = defInt != 0
	s.DrainState = NormalizePodDrainState(s.DrainState)
	return s, nil
}

// ListServers returns all registered backend pod nodes ordered by ID.
func (d *SQLDirectory) ListServers() (out []Server, err error) {
	rows, err := d.db.Query(`SELECT ` + serverSelectCols + ` FROM servers ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		srv, sErr := scanServer(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, srv)
	}
	return out, rows.Err()
}

// GetServer returns one registered server node by ID, or ok=false when absent.
func (d *SQLDirectory) GetServer(id int) (Server, bool, error) {
	if id < 0 || id > 255 {
		return Server{}, false, nil
	}
	srv, err := scanServer(d.db.QueryRow(`SELECT `+serverSelectCols+` FROM servers WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Server{}, false, nil
	}
	if err != nil {
		return Server{}, false, err
	}
	return srv, true, nil
}

// DefaultHomeserver returns the active default server ID, falling back to the
// lowest-ID enabled server that is not draining or in maintenance.
func (d *SQLDirectory) DefaultHomeserver() (int, error) {
	var id int
	err := d.db.QueryRow(
		`SELECT id FROM servers WHERE is_default = 1 AND enabled = 1 AND drain_state = 'active' ORDER BY id LIMIT 1`,
	).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	err = d.db.QueryRow(
		`SELECT id FROM servers WHERE enabled = 1 AND drain_state = 'active' ORDER BY id LIMIT 1`,
	).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return id, nil
}

// DomainHomeserver returns the assigned homeserver node ID for domain.
func (d *SQLDirectory) DomainHomeserver(domain string) (int, bool, error) {
	norm := strings.ToLower(strings.TrimSpace(domain))
	if norm == "" {
		return 0, false, nil
	}
	var hs int
	err := d.db.QueryRow(`SELECT homeserver FROM domains WHERE domainname = ?`, norm).Scan(&hs)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return hs, true, nil
}

// HomeserverForMaildir returns the homeserver node ID owning maildir (primary or online archive).
func (d *SQLDirectory) HomeserverForMaildir(maildir string) (int, bool, error) {
	clean := filepath.Clean(strings.TrimSpace(maildir))
	if clean == "" || clean == "." {
		return 0, false, nil
	}
	var hs int
	err := d.db.QueryRow(`SELECT homeserver FROM users WHERE maildir = ? OR archive_maildir = ? LIMIT 1`, clean, clean).Scan(&hs)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return hs, true, nil
}

func normalizeServer(s Server) Server {
	s.Name = strings.TrimSpace(s.Name)
	s.Hostname = strings.TrimSpace(s.Hostname)
	s.InternalHTTPURL = strings.TrimRight(strings.TrimSpace(s.InternalHTTPURL), "/")
	s.InternalIMAPAddr = strings.TrimSpace(s.InternalIMAPAddr)
	s.InternalPOP3Addr = strings.TrimSpace(s.InternalPOP3Addr)
	s.InternalSieveAddr = strings.TrimSpace(s.InternalSieveAddr)
	s.InternalSMTPAddr = strings.TrimSpace(s.InternalSMTPAddr)
	s.InternalLMTPAddr = strings.TrimSpace(s.InternalLMTPAddr)
	s.Notes = strings.TrimSpace(s.Notes)
	s.UpdatedAt = time.Now().Unix()
	return s
}

// UpsertServer validates and persists a server registry entry, keeping is_default unique.
func (d *SQLDirectory) UpsertServer(s Server) (err error) {
	if vErr := ValidateServer(s); vErr != nil {
		return vErr
	}
	s = normalizeServer(s)
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if s.IsDefault {
		if res, cErr := tx.Exec(`UPDATE servers SET is_default = 0 WHERE id <> ?`, s.ID); cErr != nil || res == nil {
			return fmt.Errorf("directory: clear default server flag: err=%v res=%v", cErr, res)
		}
	}
	res, execErr := tx.Exec(`INSERT INTO servers (id, name, hostname, internal_http_url, internal_imap_addr, internal_pop3_addr, internal_sieve_addr, internal_smtp_addr, internal_lmtp_addr, enabled, is_default, weight, notes, drain_state, drain_reason, drain_started_at, drain_updated_at, drain_actor, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', '', 0, 0, '', ?)
		ON DUPLICATE KEY UPDATE
		  name = VALUES(name), hostname = VALUES(hostname), internal_http_url = VALUES(internal_http_url),
		  internal_imap_addr = VALUES(internal_imap_addr), internal_pop3_addr = VALUES(internal_pop3_addr),
		  internal_sieve_addr = VALUES(internal_sieve_addr), internal_smtp_addr = VALUES(internal_smtp_addr),
		  internal_lmtp_addr = VALUES(internal_lmtp_addr), enabled = VALUES(enabled), is_default = VALUES(is_default),
		  weight = VALUES(weight), notes = VALUES(notes), updated_at = VALUES(updated_at)`,
		s.ID, s.Name, s.Hostname, s.InternalHTTPURL, s.InternalIMAPAddr, s.InternalPOP3Addr,
		s.InternalSieveAddr, s.InternalSMTPAddr, s.InternalLMTPAddr,
		boolToInt(s.Enabled), boolToInt(s.IsDefault), s.Weight, s.Notes, s.UpdatedAt)
	if execErr != nil || res == nil {
		return fmt.Errorf("directory: upsert server %d: err=%v res=%v", s.ID, execErr, res)
	}
	return tx.Commit()
}

// ErrServerInUse reports an attempt to delete a server node referenced by domains or users.
var ErrServerInUse = errors.New("directory: server node is still referenced by domains or users")

// DeleteServer removes a non-primary server entry if no domain or user points to it.
func (d *SQLDirectory) DeleteServer(id int) (bool, error) {
	if id == 0 {
		return false, errors.New("directory: primary server node 0 cannot be deleted")
	}
	if id < 0 || id > 255 {
		return false, nil
	}
	if inUse, err := d.serverReferenced(id); err != nil {
		return false, err
	} else if inUse {
		return false, ErrServerInUse
	}
	res, err := d.db.Exec(`DELETE FROM servers WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, rErr := res.RowsAffected()
	if rErr != nil {
		return false, rErr
	}
	return n > 0, nil
}

func (d *SQLDirectory) serverReferenced(id int) (bool, error) {
	var cnt int64
	if err := d.db.QueryRow(`SELECT (SELECT COUNT(*) FROM domains WHERE homeserver = ?) + (SELECT COUNT(*) FROM users WHERE homeserver = ?) + (SELECT COUNT(*) FROM egress_ips WHERE server_id = ?) + (SELECT COUNT(*) FROM dag_store_copies WHERE node_id = ?)`, id, id, id, id).Scan(&cnt); err != nil {
		return false, err
	}
	return cnt > 0, nil
}
