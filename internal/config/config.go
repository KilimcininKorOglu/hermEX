// Package config loads hermEX daemon configuration. Accounts are NOT configured
// here, they live in the directory database (see internal/directory); config
// holds only infrastructure settings (the directory DSN, listen addresses, the
// mailbox data root, and the announced hostname).
package config

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"hermex/internal/proxyproto"
)

// Config is the JSON configuration shared by the mail daemons and the admin CLI.
type Config struct {
	DatabaseDSN    string   `json:"database_dsn"`    // MariaDB DSN for the directory (go-sql-driver form)
	DataDir        string   `json:"data_dir"`        // root under which mailbox/domain stores are created (control root for the relay spool and domain dirs)
	DataPartitions []string `json:"data_partitions"` // optional mailbox-placement pool; empty spreads nothing (all mailboxes under DataDir)
	Hostname       string   `json:"hostname"`        // announced in protocol greetings
	SMTPAddr       string   `json:"smtp_addr"`       // MTA listen address (default ":25")
	MTAHTTPAddr    string   `json:"mta_http_addr"`   // MTA HTTP listen address for TLS reports posted over HTTPS (RFC 8460), reached through the gateway's /tlsrpt route; empty disables it
	POP3Addr       string   `json:"pop3_addr"`       // POP3 listen address (default ":110")
	IMAPAddr       string   `json:"imap_addr"`       // IMAP listen address (default ":143")
	WebmailAddr    string   `json:"webmail_addr"`    // webmail HTTP listen address (default ":8080")
	WebmailSecret  string   `json:"webmail_secret"`  // signing key for webmail session cookies; required to serve webmail
	WebmailDist    string   `json:"webmail_dist"`    // filesystem path to the built webmail SPA (dist) directory to serve
	DAVAddr        string   `json:"dav_addr"`        // CalDAV/CardDAV HTTP listen address (default ":8080")
	ActiveSyncAddr string   `json:"activesync_addr"` // ActiveSync HTTP listen address (default ":8080")
	EWSAddr        string   `json:"ews_addr"`        // EWS (Exchange Web Services) HTTP listen address (default ":8080")
	MapiAddr       string   `json:"mapi_addr"`       // MAPI/HTTP (native Outlook) HTTP listen address (default ":8080")
	SieveAddr      string   `json:"sieve_addr"`      // ManageSieve listen address (default ":4190")
	JMAPAddr       string   `json:"jmap_addr"`       // JMAP HTTP listen address (default ":8080")
	LDAPAddr       string   `json:"ldap_addr"`       // Read-only LDAPv3 listen address (default ":389")
	LDAPSAddr      string   `json:"ldaps_addr"`      // Read-only LDAPS implicit-TLS listen address (e.g. ":636"); empty disables
	AdminAddr      string   `json:"admin_addr"`      // admin API HTTP listen address (default ":8081")
	AdminSecret    string   `json:"admin_secret"`    // signing key for admin session tokens; required to serve the admin API
	KeySecret      string   `json:"key_secret"`      // at-rest wrapping secret for the DKIM and TLS private keys the directory stores; empty falls back to admin_secret, and with neither set those keys are stored unencrypted
	DigestSecret   string   `json:"digest_secret"`   // signing key for quarantine-digest release links; the MTA mints and webmail verifies, both daemons must share it, empty disables release links
	HealthAddr     string   `json:"health_addr"`     // /healthz listen address every daemon uses unless health_addrs names it (e.g. ":8090"); empty disables the health endpoint
	// HealthAddrs gives a daemon its own /healthz listen address, keyed by the
	// daemon's health name ("imap", "mta", "mapi", ...). Daemons that share one
	// network namespace, as on a single host, need one each; in a container each
	// daemon has its own namespace and the shared health_addr is enough.
	HealthAddrs map[string]string `json:"health_addrs"`
	TLSCert     string            `json:"tls_cert"`   // PEM certificate (chain) for implicit-TLS/HTTPS listeners
	TLSKey      string            `json:"tls_key"`    // PEM private key paired with tls_cert
	IMAPSAddr   string            `json:"imaps_addr"` // IMAP implicit-TLS listen address (e.g. ":993"); empty disables
	POP3SAddr   string            `json:"pop3s_addr"` // POP3 implicit-TLS listen address (e.g. ":995"); empty disables
	SMTPSAddr   string            `json:"smtps_addr"` // SMTP implicit-TLS listen address (e.g. ":465"); empty disables
	// SubmissionAddr is the message submission listener (RFC 6409, e.g. ":587"):
	// STARTTLS, and MAIL only after AUTH. Empty disables it.
	SubmissionAddr string `json:"submission_addr"`
	LMTPAddr       string `json:"lmtp_addr,omitempty"`   // LMTP plaintext + STARTTLS listen address (RFC 2033, e.g. "127.0.0.1:24"); empty disables, port 25 rejected
	LMTPSAddr      string `json:"lmtps_addr,omitempty"`  // LMTP implicit-TLS listen address (e.g. "127.0.0.1:2400"); empty disables, port 25 rejected
	MilterAddr     string `json:"milter_addr,omitempty"` // Sendmail/Postfix Milter v6 server listen address (e.g. "127.0.0.1:8890" or "unix:///run/hermex/milter.sock"); empty disables
	DaneResolver   string `json:"dane_resolver"`         // address of a DNSSEC-validating resolver for outbound DANE/TLSA (RFC 7672); bare host gets :53, empty disables DANE (opportunistic TLS only)

	// Gateway front door. Only the gateway daemon reads these; every other daemon
	// ignores them, so they stay optional in the one shared config. Each empty field
	// falls back to a built-in default (see cmd/gateway resolveGateway): the listen
	// address and the backend base URLs default to the compose service names.
	GatewayAddr              string `json:"gateway_addr"`               // gateway listen address (default ":8080")
	GatewayHTTPAddr          string `json:"gateway_http_addr"`          // plain-HTTP listener that redirects every request to https:// ("" = none)
	GatewayBackendMapi       string `json:"gateway_backend_mapi"`       // MAPI/RPC backend base URL (default "http://mapi:8080")
	GatewayBackendEws        string `json:"gateway_backend_ews"`        // EWS/autodiscover backend base URL (default "http://ews:8080")
	GatewayBackendActiveSync string `json:"gateway_backend_activesync"` // ActiveSync backend base URL (default "http://activesync:8080")
	GatewayBackendDAV        string `json:"gateway_backend_dav"`        // CalDAV/CardDAV backend base URL (default "http://dav:8080")
	GatewayBackendWebmail    string `json:"gateway_backend_webmail"`    // webmail backend base URL (default "http://webmail:8080")
	GatewayBackendJMAP       string `json:"gateway_backend_jmap"`       // JMAP backend base URL (default "http://jmap:8080")
	GatewayBackendMta        string `json:"gateway_backend_mta"`        // MTA HTTP backend base URL for posted TLS reports (default "http://mta:8080")
	GatewayBackendAdmin      string `json:"gateway_backend_admin"`      // admin panel backend base URL (default "https://admin:8081")
	AdminHostname            string `json:"admin_hostname"`             // host name the gateway serves the admin panel under; empty keeps the panel off the front door
	ACMEStorage              string `json:"acme_storage"`               // CertMagic state dir in acme mode (default DataDir/acme)
	ACMECARoot               string `json:"acme_ca_root"`               // PEM bundle trusting a private ACME CA (dev/pebble only; empty = system roots)

	// Centralized logging (MariaDB system_logs table). Empty LogDatabaseDSN uses
	// DatabaseDSN; set to "off" or "none" to keep logging to stderr only.
	LogDatabaseDSN   string `json:"log_database_dsn"`           // optional override DSN for centralized MariaDB logs
	RelayDatabaseDSN string `json:"relay_database_dsn"`         // optional override DSN for MariaDB outbound relay spool; empty uses DatabaseDSN
	ReadReplicaDSN   string `json:"read_replica_dsn,omitempty"` // optional MariaDB read-replica DSN for heavy report/search reads; empty uses DatabaseDSN
	LogLevel         string `json:"log_level,omitempty"`        // minimum emitted log level: debug, info (default), warn, error
	LogRetentionDays int    `json:"log_retention_days"`         // seeds the admin-managed log retention (days) on first run; 0 or negative keeps logs forever
	LogSpillDir      string `json:"log_spill_dir"`              // local dir for log batches buffered while DB is unreachable

	// Antivirus (ClamAV clamd). Empty ClamdAddr disables AV scanning entirely; the
	// mail path never hard-depends on it (per-domain toggles gate scanning, and an
	// unreachable daemon temp-fails inbound but fails open on authenticated submission).
	ClamdAddr string `json:"clamd_addr"` // clamd INSTREAM socket (e.g. "tcp://clamav:3310" or "unix:///run/clamav/clamd.sock"); empty = no AV scanning

	// Push notifications (central notify daemon). The notify daemon relays mailbox-change
	// wake signals so a long-poll consumer reacts the instant a write lands instead of on
	// its next poll tick. The mail path never hard-depends on it: an empty NotifyURL (or an
	// unreachable daemon) leaves every consumer on its existing poll cadence, push is a
	// best-effort accelerator, never a delivery requirement.
	NotifyAddr   string `json:"notify_addr"`   // the notify daemon's own listen address (default ":8080"); only the notify daemon reads it
	NotifyURL    string `json:"notify_url"`    // base URL producers/consumers reach the notify daemon at (e.g. "http://notify:8080"); empty = push disabled, poll-only
	NotifySecret string `json:"notify_secret"` // shared bearer secret authenticating publish/subscribe; required to serve the relay, which refuses to start without it

	// Multi-node cluster identity: NodeID selects which users.homeserver mailboxes
	// local workers process (nil defaults to 0). ClusterEdgeOnly disables local mailbox
	// serving on front-door daemons and proxies all accounts (including node 0) to
	// target backend pods via InternalPodSecret.
	NodeID            *int   `json:"node_id,omitempty"`
	InternalPodAddr   string `json:"internal_pod_addr,omitempty"`
	InternalPodSecret string `json:"internal_pod_secret,omitempty"`
	ClusterEdgeOnly   bool   `json:"cluster_edge_only,omitempty"`

	// LegacyHealthTargets is read for an upgrade only: the monitored daemons live
	// in the directory database and are managed on the admin Live status page. The admin server imports this list
	// once, into an empty table, so an existing deployment keeps its monitor.
	LegacyHealthTargets []HealthTarget `json:"health_targets"`

	// ProxyProtocolMode ("off", "optional", "required") and TrustedProxies (CIDRs or IPs)
	// enable HAProxy PROXY protocol v1/v2 parsing before TLS termination on external listeners.
	ProxyProtocolMode           string   `json:"proxy_protocol_mode,omitempty"`
	ProxyProtocolTrustedProxies []string `json:"proxy_protocol_trusted_proxies,omitempty"`
}

// HealthTarget is one entry of the legacy health_targets list.
type HealthTarget struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Load reads and validates a JSON config file.
// PlaceholderSecret is the value docker/config.example.json carries for every
// secret field. It exists so the template can show where a secret belongs and
// roughly what it should look like without a copied-but-unedited file quietly
// running on a key that is published in this repository. Load refuses it, so an
// unedited copy fails to start instead of signing sessions and wrapping stored
// private keys with a value anyone can read.
const PlaceholderSecret = "REPLACE_WITH_A_LONG_RANDOM_STRING"

// checkSecrets rejects any secret left at the template placeholder, naming the
// field so the operator knows which one to generate.
func (c *Config) checkSecrets() error {
	for _, entry := range []struct {
		field string
		value string
	}{
		{"webmail_secret", c.WebmailSecret},
		{"admin_secret", c.AdminSecret},
		{"key_secret", c.KeySecret},
		{"digest_secret", c.DigestSecret},
		{"notify_secret", c.NotifySecret},
		{"internal_pod_secret", c.InternalPodSecret},
	} {
		if entry.value == PlaceholderSecret {
			return fmt.Errorf("config: %s is still the example placeholder; generate one with: openssl rand -hex 32", entry.field)
		}
	}
	return nil
}

func Load(path string) (*Config, error) {
	// #nosec G304 -- the path is the config file named on the daemon's command line, never client input
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.checkSecrets(); err != nil {
		return nil, err
	}
	if c.DatabaseDSN == "" {
		return nil, fmt.Errorf("config: database_dsn is required")
	}
	if c.DataDir == "" {
		return nil, fmt.Errorf("config: data_dir is required")
	}
	if err := c.checkCluster(); err != nil {
		return nil, err
	}
	if err := c.checkProxyProtocol(); err != nil {
		return nil, err
	}
	if err := c.checkReloadable(); err != nil {
		return nil, err
	}
	return &c, nil
}

// NodeIDValue returns the configured cluster node ID, defaulting to 0 when unset.
func (c *Config) NodeIDValue() int {
	if c == nil || c.NodeID == nil {
		return 0
	}
	return *c.NodeID
}

// InternalPodSecretBytes returns the configured shared pod secret bytes, or nil if unset.
func (c *Config) InternalPodSecretBytes() []byte {
	if c == nil || strings.TrimSpace(c.InternalPodSecret) == "" {
		return nil
	}
	return []byte(c.InternalPodSecret)
}

func (c *Config) checkCluster() error {
	if c.NodeID != nil && (*c.NodeID < 0 || *c.NodeID > 255) {
		return fmt.Errorf("config: node_id %d is outside 0..255", *c.NodeID)
	}
	if c.ClusterEdgeOnly && len(c.InternalPodSecretBytes()) == 0 {
		return fmt.Errorf("config: cluster_edge_only requires internal_pod_secret")
	}
	return nil
}

func (c *Config) checkProxyProtocol() error {
	if !proxyproto.ValidMode(c.ProxyProtocolMode) {
		return fmt.Errorf("config: invalid proxy_protocol_mode %q", c.ProxyProtocolMode)
	}
	if _, err := proxyproto.ParseTrustedProxies(c.ProxyProtocolTrustedProxies); err != nil {
		return fmt.Errorf("config: proxy_protocol_trusted_proxies: %w", err)
	}
	return nil
}

// ProxyProtocolConfig parses the configured PROXY protocol mode and trusted CIDRs.
func (c *Config) ProxyProtocolConfig() (proxyproto.Config, error) {
	if c == nil {
		return proxyproto.Config{Mode: proxyproto.ModeOff}, nil
	}
	if !proxyproto.ValidMode(c.ProxyProtocolMode) {
		return proxyproto.Config{}, fmt.Errorf("config: invalid proxy_protocol_mode %q", c.ProxyProtocolMode)
	}
	nets, err := proxyproto.ParseTrustedProxies(c.ProxyProtocolTrustedProxies)
	if err != nil {
		return proxyproto.Config{}, err
	}
	return proxyproto.Config{
		Mode:           c.ProxyProtocolMode,
		TrustedProxies: nets,
	}, nil
}

// DefaultCurvePreferences returns the preferred TLS key-exchange mechanisms,
// starting with the post-quantum hybrid X25519MLKEM768 group followed by
// classical X25519 and P-256 fallbacks for legacy peers.
func DefaultCurvePreferences() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
}

// ClassicCurvePreferences returns the classical-only TLS key-exchange list used
// when an operator disables post-quantum hybrid negotiation at runtime.
func ClassicCurvePreferences() []tls.CurveID {
	return []tls.CurveID{tls.X25519, tls.CurveP256}
}

// TLSConfig builds a hardened server TLS configuration from the configured
// certificate and key files. It enforces a TLS 1.2 floor; the cipher suites are
// left to the Go runtime, whose TLS 1.2 defaults are already restricted to
// AEAD/forward-secret suites and whose TLS 1.3 suites are not configurable.
// It returns an error if no certificate is configured or the pair fails to load.
func (c *Config) TLSConfig() (*tls.Config, error) {
	if c.TLSCert == "" || c.TLSKey == "" {
		return nil, fmt.Errorf("config: tls_cert and tls_key are required for TLS")
	}
	cert, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("config: load tls keypair: %w", err)
	}
	return &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS12,
		CurvePreferences:       DefaultCurvePreferences(),
		SessionTicketsDisabled: false,
	}, nil
}

// HealthAddrFor returns the /healthz listen address of the named daemon: its
// health_addrs entry when there is one, otherwise the shared health_addr.
func (c *Config) HealthAddrFor(daemon string) string {
	if addr, ok := c.HealthAddrs[daemon]; ok {
		return addr
	}
	return c.HealthAddr
}

// TLSEnabled reports whether a certificate and key are both configured, i.e.
// whether listeners should terminate TLS rather than fall back to plaintext.
func (c *Config) TLSEnabled() bool {
	return c.TLSCert != "" && c.TLSKey != ""
}

// KeyWrapSecret returns the secret the directory wraps its stored private keys
// (DKIM signing keys, uploaded TLS keys) with: key_secret when set, otherwise
// admin_secret, so a deployment that already has one secret configured does not
// need a second. An empty result leaves those keys unencrypted, which every
// daemon reports at startup.
func (c *Config) KeyWrapSecret() []byte {
	if c.KeySecret != "" {
		return []byte(c.KeySecret)
	}
	return []byte(c.AdminSecret)
}

// ServerHostname reports the server's public mail hostname (config Hostname). It
// is the MX and autodiscover/autoconfig target that the admin DNS-records
// prescription points a domain owner at; a method (not the bare field) so it can
// be exposed through the admin Paths interface.
func (c *Config) ServerHostname() string {
	return c.Hostname
}

// MaildirFor derives a user's mailbox directory
// (the internal spec §5.5): {root}/user/{domain}/{localpart}. Collision
// suffixing (~N) is handled by the directory at provisioning time, not here.
//
// The root is chosen from the maildir-placement pool: with no data_partitions
// configured the pool is just DataDir, so the path is unchanged; with a pool
// the root is the listed partition selected by a stable FNV-1a hash of the
// address. The choice is a placement decision made once at provisioning, reads
// use the full path stored in users.maildir, so a chosen partition is recorded
// in that path and never re-derived for an existing mailbox.
func (c *Config) MaildirFor(address string) string {
	address = strings.ToLower(address)
	// The domain follows the last '@', as directory.ValidateAddress splits it: a
	// quoted local part may hold an '@'.
	local, domain := address, ""
	if at := strings.LastIndexByte(address, '@'); at >= 0 {
		local, domain = address[:at], address[at+1:]
	}
	return filepath.Join(c.maildirRoot(address), "user", domain, local)
}

// ArchiveMaildirFor derives a user's secondary In-Place Online Archive store
// directory under the same FNV-1a placement pool: {root}/archive/{domain}/{local}.
func (c *Config) ArchiveMaildirFor(address string) string {
	address = strings.ToLower(strings.TrimSpace(address))
	local, domain := address, ""
	if at := strings.LastIndexByte(address, '@'); at >= 0 {
		local, domain = address[:at], address[at+1:]
	}
	return filepath.Join(c.maildirRoot(address), "archive", domain, local)
}

// MailboxRoots lists every root a mailbox may be placed under: DataDir and the
// placement pool.
func (c *Config) MailboxRoots() []string {
	return append([]string{c.DataDir}, c.DataPartitions...)
}

// maildirRoot picks a new mailbox's storage root from the placement pool. An
// empty pool falls back to DataDir, making MaildirFor byte-identical to the
// single-root behaviour.
func (c *Config) maildirRoot(address string) string {
	if len(c.DataPartitions) == 0 {
		return c.DataDir
	}
	// #nosec G115 -- a Go slice length; the buffer it measures is orders of magnitude below the field
	return c.DataPartitions[fnv1a32(address)%uint32(len(c.DataPartitions))]
}

// fnv1a32 is the 32-bit FNV-1a hash (offset basis 2166136261, prime 16777619),
// the placement hash every daemon must agree on, so it never changes.
func fnv1a32(s string) uint32 {
	h := uint32(2166136261)
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return h
}

// HomedirFor derives a domain's public-store directory: {DataDir}/domain/{domain}.
// The domain dir stays under DataDir (the control root) and is not spread across
// the maildir pool, under private-mailbox-only operation it holds no store.
func (c *Config) HomedirFor(domain string) string {
	return filepath.Join(c.DataDir, "domain", strings.ToLower(domain))
}

// RelaySpoolPath is the single outbound relay spool shared by every daemon:
// {DataDir}/relay.sqlite3. Each user-facing protocol enqueues external mail
// here and the MTA's relay worker drains it, so all daemons MUST derive the path
// through this one helper, a divergent path would split the queue and strand
// mail in a spool nothing drains.
func (c *Config) RelaySpoolPath() string {
	return filepath.Join(c.DataDir, "relay.sqlite3")
}

// AntispamModelPath is where the Bayesian spam model lives under the data root:
// the self-training task writes it and the MTA loads it at startup. The filename
// must match antispam.ModelFileName (kept literal here to avoid a config→feature
// dependency).
func (c *Config) AntispamModelPath() string {
	return filepath.Join(c.DataDir, "antispam-model.json")
}

// AntispamRulesPath is where the SpamAssassin ruleset lives under the data root:
// the MTA seeds it on first run and loads it at startup, and the refresh tool
// updates it. The filename must match antispam.RulesFileName (kept literal here to
// avoid a config→feature dependency).
func (c *Config) AntispamRulesPath() string {
	return filepath.Join(c.DataDir, "antispam-rules.cf")
}

// QuarantinePath is where the antivirus scanner stores a held message's raw
// bytes: {DataDir}/quarantine/{id}.eml. The directory records only the metadata
// the admin panel lists; the MTA writes the eml here and the panel reads it back
// by id, so both derive the path through this one helper.
func (c *Config) QuarantinePath(id int64) string {
	return filepath.Join(c.DataDir, "quarantine", fmt.Sprintf("%d.eml", id))
}

// ModerationPath is where the transport-rule moderation queue stores a held
// message's raw bytes: {DataDir}/moderation/{id}.eml. Every mail daemon and the
// admin server derive the path through this single helper.
func (c *Config) ModerationPath(id int64) string {
	return filepath.Join(c.DataDir, "moderation", fmt.Sprintf("%d.eml", id))
}

// OABDir returns the root directory under DataDir where per-tenant Offline
// Address Book manifests and LZX bundles are cached: {DataDir}/oab.
func (c *Config) OABDir() string {
	return filepath.Join(c.DataDir, "oab")
}

// EDiscoveryDir returns the root directory under DataDir where async
// eDiscovery legal export bundles are staged and served: {DataDir}/ediscovery.
func (c *Config) EDiscoveryDir() string {
	return filepath.Join(c.DataDir, "ediscovery")
}

// LogDSN returns the MariaDB DSN used for centralized operational logs.
// "off" or "none" disables centralized logging (stderr only); empty defaults
// to DatabaseDSN so zero-extra-config installations store logs in system_logs.
func (c *Config) LogDSN() string {
	if c == nil {
		return ""
	}
	v := strings.TrimSpace(c.LogDatabaseDSN)
	if strings.EqualFold(v, "off") || strings.EqualFold(v, "none") {
		return ""
	}
	if v != "" {
		return v
	}
	return strings.TrimSpace(c.DatabaseDSN)
}

// RelayDSN returns the MariaDB DSN used for the outbound relay spool and mail
// reports. An empty RelayDatabaseDSN defaults to DatabaseDSN.
func (c *Config) RelayDSN() string {
	if c == nil {
		return ""
	}
	if v := strings.TrimSpace(c.RelayDatabaseDSN); v != "" {
		return v
	}
	return strings.TrimSpace(c.DatabaseDSN)
}
