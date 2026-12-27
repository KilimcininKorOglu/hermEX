package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// AntispamSettings is the operator-editable anti-spam tuning: the signal weights,
// the spam threshold, the comma-separated DNS blocklist zones, and optional
// commercial reputation API credentials wrapped at rest via key_secret.
// UpdatedAt is a millisecond version token the MTA polls to detect an edit.
type AntispamSettings struct {
	SPFFail     int
	SPFSoftFail int
	DKIMFail    int
	DMARCFail   int
	DNSBLHit    int
	BayesSpam   int
	SARulesHit  int
	Threshold   int
	Zones       string
	// BayesProb is the Bayes spam-probability cutoff (0..1) and SAThreshold the summed
	// SpamAssassin-rule score, each at or above which that signal contributes its
	// weight.
	BayesProb       float64
	SAThreshold     float64
	DMARCSMTPReject bool
	URIBLHit        int
	URIBLZones      string

	// Commercial reputation credentials are excluded from JSON so API/CLI/MCP
	// responses expose only the Has* booleans.
	SpamhausDQSKey         string `json:"-"`
	HasSpamhausDQSKey      bool   `json:"has_spamhaus_dqs_key"`
	AbuseIPDBAPIKey        string `json:"-"`
	HasAbuseIPDBAPIKey     bool   `json:"has_abuseipdb_api_key"`
	AbuseIPDBHit           int    `json:"abuseipdb_hit"`
	AbuseIPDBMinScore      int    `json:"abuseipdb_min_score"`
	VirusTotalAPIKey       string `json:"-"`
	HasVirusTotalAPIKey    bool   `json:"has_virustotal_api_key"`
	VirusTotalHit          int    `json:"virustotal_hit"`
	VirusTotalMinMalicious int    `json:"virustotal_min_malicious"`

	UpdatedAt int64
}

func validateCommercialAPIKey(label, raw string, dnsLabel bool) (string, error) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return "", nil
	}
	maxLen := 512
	if dnsLabel {
		maxLen = 128
	}
	if len(clean) > maxLen || strings.ContainsAny(clean, "\r\n\t ") {
		return "", fmt.Errorf("directory: invalid %s", label)
	}
	if dnsLabel && !isSafeDNSLabelToken(clean) {
		return "", fmt.Errorf("directory: invalid %s (allowed: letters, digits, -, _)", label)
	}
	return clean, nil
}

func isSafeDNSLabelToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return s != ""
}

func validateAntispamCommercial(s *AntispamSettings) error {
	var err error
	if s.SpamhausDQSKey, err = validateCommercialAPIKey("spamhaus_dqs_key", s.SpamhausDQSKey, true); err != nil {
		return err
	}
	if s.AbuseIPDBAPIKey, err = validateCommercialAPIKey("abuseipdb_api_key", s.AbuseIPDBAPIKey, false); err != nil {
		return err
	}
	if s.VirusTotalAPIKey, err = validateCommercialAPIKey("virustotal_api_key", s.VirusTotalAPIKey, false); err != nil {
		return err
	}
	if s.AbuseIPDBHit < 0 || s.VirusTotalHit < 0 {
		return errors.New("directory: commercial reputation weights must be non-negative")
	}
	if s.AbuseIPDBMinScore < 0 || s.AbuseIPDBMinScore > 100 {
		return errors.New("directory: abuseipdb_min_score must be 0..100")
	}
	if s.VirusTotalMinMalicious < 0 || s.VirusTotalMinMalicious > 70 {
		return errors.New("directory: virustotal_min_malicious must be 0..70")
	}
	return nil
}

// GetAntispamSettings returns the stored settings; found is false when none have
// been saved yet, so the caller seeds the built-in defaults on first run.
func (d *SQLDirectory) GetAntispamSettings() (AntispamSettings, bool, error) {
	var s AntispamSettings
	var dqsEnc, abuseEnc, vtEnc string
	err := d.db.QueryRow(
		`SELECT spf_fail, spf_softfail, dkim_fail, dmarc_fail, dnsbl_hit, bayes_spam, sa_rules_hit, threshold, zones,
		        bayes_prob, sa_threshold, dmarc_smtp_reject, uribl_hit, uribl_zones,
		        COALESCE(spamhaus_dqs_key, ''), COALESCE(abuseipdb_api_key, ''), abuseipdb_hit, abuseipdb_min_score,
		        COALESCE(virustotal_api_key, ''), virustotal_hit, virustotal_min_malicious, updated_at
		   FROM antispam_settings WHERE id = 1`).Scan(
		&s.SPFFail, &s.SPFSoftFail, &s.DKIMFail, &s.DMARCFail, &s.DNSBLHit, &s.BayesSpam, &s.SARulesHit, &s.Threshold, &s.Zones,
		&s.BayesProb, &s.SAThreshold, &s.DMARCSMTPReject, &s.URIBLHit, &s.URIBLZones,
		&dqsEnc, &abuseEnc, &s.AbuseIPDBHit, &s.AbuseIPDBMinScore,
		&vtEnc, &s.VirusTotalHit, &s.VirusTotalMinMalicious, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AntispamSettings{}, false, nil
	}
	if err != nil {
		return AntispamSettings{}, false, err
	}
	if err := d.populateAntispamKeys(&s, dqsEnc, abuseEnc, vtEnc); err != nil {
		return AntispamSettings{}, false, err
	}
	return s, true, nil
}

func (d *SQLDirectory) populateAntispamKeys(s *AntispamSettings, dqsEnc, abuseEnc, vtEnc string) error {
	var err error
	if s.SpamhausDQSKey, err = d.unwrapAndRewrapAntispamKey("spamhaus_dqs_key", wrapAntispamDQSKey, dqsEnc); err != nil {
		return err
	}
	if s.AbuseIPDBAPIKey, err = d.unwrapAndRewrapAntispamKey("abuseipdb_api_key", wrapAntispamAbuseIPDBKey, abuseEnc); err != nil {
		return err
	}
	if s.VirusTotalAPIKey, err = d.unwrapAndRewrapAntispamKey("virustotal_api_key", wrapAntispamVirusTotalKey, vtEnc); err != nil {
		return err
	}
	s.HasSpamhausDQSKey = s.SpamhausDQSKey != ""
	s.HasAbuseIPDBAPIKey = s.AbuseIPDBAPIKey != ""
	s.HasVirusTotalAPIKey = s.VirusTotalAPIKey != ""
	return nil
}

func (d *SQLDirectory) unwrapAndRewrapAntispamKey(col, wrapCtx, stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	u, err := d.unwrapKey(wrapCtx, stored)
	if err != nil {
		return "", err
	}
	if d.rewrapNeeded(u.wrapped) {
		if wrapped, wErr := d.wrapKey(wrapCtx, u.plain); wErr == nil {
			var q string
			switch col {
			case "spamhaus_dqs_key":
				q = "UPDATE antispam_settings SET spamhaus_dqs_key = ? WHERE id = 1"
			case "abuseipdb_api_key":
				q = "UPDATE antispam_settings SET abuseipdb_api_key = ? WHERE id = 1"
			case "virustotal_api_key":
				q = "UPDATE antispam_settings SET virustotal_api_key = ? WHERE id = 1"
			default:
				return u.plain, nil
			}
			if _, dbErr := d.db.Exec(q, wrapped); dbErr != nil {
				return "", dbErr
			}
		}
	}
	return u.plain, nil
}

// SetAntispamSettings upserts the single settings row and stamps a fresh
// millisecond updated_at, so the MTA's poller observes the change and hot-reloads.
func (d *SQLDirectory) SetAntispamSettings(s AntispamSettings) error {
	if err := validateAntispamCommercial(&s); err != nil {
		return err
	}
	dqsEnc, err := d.wrapKey(wrapAntispamDQSKey, s.SpamhausDQSKey)
	if err != nil {
		return err
	}
	abuseEnc, err := d.wrapKey(wrapAntispamAbuseIPDBKey, s.AbuseIPDBAPIKey)
	if err != nil {
		return err
	}
	vtEnc, err := d.wrapKey(wrapAntispamVirusTotalKey, s.VirusTotalAPIKey)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(
		`INSERT INTO antispam_settings
		   (id, spf_fail, spf_softfail, dkim_fail, dmarc_fail, dnsbl_hit, bayes_spam, sa_rules_hit, threshold, zones,
		    bayes_prob, sa_threshold, dmarc_smtp_reject, uribl_hit, uribl_zones,
		    spamhaus_dqs_key, abuseipdb_api_key, abuseipdb_hit, abuseipdb_min_score,
		    virustotal_api_key, virustotal_hit, virustotal_min_malicious, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   spf_fail=VALUES(spf_fail), spf_softfail=VALUES(spf_softfail), dkim_fail=VALUES(dkim_fail),
		   dmarc_fail=VALUES(dmarc_fail), dnsbl_hit=VALUES(dnsbl_hit), bayes_spam=VALUES(bayes_spam),
		   sa_rules_hit=VALUES(sa_rules_hit), threshold=VALUES(threshold), zones=VALUES(zones),
		   bayes_prob=VALUES(bayes_prob), sa_threshold=VALUES(sa_threshold), dmarc_smtp_reject=VALUES(dmarc_smtp_reject),
		   uribl_hit=VALUES(uribl_hit), uribl_zones=VALUES(uribl_zones),
		   spamhaus_dqs_key=VALUES(spamhaus_dqs_key), abuseipdb_api_key=VALUES(abuseipdb_api_key),
		   abuseipdb_hit=VALUES(abuseipdb_hit), abuseipdb_min_score=VALUES(abuseipdb_min_score),
		   virustotal_api_key=VALUES(virustotal_api_key), virustotal_hit=VALUES(virustotal_hit),
		   virustotal_min_malicious=VALUES(virustotal_min_malicious), updated_at=VALUES(updated_at)`,
		s.SPFFail, s.SPFSoftFail, s.DKIMFail, s.DMARCFail, s.DNSBLHit, s.BayesSpam, s.SARulesHit, s.Threshold, s.Zones,
		s.BayesProb, s.SAThreshold, s.DMARCSMTPReject, s.URIBLHit, s.URIBLZones,
		dqsEnc, abuseEnc, s.AbuseIPDBHit, s.AbuseIPDBMinScore,
		vtEnc, s.VirusTotalHit, s.VirusTotalMinMalicious, time.Now().UnixMilli())
	return err
}
