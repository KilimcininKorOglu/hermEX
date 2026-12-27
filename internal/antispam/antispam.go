// Package antispam scores inbound mail for spam likelihood. It composes sender
// authentication (SPF, DKIM, DMARC), DNS blocklists, a Bayesian content model, and
// a subset of the SpamAssassin rule language into a single verdict. The MTA calls
// it inline at delivery and is fail-open: a scoring error never blocks mail.
//
// The library-backed checks live in checks.go and are injected into Scorer so the
// scoring logic is unit-tested without live DNS.
package antispam

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"hash/fnv"
	"net"
	"strings"
	"sync/atomic"

	"golang.org/x/net/publicsuffix"
)

// AuthResult is the outcome of one sender-authentication check.
type AuthResult string

const (
	AuthPass     AuthResult = "pass"
	AuthFail     AuthResult = "fail"
	AuthSoftFail AuthResult = "softfail"
	AuthNeutral  AuthResult = "neutral"
	AuthNone     AuthResult = "none"
	AuthError    AuthResult = "error"
)

// Input is everything the scorer needs about one inbound message.
type Input struct {
	Raw        []byte // the raw RFC 5322 message, for DKIM verification
	ClientIP   net.IP // the connecting SMTP client's IP, for SPF (and later DNSBL)
	HeloName   string // the SMTP HELO/EHLO domain, the SPF fallback when MailFrom has none
	MailFrom   string // the envelope sender, for SPF and DMARC SPF-alignment
	FromDomain string // the From-header domain, for DMARC alignment
}

// Weights assigns each signal's contribution to the spam score. A higher value
// means more spam suspicion; zero disables that signal's contribution.
type Weights struct {
	SPFFail       int
	SPFSoftFail   int
	DKIMFail      int // no valid DKIM signature on the message
	DMARCFail     int // DMARC published an enforcing policy and the message did not align
	DNSBLHit      int // the client IP is listed on a DNS blocklist (added per listing zone)
	URIBLHit      int // a body URI domain is listed on a URIBL/SURBL zone (added per hit zone)
	AbuseIPDBHit  int // the client IP crossed the AbuseIPDB confidence threshold
	VirusTotalHit int // a URL or attachment hash crossed the VirusTotal malicious threshold
	BayesSpam     int // the Bayesian content model is confident the message is spam
	SARulesHit    int // the SpamAssassin rule subset accumulated enough score (one bounded signal)
}

// DefaultWeights is a conservative starting point; the admin can tune them later.
var DefaultWeights = Weights{SPFFail: 5, SPFSoftFail: 2, DKIMFail: 3, DMARCFail: 6, DNSBLHit: 6, URIBLHit: 5, BayesSpam: 4, SARulesHit: 4}

// DefaultThreshold is the score at or above which a message is flagged spam. It
// is deliberately above any single check so one failure alone never condemns a
// message; the admin can tune it later.
const DefaultThreshold = 8

// DefaultBayesProb is the spam probability at or above which the Bayesian model
// contributes its weight. It is high so content alone never condemns a message on
// a weak or barely-trained model.
const DefaultBayesProb = 0.95

// DefaultSAThreshold is the summed SpamAssassin-rule score at or above which the
// rule subset contributes its weight. It matches SpamAssassin's own default
// threshold; since this is only a subset of the full ruleset, requiring the full
// 5.0 from fewer rules is deliberately conservative against false positives.
const DefaultSAThreshold = 5.0

// Verdict is the aggregated result for one message.
type Verdict struct {
	Score int
	Spam  bool
	// AccessMatched reports that an operator allow/block rule decided this verdict
	// (so Spam is authoritative at the message level and must not be re-evaluated
	// against a per-recipient threshold). It is false for a purely score-driven
	// verdict.
	AccessMatched bool
	// AccessAction is the operator allow/block action that matched (AccessAllow,
	// AccessBlock, or "" for none). Delivery needs the action itself, not just that
	// one matched, to honor per-recipient precedence: an operator block is absolute
	// (a recipient's own allow cannot rescue it) while an operator allow may be
	// narrowed by a recipient's own block.
	AccessAction string
	SPF          AuthResult
	DKIM         AuthResult
	// DKIMDomains are the d= domains of the signatures that verified, in message
	// order. A caller that needs to know who vouched for a message reads them here
	// instead of verifying the signatures a second time.
	DKIMDomains []string
	DMARC       AuthResult
	DMARCPolicy string
	// DMARCReject reports a DMARC failure under an enforcing policy (reject or
	// quarantine), the strongest spoofing signal. No allow rule, operator or
	// per-recipient, may rescue such a message from the score-based verdict.
	DMARCReject bool
	// DMARCSMTPReject reports a DMARC failure under an enforcing reject policy
	// that should be refused at SMTP DATA phase when the operator has enabled rejection.
	DMARCSMTPReject bool
	// DKIMResults are every signature checked, valid or not, in message order. A
	// DMARC aggregate report lists them as the raw results behind its verdict.
	DKIMResults []DKIMResult
	// DMARCDKIMAligned and DMARCSPFAligned are the two identifier alignments DMARC
	// evaluated (RFC 7489 §3.1), each honouring the record's adkim/aspf mode. Both
	// are false when the From domain publishes no record.
	DMARCDKIMAligned bool
	DMARCSPFAligned  bool
	// DMARCReports reports that the From domain's record asks for aggregate reports
	// (it names at least one rua= address).
	DMARCReports    bool
	DNSBL           []string // the blocklist zones that listed the client IP
	URIBLMatches    []string // body domains that matched a URIBL/SURBL zone
	AbuseIPDBScore  int      // AbuseIPDB confidence score (0..100) when queried
	AbuseIPDBListed bool     // true when AbuseIPDB flagged the client IP above threshold
	VTHits          []string // VirusTotal URL/file hit summaries (host or digest prefix)
	BayesProb       float64  // the Bayesian model's spam probability (0..1); 0 when not run
	SAScore         float64  // the summed score of the SpamAssassin rules that fired; 0 when not run
	SAHits          []string // the names of the SpamAssassin rules that fired
	Reasons         []string
}

// DKIMResult is one verified DKIM signature's claiming domain and validity.
type DKIMResult struct {
	Domain string
	Valid  bool
}

// DMARCPolicy is the part of a domain's published DMARC record (RFC 7489 §6.3)
// the scorer reads.
type DMARCPolicy struct {
	Policy          string // the p= disposition: none, quarantine or reject
	SubdomainPolicy string // the sp= disposition: none, quarantine or reject (RFC 7489 §6.3)
	Percent         *int   // the pct= sampling percentage 0..100, default (nil) 100 (RFC 7489 §6.6.4)
	StrictDKIM      bool   // adkim=s: a DKIM domain must equal the From domain
	StrictSPF       bool   // aspf=s: the SPF domain must equal the From domain
	Reports         bool   // the record names at least one rua= aggregate report address
}

// Config is the Scorer's hot-swappable tuning: the signal weights, the spam
// threshold, the DNS blocklist zones, and the Bayes/SpamAssassin cutoffs. It is
// swapped as one unit so Score always observes a coherent snapshot (never new
// weights with an old threshold).
type Config struct {
	Weights    Weights
	Threshold  int
	Zones      []string // DNS blocklist zones to query the client IP against; empty disables DNSBL
	URIBLZones []string // URIBL/SURBL zones to query body URI domains against; empty disables URIBL
	// BayesProb is the spam-probability cutoff at or above which the Bayes weight is
	// applied; SAThreshold is the summed SpamAssassin-rule score at or above which the
	// SA-rules weight is applied. A value <= 0 falls back to the built-in default
	// (DefaultBayesProb / DefaultSAThreshold), so an unset or partial Config scores as before.
	BayesProb              float64
	SAThreshold            float64
	DMARCSMTPReject        bool
	SpamhausDQSKey         string
	AbuseIPDBAPIKey        string
	AbuseIPDBMinScore      int
	VirusTotalAPIKey       string
	VirusTotalMinMalicious int
}

// Scorer computes verdicts. The check functions are injected (New wires the
// production library-backed implementations); tests supply deterministic ones.
type Scorer struct {
	// cfg (weights, threshold, zones), model, and saRules are held behind atomic
	// pointers so the MTA can hot-swap edited settings, a retrained model, or a
	// refreshed ruleset while Score runs concurrently, without a restart. A nil
	// model/saRules leaves that signal dormant. Set them via SetConfig, SetModel,
	// and SetRules.
	cfg            atomic.Pointer[Config]
	model          atomic.Pointer[BayesModel]
	saRules        atomic.Pointer[SARuleSet]
	access         atomic.Pointer[AccessList]
	checkSPF       func(ip net.IP, helo, mailFrom string) AuthResult
	checkDKIM      func(raw []byte) []DKIMResult
	lookupDMARC    func(domain string) (DMARCPolicy, bool)
	checkDNSBL     func(ip net.IP, zone string) bool
	checkURIBL     func(raw []byte, zones []string) []string
	checkURIBLKey  func(raw []byte, zones []string, dqsKey string) []string
	checkAbuseIPDB func(ip net.IP, apiKey string, minScore int) (int, bool)
	checkVT        func(raw []byte, apiKey string, minMalicious int) []string
	extractText    func(raw []byte) string
}

// SetConfig installs (or replaces) the weights, threshold, and blocklist zones. It
// is safe to call concurrently with Score, so edited settings apply without a
// restart.
func (s *Scorer) SetConfig(c *Config) { s.cfg.Store(c) }

// SetModel installs (or replaces) the Bayesian content model. It is safe to call
// concurrently with Score, so a retrained model can be hot-swapped in without a
// restart; a nil model leaves content scoring dormant.
func (s *Scorer) SetModel(m *BayesModel) { s.model.Store(m) }

// SetRules installs (or replaces) the SpamAssassin ruleset. It is safe to call
// concurrently with Score, so a refreshed ruleset applies without a restart; a
// nil ruleset leaves rule scoring dormant.
func (s *Scorer) SetRules(rs *SARuleSet) { s.saRules.Store(rs) }

// SetAccess installs (or replaces) the operator allow/block rules. It is safe to
// call concurrently with Score, so edited rules apply without a restart; a nil
// list leaves the verdict unoverridden.
func (s *Scorer) SetAccess(a *AccessList) { s.access.Store(a) }

// Allowlisted reports whether the sender is on the operator allow list, so a caller
// (the greylister) can skip a redundant check for a trusted sender. It reads the
// same hot-reloaded list Score consults.
func (s *Scorer) Allowlisted(mailFrom, fromDomain string) bool {
	acc := s.access.Load()
	return acc != nil && acc.Action(mailFrom, fromDomain) == AccessAllow
}

// CheckFuncs lets callers inject custom or offline verification functions into
// NewWithChecks. A nil field disables that individual signal.
type CheckFuncs struct {
	CheckSPF       func(ip net.IP, helo, mailFrom string) AuthResult
	CheckDKIM      func(raw []byte) []DKIMResult
	LookupDMARC    func(domain string) (DMARCPolicy, bool)
	CheckDNSBL     func(ip net.IP, zone string) bool
	CheckURIBL     func(raw []byte, zones []string) []string
	CheckURIBLKey  func(raw []byte, zones []string, dqsKey string) []string
	CheckAbuseIPDB func(ip net.IP, apiKey string, minScore int) (int, bool)
	CheckVT        func(raw []byte, apiKey string, minMalicious int) []string
}

// New returns a Scorer wired to the real SPF, DKIM, DMARC, DNSBL, URIBL,
// AbuseIPDB, and VirusTotal checks, flagging a message as spam once its score
// reaches threshold.
func New(w Weights, threshold int) *Scorer {
	return NewWithChecks(w, threshold, CheckFuncs{
		CheckSPF:       realSPF,
		CheckDKIM:      realDKIM,
		LookupDMARC:    realDMARC,
		CheckDNSBL:     realDNSBL,
		CheckURIBL:     realURIBL,
		CheckURIBLKey:  realURIBLWithKey,
		CheckAbuseIPDB: realAbuseIPDB,
		CheckVT:        realVirusTotal,
	})
}

// NewWithChecks returns a Scorer using the supplied check functions. Nil entries
// leave that check disabled, enabling deterministic offline simulation without DNS.
func NewWithChecks(w Weights, threshold int, checks CheckFuncs) *Scorer {
	s := &Scorer{
		checkSPF:       checks.CheckSPF,
		checkDKIM:      checks.CheckDKIM,
		lookupDMARC:    checks.LookupDMARC,
		checkDNSBL:     checks.CheckDNSBL,
		checkURIBL:     checks.CheckURIBL,
		checkURIBLKey:  checks.CheckURIBLKey,
		checkAbuseIPDB: checks.CheckAbuseIPDB,
		checkVT:        checks.CheckVT,
		extractText:    MessageText,
	}
	s.cfg.Store(&Config{Weights: w, Threshold: threshold})
	return s
}

// Score runs the configured checks and aggregates a verdict. A check is skipped
// when its inputs are absent, so a partial message still gets a usable result;
// the caller treats scoring as advisory and fail-open.
func (s *Scorer) Score(in Input) Verdict {
	v := Verdict{SPF: AuthNone, DKIM: AuthNone, DMARC: AuthNone}
	cfg := s.scoringConfig()

	s.scoreSPF(&v, in, cfg)
	validDKIM := s.scoreDKIM(&v, in, cfg)
	s.scoreDMARC(&v, in, cfg, validDKIM)
	s.scoreDNSBL(&v, in, cfg)
	s.scoreURIBL(&v, in, cfg)
	s.scoreCommercialAPIs(&v, in, cfg)
	s.scoreContent(&v, in, cfg)

	v.Spam = v.Score >= cfg.Threshold
	s.applyAccess(&v, in)
	return v
}

// scoringConfig loads the tuning once so the whole verdict uses one coherent
// snapshot even if settings are hot-swapped mid-scoring, and fills in the
// built-in defaults for whatever an unconfigured or partially-set Config leaves
// unset, so it scores as before.
func (s *Scorer) scoringConfig() *Config {
	cfg := s.cfg.Load()
	if cfg == nil {
		cfg = &Config{Weights: DefaultWeights, Threshold: DefaultThreshold}
	}
	out := *cfg
	if out.BayesProb <= 0 {
		out.BayesProb = DefaultBayesProb
	}
	if out.SAThreshold <= 0 {
		out.SAThreshold = DefaultSAThreshold
	}
	if out.AbuseIPDBMinScore <= 0 {
		out.AbuseIPDBMinScore = DefaultAbuseIPDBMinScore
	}
	if out.VirusTotalMinMalicious <= 0 {
		out.VirusTotalMinMalicious = DefaultVTMinMalicious
	}
	return &out
}

// scoreSPF checks the envelope sender against the client's address.
func (s *Scorer) scoreSPF(v *Verdict, in Input, cfg *Config) {
	if s.checkSPF == nil || in.ClientIP == nil || in.MailFrom == "" {
		return
	}
	v.SPF = s.checkSPF(in.ClientIP, in.HeloName, in.MailFrom)
	switch v.SPF {
	case AuthFail:
		v.Score += cfg.Weights.SPFFail
		v.Reasons = append(v.Reasons, "SPF fail")
	case AuthSoftFail:
		v.Score += cfg.Weights.SPFSoftFail
		v.Reasons = append(v.Reasons, "SPF softfail")
	}
}

// scoreDKIM verifies the signatures and returns the domains that signed validly,
// which DMARC alignment is then evaluated against.
func (s *Scorer) scoreDKIM(v *Verdict, in Input, cfg *Config) []string {
	if s.checkDKIM == nil || len(in.Raw) == 0 {
		return nil
	}
	var validDKIM []string
	v.DKIMResults = s.checkDKIM(in.Raw)
	for _, d := range v.DKIMResults {
		if d.Valid {
			validDKIM = append(validDKIM, d.Domain)
		}
	}
	if len(validDKIM) > 0 {
		v.DKIM = AuthPass
		v.DKIMDomains = validDKIM
		return validDKIM
	}
	v.DKIM = AuthFail
	v.Score += cfg.Weights.DKIMFail
	v.Reasons = append(v.Reasons, "no valid DKIM signature")
	return nil
}

// scoreDMARC records whether an authenticated identifier (SPF or DKIM) aligns
// with the From domain, under the alignment mode the domain's record names
// (relaxed, the organizational domain, unless adkim/aspf ask for strict).
// Otherwise the published policy decides whether this is a failure. DMARCReject
// records a failure under an enforcing policy, the strongest spoofing signal, so
// an allowlist override cannot rescue a spoofed sender.
func (s *Scorer) scoreDMARC(v *Verdict, in Input, cfg *Config, validDKIM []string) {
	if s.lookupDMARC == nil || in.FromDomain == "" {
		return
	}
	pol, ok := s.lookupDMARC(in.FromDomain)
	if !ok {
		v.DMARC = AuthNone
		return
	}
	v.DMARCReports = pol.Reports
	v.DMARCPolicy = pol.Policy
	v.DMARCDKIMAligned = dkimAligned(in.FromDomain, validDKIM, pol.StrictDKIM)
	v.DMARCSPFAligned = spfAligned(in.FromDomain, in.MailFrom, v.SPF, pol.StrictSPF)
	if v.DMARCDKIMAligned || v.DMARCSPFAligned {
		v.DMARC = AuthPass
		return
	}
	v.DMARC = AuthFail
	eff := appliedDMARCPolicy(effectiveDMARCPolicy(in.FromDomain, pol), pol.Percent, in.Raw)
	if eff == "reject" || eff == "quarantine" {
		v.Score += cfg.Weights.DMARCFail
		v.Reasons = append(v.Reasons, "DMARC fail (policy "+eff+")")
		v.DMARCReject = true
		if eff == "reject" && cfg.DMARCSMTPReject {
			v.DMARCSMTPReject = true
		}
	}
}

// effectiveDMARCPolicy returns the applicable DMARC policy for fromDomain: the
// subdomain policy (sp=) when fromDomain is a subdomain and sp is published,
// or the primary policy (p=) otherwise (RFC 7489 §6.3).
func effectiveDMARCPolicy(fromDomain string, pol DMARCPolicy) string {
	from := strings.ToLower(strings.TrimSpace(fromDomain))
	if pol.SubdomainPolicy != "" && orgDomain(from) != from {
		return strings.ToLower(pol.SubdomainPolicy)
	}
	return strings.ToLower(pol.Policy)
}

// appliedDMARCPolicy applies RFC 7489 §6.6.4 sampling: outside the pct percentage,
// reject degrades to quarantine, and quarantine degrades to none.
func appliedDMARCPolicy(policy string, pctPtr *int, raw []byte) string {
	pct := 100
	if pctPtr != nil {
		pct = *pctPtr
	}
	if pct >= 100 || dmarcSampledIn(pct, raw) {
		return policy
	}
	if policy == "reject" {
		return "quarantine"
	}
	return "none"
}

// dmarcSampledIn evaluates whether raw falls into the pct sampling slice.
func dmarcSampledIn(pct int, raw []byte) bool {
	if pct >= 100 {
		return true
	}
	if pct <= 0 {
		return false
	}
	h := fnv.New32a()
	sample := raw
	if len(sample) == 0 {
		b := make([]byte, 8)
		if n, err := rand.Read(b); err == nil && n > 0 {
			sample = b[:n]
		}
	}
	if len(sample) > 0 {
		if n, err := h.Write(sample); err != nil || n != len(sample) {
			return false
		}
	}
	return int(h.Sum32()%100) < pct
}

// scoreDNSBL adds a weight per blocklist zone listing the client address,
// applying Spamhaus DQS key prefixes during lookup while keeping recorded zone
// names redacted.
func (s *Scorer) scoreDNSBL(v *Verdict, in Input, cfg *Config) {
	if s.checkDNSBL == nil || in.ClientIP == nil {
		return
	}
	for _, zone := range cfg.Zones {
		queryZone, displayZone := ApplyDQSKey(zone, cfg.SpamhausDQSKey)
		if queryZone == "" {
			continue
		}
		if s.checkDNSBL(in.ClientIP, queryZone) {
			v.DNSBL = append(v.DNSBL, displayZone)
			v.Score += cfg.Weights.DNSBLHit
			v.Reasons = append(v.Reasons, "listed on DNSBL "+displayZone)
		}
	}
}

func (s *Scorer) scoreURIBL(v *Verdict, in Input, cfg *Config) {
	if len(in.Raw) == 0 || len(cfg.URIBLZones) == 0 {
		return
	}
	var matches []string
	switch {
	case s.checkURIBLKey != nil && (cfg.SpamhausDQSKey != "" || s.checkURIBL == nil):
		matches = s.checkURIBLKey(in.Raw, cfg.URIBLZones, cfg.SpamhausDQSKey)
	case s.checkURIBL != nil:
		matches = s.checkURIBL(in.Raw, cfg.URIBLZones)
	default:
		return
	}
	for _, m := range matches {
		clean := RedactKey(m, cfg.SpamhausDQSKey)
		v.URIBLMatches = append(v.URIBLMatches, clean)
		v.Score += cfg.Weights.URIBLHit
		v.Reasons = append(v.Reasons, "listed on URIBL "+clean)
	}
}

func (s *Scorer) scoreCommercialAPIs(v *Verdict, in Input, cfg *Config) {
	s.scoreAbuseIPDB(v, in, cfg)
	s.scoreVirusTotal(v, in, cfg)
}

func (s *Scorer) scoreAbuseIPDB(v *Verdict, in Input, cfg *Config) {
	if s.checkAbuseIPDB == nil || cfg.AbuseIPDBAPIKey == "" || cfg.Weights.AbuseIPDBHit <= 0 || in.ClientIP == nil {
		return
	}
	score, listed := s.checkAbuseIPDB(in.ClientIP, cfg.AbuseIPDBAPIKey, cfg.AbuseIPDBMinScore)
	v.AbuseIPDBScore = score
	if !listed {
		return
	}
	v.AbuseIPDBListed = true
	v.Score += cfg.Weights.AbuseIPDBHit
	v.Reasons = append(v.Reasons, fmt.Sprintf("AbuseIPDB score %d", score))
}

func (s *Scorer) scoreVirusTotal(v *Verdict, in Input, cfg *Config) {
	if s.checkVT == nil || cfg.VirusTotalAPIKey == "" || cfg.Weights.VirusTotalHit <= 0 || len(in.Raw) == 0 {
		return
	}
	hits := s.checkVT(in.Raw, cfg.VirusTotalAPIKey, cfg.VirusTotalMinMalicious)
	if len(hits) == 0 {
		return
	}
	v.VTHits = append(v.VTHits, hits...)
	v.Score += cfg.Weights.VirusTotalHit
	v.Reasons = append(v.Reasons, "VirusTotal hit: "+strings.Join(hits, ", "))
}

// scoreContent adds the two content signals: the Bayesian probability, where only
// a confident spam score contributes so a weak or unbootstrapped model never
// condemns mail on content alone, and the SpamAssassin rule subset, whose summed
// score contributes one weight once it crosses the SA threshold, however many
// rules matched, so the subset never dominates the verdict on its own.
func (s *Scorer) scoreContent(v *Verdict, in Input, cfg *Config) {
	if len(in.Raw) == 0 {
		return
	}
	if m := s.model.Load(); m != nil && s.extractText != nil {
		v.BayesProb = m.Score(s.extractText(in.Raw))
		if v.BayesProb >= cfg.BayesProb {
			v.Score += cfg.Weights.BayesSpam
			v.Reasons = append(v.Reasons, "Bayesian: likely spam")
		}
	}
	if rs := s.saRules.Load(); rs != nil {
		v.SAScore, v.SAHits = rs.Evaluate(in.Raw)
		if v.SAScore >= cfg.SAThreshold {
			v.Score += cfg.Weights.SARulesHit
			v.Reasons = append(v.Reasons, fmt.Sprintf("SpamAssassin rules (score %.1f)", v.SAScore))
		}
	}
}

// applyAccess lets the operator's allow/block rules override the verdict last. A
// blocklisted sender is always spam; an allowlisted sender is rescued from
// score-based junking, but a hard DMARC failure (a spoofing signal) still wins so
// an allowlisted domain cannot be abused to bypass authentication. An empty
// MailFrom (a bounce) is never matched.
func (s *Scorer) applyAccess(v *Verdict, in Input) {
	acc := s.access.Load()
	if acc == nil || in.MailFrom == "" {
		return
	}
	action := acc.Action(in.MailFrom, in.FromDomain)
	v.AccessMatched = action != ""
	v.AccessAction = action
	switch action {
	case AccessBlock:
		v.Spam = true
		v.Reasons = append(v.Reasons, "blocklisted sender")
	case AccessAllow:
		if v.DMARCReject {
			v.Reasons = append(v.Reasons, "allowlisted sender (overridden by DMARC failure)")
			return
		}
		v.Spam = false
		v.Reasons = append(v.Reasons, "allowlisted sender")
	}
}

// dkimAligned reports whether a valid DKIM signature's domain aligns with the From
// domain (RFC 7489 §3.1.1).
func dkimAligned(fromDomain string, validDKIM []string, strict bool) bool {
	for _, d := range validDKIM {
		if identifierAligned(fromDomain, d, strict) {
			return true
		}
	}
	return false
}

// spfAligned reports whether a passing SPF check on the envelope sender aligns
// with the From domain (RFC 7489 §3.1.2).
func spfAligned(fromDomain, mailFrom string, spf AuthResult, strict bool) bool {
	return spf == AuthPass && identifierAligned(fromDomain, domainOf(mailFrom), strict)
}

// identifierAligned compares an authenticated domain with the From domain: equal
// names in strict mode, equal organizational domains (eTLD+1) in relaxed mode.
func identifierAligned(fromDomain, authDomain string, strict bool) bool {
	from := strings.ToLower(strings.TrimSpace(fromDomain))
	auth := strings.ToLower(strings.TrimSpace(authDomain))
	if from == "" || auth == "" {
		return false
	}
	if strict {
		return from == auth
	}
	return orgDomain(from) == orgDomain(auth)
}

// orgDomain returns a domain's organizational domain (eTLD+1), the unit DMARC
// relaxed alignment compares. It falls back to the input on a parse failure.
func orgDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	if d == "" {
		return ""
	}
	if e, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return e
	}
	return d
}

// Tag prepends advisory X-Spam headers to a raw RFC 5322 message reflecting the
// verdict, so a downstream client can filter on it. The original is not modified;
// a new slice is returned. The headers survive the store because oxcmail preserves
// the X-Spam family through its MIME↔MAPI round trip.
func Tag(raw []byte, v Verdict) []byte {
	status, flag := "No", "NO"
	if v.Spam {
		status, flag = "Yes", "YES"
	}
	hdr := fmt.Sprintf("X-Spam-Flag: %s\r\nX-Spam-Score: %d\r\nX-Spam-Status: %s, score=%d\r\n",
		flag, v.Score, status, v.Score)
	out := make([]byte, 0, len(hdr)+len(raw))
	out = append(out, hdr...)
	// A sender can write its own "X-Spam-Flag: NO", and left beside the verdict a
	// client reading the last occurrence would trust it.
	return appendWithoutFields(out, raw, isSpamField)
}

// appendWithoutFields appends raw to out without the header fields drop selects
// by their first line. Every other line, and the body after the first empty line,
// is copied byte for byte, whatever its line ending.
func appendWithoutFields(out, raw []byte, drop func(line []byte) bool) []byte {
	dropping := false
	for i := 0; i < len(raw); {
		line, next := lineAt(raw, i)
		if isEmptyLine(line) {
			return append(append(out, line...), raw[next:]...)
		}
		if line[0] != ' ' && line[0] != '\t' {
			dropping = drop(line) // a continuation line follows its field
		}
		if !dropping {
			out = append(out, line...)
		}
		i = next
	}
	return out
}

// lineAt returns the line starting at i, its terminator included, and the offset
// of the next line.
func lineAt(raw []byte, i int) ([]byte, int) {
	if j := bytes.IndexByte(raw[i:], '\n'); j >= 0 {
		return raw[i : i+j+1], i + j + 1
	}
	return raw[i:], len(raw)
}

// isEmptyLine reports whether line is the empty line ending a header block.
func isEmptyLine(line []byte) bool {
	return string(line) == "\n" || string(line) == "\r\n"
}

// isSpamField reports whether a header line starts an X-Spam-* field, in any case
// and with any whitespace before the colon.
func isSpamField(line []byte) bool {
	name, _, ok := bytes.Cut(line, []byte(":"))
	if !ok {
		return false
	}
	name = bytes.TrimRight(name, " \t")
	const prefix = "x-spam-"
	return len(name) >= len(prefix) && strings.EqualFold(string(name[:len(prefix)]), prefix)
}

// domainOf extracts the lowercased domain from an address, or "" when it has none.
// The domain follows the last '@', since a quoted local part may hold one
// (RFC 5321 section 4.1.2).
func domainOf(addr string) string {
	a := strings.ToLower(strings.TrimSpace(addr))
	if i := strings.LastIndexByte(a, '@'); i >= 0 {
		return a[i+1:]
	}
	return ""
}

// ParseZones splits a comma-separated list of DNS blocklist zones into a clean
// slice, dropping blanks and surrounding whitespace.
func ParseZones(s string) []string {
	var zones []string
	for z := range strings.SplitSeq(s, ",") {
		if z = strings.TrimSpace(z); z != "" {
			zones = append(zones, z)
		}
	}
	return zones
}
