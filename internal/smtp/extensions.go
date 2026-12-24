package smtp

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Default settings for RFC 4865 FUTURERELEASE, RFC 2852 DELIVERBY, and RFC 9422 LIMITS.
const (
	DefaultFutureReleaseMaxInterval = 604800 // 7 days
	DefaultDeliverByMinSeconds      = 60
	DefaultMailMax                  = 100
	DefaultRcptMax                  = MaxRecipients
	DefaultRcptDomainMax            = 100
	maxFutureReleaseRFCInterval     = 999999999
	maxDeliverBySeconds             = 999999999
	maxSMTPLimitsValue              = 999999
)

// FutureReleaseConfig configures RFC 4865 FUTURERELEASE on submission listeners.
type FutureReleaseConfig struct {
	Enabled     bool
	MaxInterval int64
}

// DeliverByConfig configures RFC 2852 DELIVERBY advertisement and validation.
type DeliverByConfig struct {
	Enabled   bool
	MinByTime int64
}

// LimitsConfig configures RFC 9422 LIMITS advertisement and session enforcement.
type LimitsConfig struct {
	MailMax       int
	RcptMax       int
	RcptDomainMax int
}

// SetFutureReleaseConfig sets RFC 4865 FUTURERELEASE policy atomically.
func (s *Server) SetFutureReleaseConfig(cfg FutureReleaseConfig) {
	if cfg.MaxInterval < 0 {
		cfg.MaxInterval = 0
	}
	if cfg.MaxInterval > maxFutureReleaseRFCInterval {
		cfg.MaxInterval = maxFutureReleaseRFCInterval
	}
	s.futureReleaseCfg.Store(&cfg)
}

func (s *Server) futureReleaseConfig() FutureReleaseConfig {
	if p := s.futureReleaseCfg.Load(); p != nil {
		return *p
	}
	return FutureReleaseConfig{Enabled: true, MaxInterval: DefaultFutureReleaseMaxInterval}
}

// SetDeliverByConfig sets RFC 2852 DELIVERBY policy atomically.
func (s *Server) SetDeliverByConfig(cfg DeliverByConfig) {
	if cfg.MinByTime < 0 {
		cfg.MinByTime = 0
	}
	if cfg.MinByTime > maxDeliverBySeconds {
		cfg.MinByTime = maxDeliverBySeconds
	}
	s.deliverByCfg.Store(&cfg)
}

func (s *Server) deliverByConfig() DeliverByConfig {
	if p := s.deliverByCfg.Load(); p != nil {
		return *p
	}
	return DeliverByConfig{Enabled: true, MinByTime: DefaultDeliverByMinSeconds}
}

// SetLimitsConfig sets RFC 9422 LIMITS caps atomically.
func (s *Server) SetLimitsConfig(cfg LimitsConfig) {
	s.limitsCfg.Store(&cfg)
}

func (s *Server) limitsConfig() LimitsConfig {
	if p := s.limitsCfg.Load(); p != nil {
		return *p
	}
	return LimitsConfig{
		MailMax:       DefaultMailMax,
		RcptMax:       DefaultRcptMax,
		RcptDomainMax: DefaultRcptDomainMax,
	}
}

func (s *Server) serverNow() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func formatFutureReleaseEHLO(cfg FutureReleaseConfig, now time.Time) string {
	maxSec := cfg.MaxInterval
	if maxSec <= 0 {
		return ""
	}
	maxUntil := now.UTC().Add(time.Duration(maxSec) * time.Second).Format("2006-01-02T15:04:05Z")
	return fmt.Sprintf("FUTURERELEASE %d %s", maxSec, maxUntil)
}

func formatDeliverByEHLO(cfg DeliverByConfig) string {
	if cfg.MinByTime > 0 {
		return fmt.Sprintf("DELIVERBY %d", cfg.MinByTime)
	}
	return "DELIVERBY"
}

func formatLimitsEHLO(cfg LimitsConfig) string {
	parts := make([]string, 0, 3)
	if validLimitsValue(cfg.RcptMax) {
		parts = append(parts, fmt.Sprintf("RCPTMAX=%d", cfg.RcptMax))
	}
	if validLimitsValue(cfg.MailMax) {
		parts = append(parts, fmt.Sprintf("MAILMAX=%d", cfg.MailMax))
	}
	if validLimitsValue(cfg.RcptDomainMax) {
		parts = append(parts, fmt.Sprintf("RCPTDOMAINMAX=%d", cfg.RcptDomainMax))
	}
	if len(parts) == 0 {
		return ""
	}
	return "LIMITS " + strings.Join(parts, " ")
}

func validLimitsValue(n int) bool {
	return n >= 1 && n <= maxSMTPLimitsValue
}

func parseFutureReleaseParam(arg string, submission bool, cfg FutureReleaseConfig, now time.Time) (req string, releaseAt time.Time, code int, msg string, ok bool) {
	key, val, present, valid := findSingleHoldParam(arg)
	if !present {
		return "", time.Time{}, 0, "", true
	}
	if !valid || !submission || !cfg.Enabled || cfg.MaxInterval <= 0 {
		return "", time.Time{}, 501, "5.5.4 syntax error in FUTURERELEASE parameter", false
	}
	if key == "HOLDFOR" {
		return parseHoldFor(val, cfg.MaxInterval, now)
	}
	return parseHoldUntil(val, cfg.MaxInterval, now)
}

func findSingleHoldParam(arg string) (key, val string, present, ok bool) {
	_, after, found := strings.Cut(arg, ">")
	if !found {
		return "", "", false, true
	}
	count := 0
	for f := range strings.FieldsSeq(after) {
		k, v, hasEq := strings.Cut(f, "=")
		up := strings.ToUpper(k)
		if up != "HOLDFOR" && up != "HOLDUNTIL" {
			continue
		}
		count++
		if !hasEq || v == "" {
			return up, "", true, false
		}
		key, val = up, v
	}
	if count == 0 {
		return "", "", false, true
	}
	return key, val, true, count == 1
}

func parseHoldFor(val string, maxInterval int64, now time.Time) (string, time.Time, int, string, bool) {
	if !isPositiveDecimalNoLeadingZero(val, 9) {
		return "", time.Time{}, 501, "5.5.4 invalid HOLDFOR interval", false
	}
	secs, err := strconv.ParseInt(val, 10, 64)
	if err != nil || secs < 1 || secs > maxInterval {
		return "", time.Time{}, 501, "5.5.4 HOLDFOR exceeds maximum interval", false
	}
	return "for;" + val, now.UTC().Add(time.Duration(secs) * time.Second), 0, "", true
}

func parseHoldUntil(val string, maxInterval int64, now time.Time) (string, time.Time, int, string, bool) {
	if !strings.HasSuffix(val, "Z") {
		return "", time.Time{}, 501, "5.5.4 HOLDUNTIL must be normalized to UTC (Z)", false
	}
	ts, err := time.Parse(time.RFC3339, val)
	if err != nil {
		return "", time.Time{}, 501, "5.5.4 invalid HOLDUNTIL timestamp", false
	}
	maxAt := now.UTC().Add(time.Duration(maxInterval) * time.Second)
	if !ts.After(now.UTC()) || ts.After(maxAt) {
		return "", time.Time{}, 501, "5.5.4 HOLDUNTIL out of allowed range", false
	}
	norm := ts.UTC().Format(time.RFC3339)
	return "until;" + norm, ts.UTC(), 0, "", true
}

func isPositiveDecimalNoLeadingZero(s string, maxDigits int) bool {
	if len(s) == 0 || len(s) > maxDigits || s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseDeliverByParam(arg string, cfg DeliverByConfig, now time.Time) (byAt time.Time, mode string, trace bool, code int, msg string, ok bool) {
	raw, present, valid := findSingleBYParam(arg)
	if !present {
		return time.Time{}, "", false, 0, "", true
	}
	if !valid || !cfg.Enabled {
		return time.Time{}, "", false, 501, "5.5.4 syntax error in BY parameter", false
	}
	secs, mode, trace, parsedOK := splitBYValue(raw)
	if !parsedOK {
		return time.Time{}, "", false, 501, "5.5.4 syntax error in BY parameter", false
	}
	if mode == "R" && secs <= 0 {
		return time.Time{}, "", false, 501, "5.5.4 BY time must be positive for mode R", false
	}
	if mode == "R" && cfg.MinByTime > 0 && secs < cfg.MinByTime {
		return time.Time{}, "", false, 555, "5.5.4 BY time below server minimum", false
	}
	return now.UTC().Add(time.Duration(secs) * time.Second), mode, trace, 0, "", true
}

func findSingleBYParam(arg string) (val string, present, ok bool) {
	_, after, found := strings.Cut(arg, ">")
	if !found {
		return "", false, true
	}
	count := 0
	for f := range strings.FieldsSeq(after) {
		k, v, hasEq := strings.Cut(f, "=")
		if !strings.EqualFold(k, "BY") {
			continue
		}
		count++
		if !hasEq || v == "" {
			return "", true, false
		}
		val = v
	}
	if count == 0 {
		return "", false, true
	}
	return val, true, count == 1
}

func splitBYValue(raw string) (secs int64, mode string, trace, ok bool) {
	numStr, modePart, hasSemi := strings.Cut(raw, ";")
	if !hasSemi || !isSignedDigits(numStr, 9) {
		return 0, "", false, false
	}
	n, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil || n < -maxDeliverBySeconds || n > maxDeliverBySeconds {
		return 0, "", false, false
	}
	up := strings.ToUpper(modePart)
	switch up {
	case "N", "R":
		return n, up, false, true
	case "NT", "RT":
		return n, up[:1], true, true
	default:
		return 0, "", false, false
	}
}

func isSignedDigits(s string, maxDigits int) bool {
	if s == "" {
		return false
	}
	if s[0] == '+' || s[0] == '-' {
		s = s[1:]
	}
	if len(s) == 0 || len(s) > maxDigits {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func rcptDomainLower(addr string) string {
	_, dom, ok := strings.Cut(addr, "@")
	if !ok {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(dom))
}
