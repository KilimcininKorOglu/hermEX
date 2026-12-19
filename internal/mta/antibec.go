package mta

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/antibec"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/smtp"
)

// AntiBECDirectory provides the scoped policy, VIP, domain, event, and webhook
// operations required by MTA Anti-BEC enforcement.
type AntiBECDirectory interface {
	DomainScope(domain string) (domainID, orgID int64, found bool, err error)
	ListDomains() ([]directory.DomainInfo, error)
	EffectiveAntiBECPolicy(domainID, orgID int64) (directory.AntiBECPolicy, error)
	EffectiveAntiBECVIPs(domainID, orgID int64) ([]directory.AntiBECVIP, error)
	ListAntiBECDirectoryVIPs(domainID, orgID int64) ([]directory.AntiBECVIP, error)
	RecordAntiBECEvent(ev directory.AntiBECEvent) (int64, error)
	EmitWebhookEvent(ev directory.WebhookEvent)
}

type becQuarantineStore interface {
	QuarantineMessage(directory.QuarantineEntry) (int64, error)
	SaveQuarantinePayload(id int64, body []byte, createdAt int64) error
	GetAVQuarantineSettings() (directory.AVQuarantineSettings, error)
}

type antiBECConfig struct {
	dir    AntiBECDirectory
	logger *logging.Logger
}

type becDeliveryOverride struct {
	skip       bool
	rejected   bool
	quarantine bool
	res        antibec.EvalResult
	pol        directory.AntiBECPolicy
}

var becCtx atomic.Pointer[antiBECConfig]

// EnableAntiBEC installs the package-level Anti-BEC evaluator across SMTP,
// submission, and fetchmail delivery paths. Passing nil disables enforcement.
func EnableAntiBEC(dir AntiBECDirectory, logger *logging.Logger) {
	if dir == nil {
		becCtx.Store(nil)
		return
	}
	becCtx.Store(&antiBECConfig{dir: dir, logger: logger})
}

// EvaluateAntiBECForDomain evaluates raw against the effective policy, scoped
// VIP list, optional directory names, and tenant-internal domains of (domainID, orgID).
func EvaluateAntiBECForDomain(dir AntiBECDirectory, domainID, orgID int64, envFrom string, raw []byte) (antibec.EvalResult, directory.AntiBECPolicy, error) {
	pol, err := dir.EffectiveAntiBECPolicy(domainID, orgID)
	if err != nil {
		return antibec.EvalResult{}, directory.AntiBECPolicy{}, err
	}
	internalDoms, err := internalDomainsForScope(dir, domainID, orgID)
	if err != nil {
		return antibec.EvalResult{}, pol, err
	}
	vips, err := loadVIPCandidates(dir, domainID, orgID, pol.AutoProtectDirectory)
	if err != nil {
		return antibec.EvalResult{}, pol, err
	}
	res := antibec.Evaluate(antibec.EvalInput{
		EnvelopeFrom:    envFrom,
		RawMessage:      raw,
		InternalDomains: internalDoms,
		Policy:          pol,
		VIPs:            vips,
	})
	return res, pol, nil
}

func internalDomainsForScope(dir AntiBECDirectory, domainID, orgID int64) ([]string, error) {
	doms, err := dir.ListDomains()
	if err != nil {
		return nil, err
	}
	var out []string
	scopeIDs := map[int64]bool{}
	for i := range doms {
		d := doms[i]
		if d.Status != 0 {
			continue
		}
		if d.ID == domainID || (orgID > 0 && d.OrgID == orgID) {
			out = append(out, strings.ToLower(strings.TrimSpace(d.Name)))
			scopeIDs[d.ID] = true
		}
	}
	return appendScopedDomainAliases(dir, scopeIDs, out)
}

func appendScopedDomainAliases(dir AntiBECDirectory, scopeIDs map[int64]bool, out []string) ([]string, error) {
	type domainAliasLister interface {
		ListDomainAliases() ([]directory.DomainAlias, error)
	}
	al, ok := dir.(domainAliasLister)
	if !ok || len(scopeIDs) == 0 {
		return out, nil
	}
	aliases, err := al.ListDomainAliases()
	if err != nil {
		return nil, err
	}
	for i := range aliases {
		a := aliases[i]
		if a.Status == 0 && scopeIDs[a.TargetDomainID] {
			out = append(out, strings.ToLower(strings.TrimSpace(a.AliasDomain)))
		}
	}
	return out, nil
}

func loadVIPCandidates(dir AntiBECDirectory, domainID, orgID int64, includeDirectory bool) ([]antibec.VIPCandidate, error) {
	manual, err := dir.EffectiveAntiBECVIPs(domainID, orgID)
	if err != nil {
		return nil, err
	}
	out := make([]antibec.VIPCandidate, 0, len(manual))
	for i := range manual {
		out = append(out, antibec.VIPCandidate{
			DisplayName: manual[i].DisplayName,
			Email:       manual[i].Email,
			Aliases:     manual[i].Aliases,
		})
	}
	if !includeDirectory {
		return out, nil
	}
	dirVIPs, err := dir.ListAntiBECDirectoryVIPs(domainID, orgID)
	if err != nil {
		return nil, err
	}
	for i := range dirVIPs {
		out = append(out, antibec.VIPCandidate{
			DisplayName: dirVIPs[i].DisplayName,
			Email:       dirVIPs[i].Email,
		})
	}
	return out, nil
}

func applyBECMessageTransforms(raw []byte, sender string, pol directory.AntiBECPolicy, res antibec.EvalResult) []byte {
	out := antibec.StampHeaders(raw, res)
	if res.IsExternal && !res.Allowlisted && res.SubjectPrefix != "" {
		out = antibec.PrependSubjectPrefix(out, res.SubjectPrefix)
	}
	return antibec.ApplyBanners(out, sender, pol, res)
}

func applyBECTransforms(raw []byte, folder int64, sender string, pol directory.AntiBECPolicy, res antibec.EvalResult) ([]byte, int64) {
	out := applyBECMessageTransforms(raw, sender, pol, res)
	if res.BECMatched && res.Action == directory.AntiBECActionJunk {
		folder = int64(mapi.PrivateFIDJunk)
	}
	return out, folder
}

func (s *session) applySessionAntiBEC(sc *scoring, received time.Time) (bool, error) {
	cfg := becCtx.Load()
	if cfg == nil || len(s.targets) == 0 {
		return false, nil
	}
	overrides := make(map[string]becDeliveryOverride, len(s.targets))
	skipped := 0
	rejected := 0
	for i := range s.targets {
		rcpt := s.targets[i].addr
		ov := evaluateAndEnforceBEC(cfg, s.from, rcpt, sc.original, s.traceIDs, received)
		overrides[strings.ToLower(rcpt)] = ov
		if ov.skip {
			skipped++
		}
		if ov.rejected {
			rejected++
		}
	}
	s.becOverrides = overrides
	hasOther := len(s.relayTargets) > 0 || len(s.forwards) > 0
	if !hasOther && skipped == len(s.targets) {
		if rejected > 0 {
			return true, &smtp.PermError{Message: "5.7.1 message rejected by Anti-BEC policy"}
		}
		return true, nil
	}
	return false, nil
}

func evaluateAndEnforceBEC(cfg *antiBECConfig, envFrom, rcpt string, raw []byte, traceIDs map[string]string, when time.Time) becDeliveryOverride {
	dom := domainPart(rcpt)
	domID, orgID, found, err := cfg.dir.DomainScope(dom)
	if err != nil || !found {
		if err != nil {
			logging.SettingsReadFailed(cfg.logger, "mta", "antibec_scope", "skipping Anti-BEC check", err)
		}
		return becDeliveryOverride{}
	}
	res, pol, err := EvaluateAntiBECForDomain(cfg.dir, domID, orgID, envFrom, raw)
	if err != nil {
		logging.SettingsReadFailed(cfg.logger, "mta", "antibec_eval", "skipping Anti-BEC check, failing open", err)
		return becDeliveryOverride{}
	}
	return enforceBECDecision(cfg, domID, dom, envFrom, rcpt, raw, pol, res, traceIDs, when)
}

func enforceBECDecision(cfg *antiBECConfig, domID int64, domName, envFrom, rcpt string, raw []byte, pol directory.AntiBECPolicy, res antibec.EvalResult, traceIDs map[string]string, when time.Time) becDeliveryOverride {
	if !res.IsExternal || res.Allowlisted {
		return becDeliveryOverride{res: res, pol: pol}
	}
	ov := becDeliveryOverride{res: res, pol: pol}
	var quarID int64
	if res.BECMatched {
		switch res.Action {
		case directory.AntiBECActionReject:
			ov.skip = true
			ov.rejected = true
		case directory.AntiBECActionQuarantine:
			ov.skip = true
			ov.quarantine = true
			quarID = quarantineBECMessage(cfg, domID, envFrom, rcpt, raw, res, when)
		}
		recordBECEventAndWebhook(cfg, domID, domName, rcpt, res, quarID, when)
	}
	traceAntiBEC(traceIDs, rcpt, res, quarID, when)
	return ov
}

func quarantineBECMessage(cfg *antiBECConfig, domID int64, envFrom, rcpt string, raw []byte, res antibec.EvalResult, when time.Time) int64 {
	qs, ok := cfg.dir.(becQuarantineStore)
	if !ok {
		return 0
	}
	retain := directory.AVDefaultRetainDays
	if st, err := qs.GetAVQuarantineSettings(); err == nil && st.RetainDays >= directory.AVMinRetainDays {
		retain = st.RetainDays
	}
	id, err := qs.QuarantineMessage(directory.QuarantineEntry{
		Direction:    "bec",
		MailFrom:     envFrom,
		Recipients:   []string{rcpt},
		Subject:      res.Subject,
		VirusName:    res.MatchType,
		InfectedFile: res.MatchedTarget,
		DomainID:     domID,
		CreatedAt:    when.Unix(),
		SizeBytes:    int64(len(raw)),
		ExpiresAt:    when.Add(time.Duration(retain) * 24 * time.Hour).Unix(),
	})
	if err != nil {
		logAntiBECFail(cfg, "quarantine", rcpt, err)
		return 0
	}
	if sErr := qs.SaveQuarantinePayload(id, raw, when.Unix()); sErr != nil {
		logAntiBECFail(cfg, "quarantine_payload", rcpt, sErr)
	}
	return id
}

func recordBECEventAndWebhook(cfg *antiBECConfig, domID int64, domName, rcpt string, res antibec.EvalResult, quarID int64, when time.Time) {
	ev := directory.AntiBECEvent{
		DomainID:      domID,
		Recipient:     rcpt,
		SenderEmail:   res.SenderEmail,
		SenderName:    res.SenderName,
		Subject:       res.Subject,
		MessageID:     res.MessageID,
		MatchType:     res.MatchType,
		MatchedTarget: res.MatchedTarget,
		Reason:        res.Reason,
		ActionTaken:   res.Action,
		QuarantineID:  quarID,
		OccurredAt:    when.Unix(),
	}
	evID, err := cfg.dir.RecordAntiBECEvent(ev)
	if err != nil {
		logAntiBECFail(cfg, "record_event", rcpt, err)
	}
	cfg.dir.EmitWebhookEvent(directory.WebhookEvent{
		EventType:  directory.WebhookEventBECDetected,
		DomainID:   domID,
		DomainName: domName,
		Actor:      res.SenderEmail,
		Subject:    res.Subject,
		Data: map[string]any{
			"event_id":       evID,
			"recipient":      rcpt,
			"sender_email":   res.SenderEmail,
			"sender_name":    res.SenderName,
			"match_type":     res.MatchType,
			"matched_target": res.MatchedTarget,
			"reason":         res.Reason,
			"action":         res.Action,
			"quarantine_id":  quarID,
		},
		OccurredAt: when.Unix(),
	})
}

func logAntiBECFail(cfg *antiBECConfig, op, target string, err error) {
	if cfg == nil || cfg.logger == nil || err == nil {
		return
	}
	cfg.logger.Emit(logging.Event{
		Level:     logging.LevelWarn,
		Subsystem: logging.MTA,
		Name:      "antibec.fail",
		User:      target,
		Fields:    logging.Fields{"op": op},
		Err:       err.Error(),
	})
}

// ApplyFetchedAntiBEC evaluates fetched mail before transport rules and local
// delivery, stripping spoofed headers and returning handled=true when rejected
// or quarantined.
func ApplyFetchedAntiBEC(mailbox string, raw []byte, when time.Time) ([]byte, bool) {
	clean := antibec.StripUntrustedHeaders(raw)
	cfg := becCtx.Load()
	if cfg == nil {
		return clean, false
	}
	sender := fetchedHeaderFrom(clean)
	ov := evaluateAndEnforceBEC(cfg, sender, mailbox, clean, nil, when)
	if ov.skip {
		return clean, true
	}
	if !ov.res.IsExternal || ov.res.Allowlisted {
		return clean, false
	}
	return applyBECMessageTransforms(clean, sender, ov.pol, ov.res), false
}

func applyBECOverrideMap(overrides map[string]becDeliveryOverride, rcpt string, raw []byte, folder int64, sender string) (out []byte, nextFolder int64, skip bool) {
	if len(overrides) == 0 {
		return raw, folder, false
	}
	ov, ok := overrides[strings.ToLower(rcpt)]
	if !ok {
		return raw, folder, false
	}
	if ov.skip {
		return raw, folder, true
	}
	if !ov.res.IsExternal || ov.res.Allowlisted {
		return raw, folder, false
	}
	nextRaw, nextFold := applyBECTransforms(raw, folder, sender, ov.pol, ov.res)
	return nextRaw, nextFold, false
}

func applyLocalAntiBEC(from, rcpt string, raw, stored []byte, folder int64, when time.Time) (outRaw, outStored []byte, outFolder int64, skip, rejected bool) {
	cfg := becCtx.Load()
	if cfg == nil || from == "" {
		return raw, stored, folder, false, false
	}
	ov := evaluateAndEnforceBEC(cfg, from, rcpt, raw, nil, when)
	if ov.skip {
		return raw, stored, folder, true, ov.rejected
	}
	if !ov.res.IsExternal || ov.res.Allowlisted {
		return raw, stored, folder, false, false
	}
	nextRaw, nextFold := applyBECTransforms(raw, folder, from, ov.pol, ov.res)
	nextStored := applyBECMessageTransforms(stored, from, ov.pol, ov.res)
	return nextRaw, nextStored, nextFold, false, false
}

func antiBECRejectError() error {
	return fmt.Errorf("5.7.1 message rejected by Anti-BEC policy")
}
