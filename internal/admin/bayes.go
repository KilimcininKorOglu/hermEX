package admin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// retrainSampleCap bounds how many of a folder's most recent messages each
// mailbox contributes to a retrain, so a very large inbox cannot make the job run
// unbounded.
const retrainSampleCap = 500

// minMailboxContribution is the floor under the per-mailbox cap: below it a large
// instance would train on too little of each mailbox to model anything.
const minMailboxContribution = 50

// perMailboxCap bounds one mailbox's contribution to a class. A folder's contents
// are entirely under its owner's control (anyone can file self-authored messages
// into their own Junk, or leave chosen content in their Inbox), so an unbounded
// share is a poisoning primitive against a model that scores mail for everyone:
// the cap makes one mailbox's influence fall as the instance grows, while the
// floor keeps a small instance trainable.
//
// The cap is the only control that holds here. Anything read out of the message
// itself (a Received header proving it arrived, the sender it claims) is written
// by whoever filed it, so it can be fabricated as easily as the label it would
// vouch for. Bounding the share does not depend on the content being honest.
func perMailboxCap(mailboxes int) int {
	if mailboxes <= 1 {
		return retrainSampleCap
	}
	cap := retrainSampleCap / mailboxes
	if cap < minMailboxContribution {
		return minMailboxContribution
	}
	return cap
}

type antispamArtifactStore interface {
	GetAntispamArtifact(kind string) ([]byte, directory.AntispamArtifactMeta, bool, error)
	SaveAntispamArtifact(kind string, body []byte, updatedAt int64) (directory.AntispamArtifactMeta, error)
}

type nodeMaildirLister interface {
	MaildirsByHomeserver(nodeID int) ([]string, error)
	CountActiveMailboxesOtherHomeserver(nodeID int) (int64, error)
}

func (s *Server) localBayesMaildirs() ([]string, error) {
	if scoped, ok := s.dir.(nodeMaildirLister); ok {
		if remote, rErr := scoped.CountActiveMailboxesOtherHomeserver(s.nodeID); rErr == nil && remote > 0 && s.logger != nil {
			s.logger.Emit(logging.Event{
				Level: logging.LevelWarn, Subsystem: logging.Admin,
				Name:   "bayes.remote_mailboxes_skipped",
				Fields: logging.Fields{"node_id": s.nodeID, "remote_count": remote},
			})
		}
		return scoped.MaildirsByHomeserver(s.nodeID)
	}
	return s.dir.Maildirs()
}

// performBayesRetrain builds a Bayes model from local-node (or full cluster when
// pod bridge is wired) provisioned mailboxes and stores it in MariaDB (or legacy
// disk path for non-DB unit test fakes).
func (s *Server) performBayesRetrain() (string, error) {
	if s.bridge != nil && s.bridge.Router() != nil {
		return s.performClusterBayesRetrain()
	}
	dirs, err := s.localBayesMaildirs()
	if err != nil {
		return "", err
	}
	model := antispam.NewBayesModel()
	nspam, nham, nbox := s.trainBayesDirs(model, dirs)
	if err := s.persistRetrainedModel(model); err != nil {
		return "", err
	}
	return msg("tasks.retrained", strconv.Itoa(nspam), strconv.Itoa(nham), strconv.Itoa(nbox)), nil
}

func (s *Server) performClusterBayesRetrain() (string, error) {
	model := antispam.NewBayesModel()
	var nspam, nham, nbox int
	for _, srv := range s.bridge.Router().EnabledServers() {
		if s.bridge.IsLocalNode(srv.ID) {
			dirs, err := s.localBayesMaildirs()
			if err != nil {
				return "", err
			}
			ls, lh, lb := s.trainBayesDirs(model, dirs)
			nspam, nham, nbox = nspam+ls, nham+lh, nbox+lb
			continue
		}
		resp, err := s.bridge.CollectBayes(context.Background(), srv.ID)
		if err != nil {
			return "", fmt.Errorf("collect bayes from node %d: %w", srv.ID, err)
		}
		if resp.Model != nil {
			model.Merge(resp.Model)
			nspam += resp.Model.SpamMsgs
			nham += resp.Model.HamMsgs
		}
		nbox += resp.Mailboxes
	}
	if err := s.persistRetrainedModel(model); err != nil {
		return "", err
	}
	return msg("tasks.retrained", strconv.Itoa(nspam), strconv.Itoa(nham), strconv.Itoa(nbox)), nil
}

func (s *Server) trainBayesDirs(model *antispam.BayesModel, dirs []string) (nspam, nham, nbox int) {
	limit := perMailboxCap(len(dirs))
	for _, dir := range dirs {
		st, err := objectstore.OpenExisting(dir)
		if errors.Is(err, objectstore.ErrNotProvisioned) {
			continue
		}
		if err != nil {
			s.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Admin,
				Name: "bayes.mailbox_skipped", Err: err.Error()})
			continue
		}
		nspam += trainFolder(st, model, int64(mapi.PrivateFIDJunk), true, limit)
		nham += trainFolder(st, model, int64(mapi.PrivateFIDInbox), false, limit)
		if cerr := st.Close(); cerr != nil {
			s.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Admin,
				Name: "bayes.store_close.fail", Err: cerr.Error()})
		}
		nbox++
	}
	return nspam, nham, nbox
}

func (s *Server) persistRetrainedModel(model *antispam.BayesModel) error {
	if store, ok := s.dir.(antispamArtifactStore); ok {
		var buf bytes.Buffer
		if err := model.Save(&buf); err != nil {
			return err
		}
		if _, err := store.SaveAntispamArtifact(directory.AntispamArtifactBayesModel, buf.Bytes(), time.Now().Unix()); err != nil {
			return err
		}
		return nil
	}
	return model.SaveFile(s.paths.AntispamModelPath())
}

// antispamPageData builds the anti-spam page model: the editable scoring settings
// (the stored row, or the built-in defaults when none has been saved), and the
// status of the Bayesian model and the SpamAssassin ruleset. A setting that could
// not be read is recorded in ReadFailed, and its card shows that in place of its
// form, which would otherwise offer the defaults for a save to store.
func (s *Server) antispamPageData(r *http.Request, notice panelNotice) map[string]any {
	failed := readFailures{}
	data := map[string]any{
		"Nav":        "antispam",
		"CSRF":       csrfCookieValue(r),
		"Notice":     notice,
		"ReadFailed": failed,
	}
	sc, err := s.scoringSettings()
	if s.noteRead(failed, "scoring", "what.scoring", err) {
		data["Weights"] = sc.weights
		data["Threshold"] = sc.threshold
		data["Zones"] = sc.zones
		data["URIBLZones"] = sc.uriblZones
		data["BayesProb"] = sc.bayesProb
		data["DMARCSMTPReject"] = sc.dmarcSMTPReject
		data["HasSpamhausDQSKey"] = sc.hasDQSKey
		data["HasAbuseIPDBAPIKey"] = sc.hasAbuseIPDBKey
		data["AbuseIPDBMinScore"] = sc.abuseIPDBMinScore
		data["HasVirusTotalAPIKey"] = sc.hasVTKey
		data["VirusTotalMinMalicious"] = sc.vtMinMalicious
	}

	s.addModelStatus(data)
	s.addRulesStatus(data, sc)
	s.addGreylistSettings(data, failed)
	s.addInboundLimits(data, failed)
	s.addOutboundSettings(data, failed)
	s.addAutoReplySettings(data, failed)
	s.addRelaySettings(data, failed)
	s.addGatewaySettings(data, failed)
	s.addDigestSettings(data, failed)
	return data
}

// antispamScoring is the editable scoring configuration the page renders: the
// stored row, or the built-in defaults for whatever it does not set.
type antispamScoring struct {
	weights           antispam.Weights
	threshold         int
	zones             string
	uriblZones        string
	bayesProb         float64
	saThreshold       float64
	dmarcSMTPReject   bool
	hasDQSKey         bool
	hasAbuseIPDBKey   bool
	abuseIPDBMinScore int
	hasVTKey          bool
	vtMinMalicious    int
}

// scoringSettings reads the stored scoring settings, falling back to the defaults
// when none has been saved. A failed read returns the defaults with the error.
func (s *Server) scoringSettings() (antispamScoring, error) {
	sc := antispamScoring{
		weights:           antispam.DefaultWeights,
		threshold:         antispam.DefaultThreshold,
		bayesProb:         antispam.DefaultBayesProb,
		saThreshold:       antispam.DefaultSAThreshold,
		abuseIPDBMinScore: antispam.DefaultAbuseIPDBMinScore,
		vtMinMalicious:    antispam.DefaultVTMinMalicious,
	}
	st, found, err := s.dir.GetAntispamSettings()
	if err != nil || !found {
		return sc, err
	}
	sc.weights = weightsFromSettings(st)
	sc.threshold, sc.zones, sc.uriblZones = st.Threshold, st.Zones, st.URIBLZones
	if st.BayesProb > 0 {
		sc.bayesProb = st.BayesProb
	}
	if st.SAThreshold > 0 {
		sc.saThreshold = st.SAThreshold
	}
	sc.dmarcSMTPReject = st.DMARCSMTPReject
	sc.hasDQSKey = st.HasSpamhausDQSKey || st.SpamhausDQSKey != ""
	sc.hasAbuseIPDBKey = st.HasAbuseIPDBAPIKey || st.AbuseIPDBAPIKey != ""
	if st.AbuseIPDBMinScore > 0 {
		sc.abuseIPDBMinScore = st.AbuseIPDBMinScore
	}
	sc.hasVTKey = st.HasVirusTotalAPIKey || st.VirusTotalAPIKey != ""
	if st.VirusTotalMinMalicious > 0 {
		sc.vtMinMalicious = st.VirusTotalMinMalicious
	}
	return sc, nil
}

func (s *Server) addModelStatus(data map[string]any) {
	m, err := s.loadAdminBayesModel()
	switch {
	case err != nil:
		data["ModelError"] = s.notice("antispam.modelUnread", err)
	case m != nil:
		data["ModelTrained"] = true
		data["SpamMsgs"] = m.SpamMsgs
		data["HamMsgs"] = m.HamMsgs
	}
}

func (s *Server) loadAdminBayesModel() (*antispam.BayesModel, error) {
	if store, ok := s.dir.(antispamArtifactStore); ok {
		raw, meta, found, err := store.GetAntispamArtifact(directory.AntispamArtifactBayesModel)
		if err != nil {
			return nil, err
		}
		if found && meta.Kind != "" {
			return antispam.LoadBayesModel(bytes.NewReader(raw))
		}
	}
	return antispam.LoadModelFile(s.paths.AntispamModelPath())
}

func (s *Server) addRulesStatus(data map[string]any, sc antispamScoring) {
	data["SAWeight"] = sc.weights.SARulesHit
	data["SAThreshold"] = sc.saThreshold
	rs, saSource, err := s.loadAdminSARules()
	if err != nil {
		data["RulesError"] = s.notice("antispam.rulesUnread", err)
		return
	}
	rules, metas := rs.RuleCount()
	data["SASource"] = saSource
	data["SARules"] = rules
	data["SAMetas"] = metas
	data["SASkipped"] = rs.SkippedRules
	data["SADropped"] = rs.DroppedMetas
}

func (s *Server) loadAdminSARules() (*antispam.SARuleSet, string, error) {
	if store, ok := s.dir.(antispamArtifactStore); ok {
		raw, meta, found, err := store.GetAntispamArtifact(directory.AntispamArtifactSARules)
		if err != nil {
			return nil, "", err
		}
		if found && meta.Kind != "" {
			return antispam.ParseSARules(string(raw)), "mariadb/antispam_artifacts", nil
		}
	}
	live, err := antispam.LoadRulesFile(s.paths.AntispamRulesPath())
	if err != nil {
		return nil, "", err
	}
	if live != nil {
		return live, "data_dir/" + antispam.RulesFileName, nil
	}
	return antispam.EmbeddedRules(), "antispam.embeddedBaseline", nil
}

// addGreylistSettings reports the greylist toggle and its timings: the stored
// values, or the greylister's built-in defaults (300 s delay, 24 h and 36 d TTLs)
// when none has been saved. Each is recorded in failed when it could not be read.
func (s *Server) addGreylistSettings(data map[string]any, failed readFailures) {
	on, err := s.dir.GetGreylistEnabled()
	if s.noteRead(failed, "greylist", "what.greylist", err) {
		data["GreylistEnabled"] = on
	}
	t, found, err := s.dir.GetGreylistTimings()
	if !s.noteRead(failed, "greylist-timings", "what.greylistTimings", err) {
		return
	}
	if !found {
		t = directory.GreylistTimings{MinDelay: 300, UnconfirmedTTL: 86400, ConfirmedTTL: 3110400}
	}
	data["GreylistMinDelay"] = t.MinDelay
	data["GreylistUnconfirmedTTL"] = t.UnconfirmedTTL
	data["GreylistConfirmedTTL"] = t.ConfirmedTTL
}

// addInboundLimits reports the inbound rate limit (built-in default: disabled, 60
// messages per 60 s) and the message size ceiling. The size is shown in whole MB
// (0 = no limit) and stored as bytes; with nothing saved the server enforces its
// built-in ceiling, so show that rather than 0, which would claim a limit the
// server does not actually apply. Each is recorded in failed when it could not be
// read.
func (s *Server) addInboundLimits(data map[string]any, failed readFailures) {
	rl, rlFound, err := s.dir.GetRateLimitSettings()
	if s.noteRead(failed, "ratelimit", "what.rateLimit", err) {
		if !rlFound {
			rl = directory.RateLimitSettings{Burst: 60, WindowSeconds: 60}
		}
		data["RateLimitEnabled"], data["RateLimitBurst"], data["RateLimitWindow"] = rl.Enabled, rl.Burst, rl.WindowSeconds
	}
	ms, msFound, err := s.dir.GetMessageSizeSettings()
	if s.noteRead(failed, "message-size", "what.messageSize", err) {
		if !msFound {
			ms.MaxInboundBytes = directory.DefaultMaxInboundBytes
		}
		data["MessageSizeMB"] = ms.MaxInboundBytes / (1024 * 1024)
	}
}

// addOutboundSettings reports the outbound abuse limit: the stored settings, or the
// limiter's built-in defaults (disabled, 500 external recipients per 3600 s). It is
// recorded in failed when it could not be read.
func (s *Server) addOutboundSettings(data map[string]any, failed readFailures) {
	ob, found, err := s.dir.GetOutboundSettings()
	if !s.noteRead(failed, "outbound", "what.outbound", err) {
		return
	}
	if !found {
		ob = directory.OutboundSettings{RecipientCap: 500, WindowSeconds: 3600}
	}
	data["OutboundEnabled"] = ob.Enabled
	data["OutboundCap"] = ob.RecipientCap
	data["OutboundWindow"] = ob.WindowSeconds
}

// addRelaySettings reports the outbound delivery retry policy: the stored values,
// or the relay worker's built-in defaults (300 s base backoff, 10 attempts). It is
// recorded in failed when it could not be read.
func (s *Server) addRelaySettings(data map[string]any, failed readFailures) {
	rs, found, err := s.dir.GetRelaySettings()
	if !s.noteRead(failed, "relay", "what.relay", err) {
		return
	}
	if !found {
		rs = directory.NormalizeRelaySettings(directory.RelaySettings{
			BackoffSeconds: directory.DefaultRelayBackoffSeconds,
			MaxAttempts:    directory.DefaultRelayMaxAttempts,
		})
	} else {
		rs = directory.NormalizeRelaySettings(rs)
	}
	data["RelayBackoff"] = rs.BackoffSeconds
	data["RelayMaxAttempts"] = rs.MaxAttempts
	data["RelayDSNDelay"] = rs.DSNDelaySeconds
	data["RelayLaneHighWeight"] = rs.LaneHighWeight
	data["RelayLaneNormalWeight"] = rs.LaneNormalWeight
	data["RelayLaneBulkWeight"] = rs.LaneBulkWeight
	data["RelayHighBackoff"] = rs.HighBackoffSeconds
	data["RelayBulkBackoff"] = rs.BulkBackoffSeconds
	data["RelayFutureReleaseEnabled"] = rs.IsFutureReleaseEnabled()
	data["RelayFutureReleaseMax"] = rs.FutureReleaseMaxSeconds
	data["RelayFutureReleaseUserQuota"] = rs.FutureReleaseUserQuota
	data["RelayFutureReleaseSystemQuota"] = rs.FutureReleaseSystemQuota
	data["RelayDeliverByEnabled"] = rs.IsDeliverByEnabled()
	data["RelayDeliverByMin"] = rs.DeliverByMinSeconds
	data["RelaySMTPMailMax"] = rs.SMTPMailMax
	data["RelaySMTPRcptMax"] = rs.SMTPRcptMax
	data["RelaySMTPRcptDomainMax"] = rs.SMTPRcptDomainMax
	data["RelaySafetyNetEnabled"] = rs.IsSafetyNetEnabled()
	data["RelaySafetyNetRetentionHours"] = rs.SafetyNetRetentionHours
	data["RelaySafetyNetMaxMessageMB"] = rs.SafetyNetMaxMessageMB
	data["RelaySafetyNetMaxStorageMB"] = rs.SafetyNetMaxStorageMB
	data["RelayRRVSEnabled"] = rs.IsRRVSEnabled()
	data["RelayRRVSRejectUnknown"] = rs.RRVSRejectUnknown
	data["RelayNoSolicitingEnabled"] = rs.NoSolicitingEnabled
	data["RelayNoSolicitingKeywords"] = strings.Join(rs.NoSolicitingKeywords, ", ")
	data["RelayXClientTrustedCIDRs"] = strings.Join(rs.XClientTrustedCIDRs, ", ")
	data["RelayXClientAllowLogin"] = rs.XClientAllowLogin
	data["RelayGreetPauseMS"] = rs.GreetPauseMS
	data["RelayGreetPauseExemptCIDRs"] = strings.Join(rs.GreetPauseExemptCIDRs, ", ")
}

// addDigestSettings reports the quarantine digest: the stored settings, or the
// worker's built-in defaults (disabled, every 24 h, no base URL). It also reports
// whether the digest can actually send, because the toggle alone says nothing:
// without a signing secret the worker skips every run, so a panel showing only the
// toggle would report summaries going out that never do. The settings are recorded
// in failed when they could not be read.
func (s *Server) addDigestSettings(data map[string]any, failed readFailures) {
	data["DigestSigningConfigured"] = s.digestSigning
	dg, found, err := s.dir.GetDigestSettings()
	if !s.noteRead(failed, "digest", "what.digest", err) {
		return
	}
	if !found {
		dg = directory.DigestSettings{IntervalHours: 24}
	}
	data["DigestEnabled"] = dg.Enabled
	data["DigestInterval"] = dg.IntervalHours
	data["DigestBaseURL"] = dg.BaseURL
}

// handleUIToggleGreylist turns greylisting on or off. The MTA applies the change
// within about a minute, no restart.
func (s *Server) handleUIToggleGreylist(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	on := r.FormValue("enabled") == "1"
	if err := s.dir.SetGreylistEnabled(on); err != nil {
		s.render(w, r, "greylist-panel", s.antispamPageData(r, s.failNotice("antispam.greylistFailed", err)))
		return
	}
	done := "antispam.greylistDisabled"
	if on {
		done = "antispam.greylistEnabled"
	}
	s.render(w, r, "greylist-panel", s.antispamPageData(r, okNotice(done)))
}

// handleUISaveGreylistTimings persists the greylist timings (the minimum delay before
// a first-seen sender is accepted and the unconfirmed/confirmed sender memory, all in
// seconds). The MTA applies them within about a minute, no restart. A value below 1
// for any field is rejected so the delay is never removed nor a memory window collapsed.
func (s *Server) handleUISaveGreylistTimings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	minDelay, unconfirmedTTL, confirmedTTL := formInt(r, "min_delay"), formInt(r, "unconfirmed_ttl"), formInt(r, "confirmed_ttl")
	if minDelay < 1 || unconfirmedTTL < 1 || confirmedTTL < 1 {
		s.render(w, r, "greylist-panel", s.antispamPageData(r, errorNotice("antispam.timingsInvalid")))
		return
	}
	t := directory.GreylistTimings{MinDelay: int64(minDelay), UnconfirmedTTL: int64(unconfirmedTTL), ConfirmedTTL: int64(confirmedTTL)}
	if err := s.dir.SetGreylistTimings(t); err != nil {
		s.render(w, r, "greylist-panel", s.antispamPageData(r, s.failNotice("antispam.timingsFailed", err)))
		return
	}
	s.render(w, r, "greylist-panel", s.antispamPageData(r, okNotice("antispam.timingsSaved")))
}

// handleUISaveRateLimit persists the inbound rate-limit settings (enable, burst, and
// window). The MTA applies the change within about a minute, no restart. A burst or
// window below 1 is rejected so the limiter is never configured to admit zero
// messages or collapse its window.
func (s *Server) handleUISaveRateLimit(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	burst, window := formInt(r, "burst"), formInt(r, "window")
	if burst < 1 || window < 1 {
		s.render(w, r, "ratelimit-panel", s.antispamPageData(r, errorNotice("antispam.ratelimitInvalid")))
		return
	}
	st := directory.RateLimitSettings{
		Enabled:       r.FormValue("enabled") == "1",
		Burst:         burst,
		WindowSeconds: window,
	}
	if err := s.dir.SetRateLimitSettings(st); err != nil {
		s.render(w, r, "ratelimit-panel", s.antispamPageData(r, s.failNotice("antispam.ratelimitFailed", err)))
		return
	}
	s.render(w, r, "ratelimit-panel", s.antispamPageData(r, okNotice("antispam.ratelimitSaved")))
}

// handleUISaveMessageSize persists the inbound message size limit (entered in whole
// MB; 0 disables the limit). The MTA applies the change within about a minute, no
// restart, advertising it as the SMTP SIZE extension.
func (s *Server) handleUISaveMessageSize(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	mb := formInt(r, "max_mb") // megabytes; 0 disables the limit
	// A count whose byte value overflows int64 would wrap, 2^44 to exactly 0, and
	// silently turn the limit off.
	if mb < 0 || !fitsInBytes(int64(mb), 20) {
		s.render(w, r, "message-size-panel", s.antispamPageData(r, errorNotice("antispam.sizeInvalid")))
		return
	}
	if err := s.dir.SetMessageSizeSettings(directory.MessageSizeSettings{MaxInboundBytes: int64(mb) * 1024 * 1024}); err != nil {
		s.render(w, r, "message-size-panel", s.antispamPageData(r, s.failNotice("antispam.sizeFailed", err)))
		return
	}
	s.render(w, r, "message-size-panel", s.antispamPageData(r, okNotice("antispam.sizeSaved")))
}

// handleUISaveOutbound persists the outbound-abuse settings (enable, external-recipient
// cap, and window). The MTA applies the change within about a minute, no restart. A cap
// or window below 1 is rejected.
func (s *Server) handleUISaveOutbound(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	recipientCap, window := formInt(r, "cap"), formInt(r, "window")
	if recipientCap < 1 || window < 1 {
		s.render(w, r, "outbound-panel", s.antispamPageData(r, errorNotice("antispam.outboundInvalid")))
		return
	}
	st := directory.OutboundSettings{
		Enabled:       r.FormValue("enabled") == "1",
		RecipientCap:  recipientCap,
		WindowSeconds: window,
	}
	if err := s.dir.SetOutboundSettings(st); err != nil {
		s.render(w, r, "outbound-panel", s.antispamPageData(r, s.failNotice("antispam.outboundFailed", err)))
		return
	}
	s.render(w, r, "outbound-panel", s.antispamPageData(r, okNotice("antispam.outboundSaved")))
}

// addAutoReplySettings reports the stored out-of-office subject prefix, or the
// MTA's built-in default when none has been saved. The form shows what the MTA
// would actually use, so it is recorded in failed rather than offered when the
// row could not be read.
func (s *Server) addAutoReplySettings(data map[string]any, failed readFailures) {
	ar, found, err := s.dir.GetAutoReplySettings()
	if !s.noteRead(failed, "autoreply", "what.autoreply", err) {
		return
	}
	prefix := ar.SubjectPrefix
	if !found || prefix == "" {
		prefix = directory.DefaultAutoReplySubjectPrefix
	}
	data["AutoReplyPrefix"] = prefix
}

// handleUISaveAutoReply persists the out-of-office subject prefix. It is used
// for every mailbox that stores no subject of its own, which is every mailbox
// configured over EWS or ActiveSync, since neither protocol carries a subject
// field. An empty prefix restores the built-in default rather than sending
// replies with no subject at all.
func (s *Server) handleUISaveAutoReply(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	prefix := strings.TrimSpace(r.PostFormValue("subject_prefix"))
	if prefix == "" {
		prefix = directory.DefaultAutoReplySubjectPrefix
	}
	if err := s.dir.SetAutoReplySettings(directory.AutoReplySettings{SubjectPrefix: prefix}); err != nil {
		s.render(w, r, "autoreply-panel", s.antispamPageData(r, s.failNotice("antispam.autoreplyFailed", err)))
		return
	}
	s.render(w, r, "autoreply-panel", s.antispamPageData(r, okNotice("antispam.autoreplySaved")))
}

// handleUISaveRelay persists the outbound delivery retry policy (base backoff in
// seconds and the number of attempts before giving up). The MTA applies the change
// within about a minute, no restart. A value below 1 for either is rejected.
func (s *Server) handleUISaveRelay(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	backoff, attempts := formInt(r, "backoff"), formInt(r, "attempts")
	dsnDelay := formInt(r, "dsn_delay_seconds")
	if backoff < 1 || attempts < 1 || dsnDelay < 0 {
		s.render(w, r, "relay-panel", s.antispamPageData(r, errorNotice("antispam.relayInvalid")))
		return
	}
	cur, found, gErr := s.dir.GetRelaySettings()
	if gErr != nil {
		s.render(w, r, "relay-panel", s.antispamPageData(r, s.failNotice("antispam.relayFailed", gErr)))
		return
	}
	if !found {
		cur = directory.NormalizeRelaySettings(directory.RelaySettings{
			BackoffSeconds: directory.DefaultRelayBackoffSeconds,
			MaxAttempts:    directory.DefaultRelayMaxAttempts,
		})
	} else {
		cur = directory.NormalizeRelaySettings(cur)
	}
	next := buildNextRelaySettings(r, cur, backoff, attempts, dsnDelay)
	if err := directory.ValidateRelaySettings(next); err != nil {
		s.render(w, r, "relay-panel", s.antispamPageData(r, errorNotice("antispam.relayLaneInvalid")))
		return
	}
	if err := s.dir.SetRelaySettings(next); err != nil {
		s.render(w, r, "relay-panel", s.antispamPageData(r, s.failNotice("antispam.relayFailed", err)))
		return
	}
	s.render(w, r, "relay-panel", s.antispamPageData(r, okNotice("antispam.relaySaved")))
}

func buildNextRelaySettings(r *http.Request, cur directory.RelaySettings, backoff, attempts, dsnDelay int) directory.RelaySettings {
	frEnabled := cur.IsFutureReleaseEnabled()
	dbEnabled := cur.IsDeliverByEnabled()
	snEnabled := cur.IsSafetyNetEnabled()
	rrvsEnabled := cur.IsRRVSEnabled()
	rrvsRejectUnk := cur.RRVSRejectUnknown
	noSolEnabled := cur.NoSolicitingEnabled
	xcAllowLogin := cur.XClientAllowLogin
	if r.FormValue("ext_fields_present") == "1" {
		frEnabled = r.FormValue("future_release_enabled") == "1"
		dbEnabled = r.FormValue("deliverby_enabled") == "1"
		snEnabled = r.FormValue("safety_net_enabled") == "1"
		rrvsEnabled = r.FormValue("rrvs_enabled") == "1"
		rrvsRejectUnk = r.FormValue("rrvs_reject_unknown") == "1"
		noSolEnabled = r.FormValue("no_soliciting_enabled") == "1"
		xcAllowLogin = r.FormValue("xclient_allow_login") == "1"
	}
	noSolKws := optionalFormCSV(r, "no_soliciting_keywords", cur.NoSolicitingKeywords)
	xcCIDRs := optionalFormCSV(r, "xclient_trusted_cidrs", cur.XClientTrustedCIDRs)
	gpExempt := optionalFormCSV(r, "greet_pause_exempt_cidrs", cur.GreetPauseExemptCIDRs)
	return directory.RelaySettings{
		BackoffSeconds:           backoff,
		MaxAttempts:              attempts,
		DSNDelaySeconds:          dsnDelay,
		LaneHighWeight:           optionalFormInt(r, "lane_high_weight", cur.LaneHighWeight),
		LaneNormalWeight:         optionalFormInt(r, "lane_normal_weight", cur.LaneNormalWeight),
		LaneBulkWeight:           optionalFormInt(r, "lane_bulk_weight", cur.LaneBulkWeight),
		HighBackoffSeconds:       optionalFormInt(r, "high_backoff_seconds", cur.HighBackoffSeconds),
		BulkBackoffSeconds:       optionalFormInt(r, "bulk_backoff_seconds", cur.BulkBackoffSeconds),
		FutureReleaseEnabled:     &frEnabled,
		FutureReleaseMaxSeconds:  optionalFormInt(r, "future_release_max_seconds", cur.FutureReleaseMaxSeconds),
		FutureReleaseUserQuota:   optionalFormInt(r, "future_release_user_quota", cur.FutureReleaseUserQuota),
		FutureReleaseSystemQuota: optionalFormInt(r, "future_release_system_quota", cur.FutureReleaseSystemQuota),
		DeliverByEnabled:         &dbEnabled,
		DeliverByMinSeconds:      optionalFormInt(r, "deliverby_min_seconds", cur.DeliverByMinSeconds),
		SMTPMailMax:              optionalFormInt(r, "smtp_mail_max", cur.SMTPMailMax),
		SMTPRcptMax:              optionalFormInt(r, "smtp_rcpt_max", cur.SMTPRcptMax),
		SMTPRcptDomainMax:        optionalFormInt(r, "smtp_rcpt_domain_max", cur.SMTPRcptDomainMax),
		SafetyNetEnabled:         &snEnabled,
		SafetyNetRetentionHours:  optionalFormInt(r, "safety_net_retention_hours", cur.SafetyNetRetentionHours),
		SafetyNetMaxMessageMB:    optionalFormInt(r, "safety_net_max_message_mb", cur.SafetyNetMaxMessageMB),
		SafetyNetMaxStorageMB:    optionalFormInt(r, "safety_net_max_storage_mb", cur.SafetyNetMaxStorageMB),
		RRVSEnabled:              &rrvsEnabled,
		RRVSRejectUnknown:        rrvsRejectUnk,
		NoSolicitingEnabled:      noSolEnabled,
		NoSolicitingKeywords:     noSolKws,
		XClientTrustedCIDRs:      xcCIDRs,
		XClientAllowLogin:        xcAllowLogin,
		GreetPauseMS:             optionalFormInt(r, "greet_pause_ms", cur.GreetPauseMS),
		GreetPauseExemptCIDRs:    gpExempt,
	}
}

func optionalFormCSV(r *http.Request, name string, fallback []string) []string {
	if r.FormValue("ext_fields_present") != "1" {
		return fallback
	}
	return parseLMTPCIDRList(r.FormValue(name))
}

func optionalFormInt(r *http.Request, name string, fallback int) int {
	if strings.TrimSpace(r.FormValue(name)) == "" {
		return fallback
	}
	return formInt(r, name)
}

// handleUISaveDigest persists the quarantine-digest settings (enable, interval in
// hours, and the externally-reachable base URL release links are built from). The MTA
// applies the change on its next poll. An interval below 1, a base URL that is not an
// http(s) address, or enabling with no base URL is rejected.
func (s *Server) handleUISaveDigest(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	enabled := r.FormValue("enabled") == "1"
	interval := formInt(r, "interval")
	baseURL := strings.TrimSpace(r.FormValue("base_url"))
	switch {
	case interval < 1:
		s.render(w, r, "digest-panel", s.antispamPageData(r, errorNotice("antispam.digestIntervalInvalid")))
		return
	case baseURL != "" && !validBaseURL(baseURL):
		s.render(w, r, "digest-panel", s.antispamPageData(r, errorNotice("antispam.digestURLInvalid")))
		return
	case enabled && baseURL == "":
		s.render(w, r, "digest-panel", s.antispamPageData(r, errorNotice("antispam.digestURLRequired")))
		return
	}
	st := directory.DigestSettings{Enabled: enabled, IntervalHours: interval, BaseURL: baseURL}
	if err := s.dir.SetDigestSettings(st); err != nil {
		s.render(w, r, "digest-panel", s.antispamPageData(r, s.failNotice("antispam.digestFailed", err)))
		return
	}
	notice := okNotice("antispam.digestSaved")
	if enabled && !s.digestSigning {
		notice = warnNotice("antispam.digestNoSecret")
	}
	s.render(w, r, "digest-panel", s.antispamPageData(r, notice))
}

// validBaseURL reports whether s is a full http(s) URL with a host, the form a release
// link can be built from.
func validBaseURL(s string) bool {
	u, err := url.ParseRequestURI(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// weightsFromSettings maps a stored settings row to antispam.Weights for display.
func weightsFromSettings(st directory.AntispamSettings) antispam.Weights {
	return antispam.Weights{
		SPFFail: st.SPFFail, SPFSoftFail: st.SPFSoftFail, DKIMFail: st.DKIMFail, DMARCFail: st.DMARCFail,
		DNSBLHit: st.DNSBLHit, URIBLHit: st.URIBLHit,
		AbuseIPDBHit: st.AbuseIPDBHit, VirusTotalHit: st.VirusTotalHit,
		BayesSpam: st.BayesSpam, SARulesHit: st.SARulesHit,
	}
}

// handleUISaveAntispamSettings persists edited scoring settings. The MTA
// hot-reloads them within about a minute, with no restart.
func (s *Server) handleUISaveAntispamSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	st, errKey := buildAntispamSettingsFromForm(r)
	if errKey != "" {
		s.render(w, r, "scoring-panel", s.antispamPageData(r, errorNotice(errKey)))
		return
	}
	if cur, found, err := s.dir.GetAntispamSettings(); err == nil && found {
		applyCommercialAntispamKeys(r, cur, &st)
	} else {
		applyCommercialAntispamKeys(r, directory.AntispamSettings{}, &st)
	}
	if err := s.dir.SetAntispamSettings(st); err != nil {
		s.render(w, r, "scoring-panel", s.antispamPageData(r, s.failNotice("antispam.scoringFailed", err)))
		return
	}
	s.render(w, r, "scoring-panel", s.antispamPageData(r, okNotice("antispam.scoringSaved")))
}

func buildAntispamSettingsFromForm(r *http.Request) (directory.AntispamSettings, string) {
	if errKey := validateAntispamFormThresholds(r); errKey != "" {
		return directory.AntispamSettings{}, errKey
	}
	st := directory.AntispamSettings{
		SPFFail: formInt(r, "spf_fail"), SPFSoftFail: formInt(r, "spf_softfail"),
		DKIMFail: formInt(r, "dkim_fail"), DMARCFail: formInt(r, "dmarc_fail"),
		DNSBLHit: formInt(r, "dnsbl_hit"), URIBLHit: formInt(r, "uribl_hit"),
		AbuseIPDBHit: formInt(r, "abuseipdb_hit"), VirusTotalHit: formInt(r, "virustotal_hit"),
		BayesSpam: formInt(r, "bayes_spam"), SARulesHit: formInt(r, "sa_rules_hit"),
		Threshold: formInt(r, "threshold"), Zones: strings.TrimSpace(r.FormValue("zones")),
		URIBLZones: strings.TrimSpace(r.FormValue("uribl_zones")), BayesProb: formFloat(r, "bayes_prob"),
		SAThreshold: formFloat(r, "sa_threshold"), DMARCSMTPReject: r.FormValue("dmarc_smtp_reject") == "1" || r.FormValue("dmarc_smtp_reject") == "on",
		AbuseIPDBMinScore: formInt(r, "abuseipdb_min_score"), VirusTotalMinMalicious: formInt(r, "virustotal_min_malicious"),
	}
	if hasNegativeAntispamWeight(st) {
		return directory.AntispamSettings{}, "antispam.weightInvalid"
	}
	return st, ""
}

func validateAntispamFormThresholds(r *http.Request) string {
	if formInt(r, "threshold") < 1 {
		return "antispam.thresholdInvalid"
	}
	if bayesProb := formFloat(r, "bayes_prob"); bayesProb <= 0 || bayesProb > 1 {
		return "antispam.bayesProbInvalid"
	}
	if formFloat(r, "sa_threshold") <= 0 {
		return "antispam.saThresholdInvalid"
	}
	abuseMin, vtMin := formInt(r, "abuseipdb_min_score"), formInt(r, "virustotal_min_malicious")
	if abuseMin < 0 || abuseMin > 100 || vtMin < 0 || vtMin > 70 {
		return "antispam.commercialThresholdInvalid"
	}
	return ""
}

func hasNegativeAntispamWeight(st directory.AntispamSettings) bool {
	return min(st.SPFFail, st.SPFSoftFail, st.DKIMFail, st.DMARCFail, st.DNSBLHit,
		st.URIBLHit, st.AbuseIPDBHit, st.VirusTotalHit, st.BayesSpam, st.SARulesHit) < 0
}

func applyCommercialAntispamKeys(r *http.Request, cur directory.AntispamSettings, dst *directory.AntispamSettings) {
	dst.SpamhausDQSKey = resolveSecretFormField(r, "spamhaus_dqs_key", "clear_spamhaus_dqs_key", cur.SpamhausDQSKey)
	dst.AbuseIPDBAPIKey = resolveSecretFormField(r, "abuseipdb_api_key", "clear_abuseipdb_api_key", cur.AbuseIPDBAPIKey)
	dst.VirusTotalAPIKey = resolveSecretFormField(r, "virustotal_api_key", "clear_virustotal_api_key", cur.VirusTotalAPIKey)
}

func resolveSecretFormField(r *http.Request, keyField, clearField, existing string) string {
	if r.FormValue(clearField) == "1" || r.FormValue(clearField) == "on" {
		return ""
	}
	if val := strings.TrimSpace(r.FormValue(keyField)); val != "" {
		return val
	}
	return existing
}

// formInt reads a non-negative integer form field: 0 when the field is blank, -1
// when it holds anything that is not a non-negative whole number. Several fields
// read 0 as off or keep forever, so a typo must not read as 0: every caller
// refuses a negative value.
func formInt(r *http.Request, name string) int {
	v := strings.TrimSpace(r.FormValue(name))
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// formRights reads a folder rights mask. ok is false when the field is blank or not
// a 32-bit unsigned number: read as 0 it silently revoked every right the member held.
func formRights(r *http.Request) (uint32, bool) {
	n, err := strconv.ParseUint(strings.TrimSpace(r.PostFormValue("rights")), 10, 32)
	return uint32(n), err == nil
}

// formMemberID reads the permission member id of a remove form. ok is false when it
// is not a number: read as 0 it named the default member, so a typo removed the
// folder's default grant.
func formMemberID(r *http.Request) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("memberID")), 10, 64)
	return n, err == nil
}

// formFloat reads a non-negative float form field, returning 0 when absent or
// unparseable so the caller's range check rejects it.
func formFloat(r *http.Request, name string) float64 {
	f, err := strconv.ParseFloat(strings.TrimSpace(r.FormValue(name)), 64)
	if err != nil || f < 0 {
		return 0
	}
	return f
}

// handleUIAntispam renders the anti-spam page (system admins).
func (s *Server) handleUIAntispam(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	s.render(w, r, "antispam.html", s.antispamPageData(r, panelNotice{}))
}

// handleUIRetrainBayes enqueues a Bayesian model retrain as an async task and
// re-renders the page acknowledging it; the result appears on the Task queue.
func (s *Server) handleUIRetrainBayes(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := s.dir.CreateTask("bayes-retrain", "", cl.Login)
	if err != nil {
		s.render(w, r, "antispam-panel", s.antispamPageData(r, s.failNotice("antispam.retrainQueueFailed", err)))
		return
	}
	s.render(w, r, "antispam-panel", s.antispamPageData(r,
		okNotice(msg("antispam.retrainQueued", strconv.FormatInt(id, 10)))))
}

// trainFolder trains the model on up to limit of a folder's most recent messages
// with the given label, returning the number trained.
func trainFolder(st *objectstore.Store, m *antispam.BayesModel, folder int64, spam bool, limit int) int {
	msgs, err := st.ListMessages(folder)
	if err != nil {
		return 0
	}
	if len(msgs) > retrainSampleCap {
		msgs = msgs[len(msgs)-retrainSampleCap:]
	}
	n := 0
	for i := len(msgs) - 1; i >= 0 && n < limit; i-- {
		raw, err := st.GetMessageRaw(folder, msgs[i].UID)
		if err != nil {
			continue
		}
		m.Train(antispam.MessageText(raw), spam)
		n++
	}
	return n
}
