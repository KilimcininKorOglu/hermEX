package mailflow

import (
	"context"
	"slices"
	"strings"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

// Directory declares the read-only directory methods consumed by the dry-run simulator.
// *directory.SQLDirectory implements this interface directly.
type Directory interface {
	DomainScope(domain string) (domainID, orgID int64, found bool, err error)
	IsLocalDomain(domain string) (bool, error)
	ListDomains() ([]directory.DomainInfo, error)
	ListDomainAliases() ([]directory.DomainAlias, error)
	Identities(login string) ([]string, error)
	CanonicalAccount(login string) (string, bool)
	ResolveRoute(address string) (string, int, bool)
	ResolveCatchAll(address string) (string, bool)
	GetForward(address string) (directory.ForwardInfo, bool, error)
	ExpandMList(listAddr, from string) ([]string, directory.MListResult, error)
	ListMLists() ([]directory.MListInfo, error)
	Privileges(user string) (directory.ServicePrivileges, bool)
	PlusAddressingEnabled(domain string) bool
	GetAntispamSettings() (directory.AntispamSettings, bool, error)
	ListSenderRules() ([]directory.SenderRule, error)
	RecipientRulesForMaildir(maildir string) (map[string]string, error)
	SpamThresholdForMaildir(maildir string) (int, bool, error)
	EffectiveAntiBECPolicy(domainID, orgID int64) (directory.AntiBECPolicy, error)
	EffectiveDomainArchivePolicy(domain string) (directory.ArchivePolicySettings, int64, error)
	EffectiveAntiBECVIPs(domainID, orgID int64) ([]directory.AntiBECVIP, error)
	ListAntiBECDirectoryVIPs(domainID, orgID int64) ([]directory.AntiBECVIP, error)
	ListActiveTransportRules() ([]directory.TransportRule, error)
	GetModerationSettings() (directory.ModerationSettings, bool, error)
	ListActiveDLPRules() ([]directory.DLPRule, error)
	ListActiveJournalRules() ([]directory.JournalRule, error)
	GetSieveSettings() (directory.SieveSettings, bool, error)
	EffectiveSieveRuleMode(domain string) (string, error)
	ResolveSieveGlobalScript(domain, name string) (directory.SieveGlobalScript, bool, error)
	GetIMAPServerMetadata(entry string) (string, bool, error)
	SplitRelayHost(domain string) (string, error)
	GetSMTPGateway(domain string) (directory.SMTPGateway, bool, error)
	ResolveDomainEgressIPs(domain string) (string, []directory.EgressIP, error)
	GetSpamTrapSettings() (directory.SpamTrapSettings, error)
	IsSpamTrapIPBlocked(ip string, nowUnix int64) (directory.SpamTrapBlockedIP, bool, error)
	LookupActiveSpamTrap(address string) (directory.SpamTrap, bool, error)
	ListActiveRecipientRoutingRulesForDomain(domainName string) ([]directory.RecipientRoutingRule, error)
}

// Deps bundles the read-only runtime dependencies for Simulate.
type Deps struct {
	Dir         Directory
	Hostname    string
	LoadBayes   func() (*antispam.BayesModel, error)
	LoadSARules func() (*antispam.SARuleSet, string, error)
	OpenStore   func(maildir string) (*objectstore.Store, error)
	Now         func() time.Time
}

type domainResolver struct {
	dir Directory
}

func (r domainResolver) ResolveDomain(domain string) (domainID, orgID int64, isLocal bool, err error) {
	return r.dir.DomainScope(domain)
}

type simState struct {
	deps      Deps
	req       SimulateRequest
	msg       PreparedMessage
	now       time.Time
	resp      SimulateResponse
	routes    []resolvedRecipient
	localDoms map[int64]int64
}

// Simulate runs a complete read-only mail flow evaluation without queuing,
// delivering, mutating mailbox stores, recording duplicates, or consuming egress quotas.
func Simulate(ctx context.Context, deps Deps, req SimulateRequest) (SimulateResponse, error) {
	now := time.Now().UTC()
	if deps.Now != nil {
		now = deps.Now().UTC()
	}
	if deps.OpenStore == nil {
		deps.OpenStore = objectstore.OpenExisting
	}
	msg, err := PrepareMessage(req, now)
	if err != nil {
		return SimulateResponse{}, err
	}
	st := &simState{
		deps: deps,
		req:  req,
		msg:  msg,
		now:  now,
		resp: SimulateResponse{
			DryRun:      true,
			Sender:      msg.Sender,
			AuthUser:    msg.AuthUser,
			Recipients:  msg.Recipients,
			FinalAction: "deliver",
			MessageSize: len(msg.Raw),
		},
		localDoms: map[int64]int64{},
	}
	if err := st.runEnvelopeStep(); err != nil {
		return SimulateResponse{}, err
	}
	trapAction := st.runSpamTrapStep()
	st.runRoutingStep()
	st.runAntispamStep()
	st.runArchivePolicyStep()
	st.runAntiBECStep()
	st.runCentralSignatureStep()
	trBlocked := st.runTransportAndModerationStep()
	dlpAction := st.runDLPStep()
	st.runJournalingStep()
	st.runDeliveryStep(trBlocked, dlpAction)
	st.runEgressStep()
	st.finalizeAction(ctx, trapAction, trBlocked, dlpAction)
	return st.resp, nil
}

func (s *simState) runEnvelopeStep() error {
	senderLocal, err := s.deps.Dir.IsLocalDomain(addrDomain(s.msg.Sender))
	if err != nil {
		return err
	}
	anyLocalRcpt, anyExtRcpt := s.classifyRecipientDomains()
	dir := s.msg.Direction
	if dir == "auto" {
		dir = inferDirection(senderLocal, anyLocalRcpt, anyExtRcpt)
	}
	s.resp.Direction = dir
	step := StepResult{
		Stage:   "envelope",
		Status:  "ok",
		Summary: "direction=" + dir + ", sender=" + s.msg.Sender,
		Details: map[string]any{"direction": dir, "sender_local": senderLocal, "auth_user": s.msg.AuthUser},
	}
	s.checkEnvelopeAuth(senderLocal, &step)
	s.resp.Steps = append(s.resp.Steps, step)
	return nil
}

func (s *simState) classifyRecipientDomains() (anyLocal, anyExt bool) {
	for i := range s.msg.Recipients {
		dom := addrDomain(s.msg.Recipients[i])
		domID, orgID, found, err := s.deps.Dir.DomainScope(dom)
		if err == nil && found {
			anyLocal = true
			s.localDoms[domID] = orgID
		} else {
			anyExt = true
		}
	}
	return anyLocal, anyExt
}

func inferDirection(senderLocal, anyLocalRcpt, anyExtRcpt bool) string {
	if senderLocal && anyExtRcpt && !anyLocalRcpt {
		return "outbound"
	}
	if senderLocal && anyLocalRcpt && !anyExtRcpt {
		return "internal"
	}
	if senderLocal && anyExtRcpt {
		return "outbound"
	}
	return "inbound"
}

func (s *simState) checkEnvelopeAuth(senderLocal bool, step *StepResult) {
	if s.msg.AuthUser != "" {
		idents, err := s.deps.Dir.Identities(s.msg.AuthUser)
		if err != nil {
			step.Warnings = append(step.Warnings, "could not verify send-as identities")
			return
		}
		if s.msg.Sender != "" && !slices.Contains(idents, s.msg.Sender) {
			step.Status = "block"
			step.Warnings = append(step.Warnings, "550 5.7.1 authenticated user cannot send as "+s.msg.Sender)
			s.resp.Warnings = append(s.resp.Warnings, "Send-As denied for "+s.msg.Sender)
		}
		return
	}
	if senderLocal && !strings.HasPrefix(strings.ToUpper(s.msg.Sender), "SRS0=") {
		step.Status = "warn"
		step.Warnings = append(step.Warnings, "unauthenticated hosted sender would be refused with 550 5.7.1 on SMTP intake")
		s.resp.Warnings = append(s.resp.Warnings, "unauthenticated local sender spoofing detected")
	}
}

func (s *simState) finalizeAction(_ context.Context, trapAction string, trBlocked map[string]string, dlpAction string) {
	if trapAction != "" {
		s.resp.FinalAction = trapAction
		return
	}
	if s.resp.Antispam.DMARCReject {
		s.resp.FinalAction = "reject"
		return
	}
	if dlpAction == "block" {
		s.resp.FinalAction = "block_dlp"
		return
	}
	if dlpAction == "quarantine" {
		s.resp.FinalAction = "quarantine"
		return
	}
	if len(s.resp.Outcomes) > 0 && allOutcomesIn(s.resp.Outcomes, "block", "drop", "reject", "quarantine", "moderate") {
		s.resp.FinalAction = s.resp.Outcomes[0].Action
		return
	}
	if len(trBlocked) > 0 {
		s.resp.FinalAction = "partial"
	}
}

func allOutcomesIn(outcomes []RecipientOutcome, set ...string) bool {
	for i := range outcomes {
		if !slices.Contains(set, outcomes[i].Action) {
			return false
		}
	}
	return true
}
