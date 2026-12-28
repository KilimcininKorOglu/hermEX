package objectstore

import (
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// InboxRuleSimEntry captures the dry-run evaluation result of one stored Inbox rule.
type InboxRuleSimEntry struct {
	RuleID             int64    `json:"rule_id"`
	Name               string   `json:"name"`
	Sequence           int32    `json:"sequence"`
	Enabled            bool     `json:"enabled"`
	Matched            bool     `json:"matched"`
	SkippedReason      string   `json:"skipped_reason,omitempty"`
	StoppedByExitLevel bool     `json:"stopped_by_exit_level,omitempty"`
	Terminal           bool     `json:"terminal,omitempty"`
	Actions            []string `json:"actions,omitempty"`
	TargetFolder       string   `json:"target_folder,omitempty"`
	Forwards           []string `json:"forwards,omitempty"`
	Bounces            []string `json:"bounces,omitempty"`
	AutoReplies        []string `json:"auto_replies,omitempty"`
}

// InboxRuleSimulation summarizes a read-only Inbox rule evaluation without writing to SQLite.
type InboxRuleSimulation struct {
	OOFActive    bool                `json:"oof_active"`
	RuleCount    int                 `json:"rule_count"`
	Evaluated    int                 `json:"evaluated"`
	MatchedCount int                 `json:"matched_count"`
	FinalFolder  string              `json:"final_folder"`
	Deleted      bool                `json:"deleted,omitempty"`
	Entries      []InboxRuleSimEntry `json:"entries,omitempty"`
}

// SimulateInboxRules evaluates stored Inbox rules against raw in memory without
// modifying mailbox messages, folders, flags, counters, or rule state.
func (s *Store) SimulateInboxRules(raw []byte, ownerAddrs []string, nowUnix int64) (InboxRuleSimulation, error) {
	sim := InboxRuleSimulation{FinalFolder: "Inbox"}
	inbox := int64(mapi.PrivateFIDInbox)
	rules, err := s.ListRules(inbox)
	if err != nil {
		return sim, err
	}
	sim.RuleCount = len(rules)
	sim.OOFActive = s.oofActive(nowUnix)
	if len(rules) == 0 {
		return sim, nil
	}
	props, err := buildSimRuleProps(raw, ownerAddrs, sim.OOFActive, nowUnix)
	if err != nil {
		return sim, err
	}
	folderNames := s.loadFolderNameMap()
	sim.Entries = make([]InboxRuleSimEntry, 0, len(rules))
	s.evalSimRuleList(rules, props, folderNames, &sim)
	return sim, nil
}

func buildSimRuleProps(raw []byte, ownerAddrs []string, oofActive bool, nowUnix int64) (mapi.PropertyValues, error) {
	arrival := time.Unix(nowUnix, 0).UTC()
	if nowUnix <= 0 {
		arrival = time.Now().UTC()
	}
	msg, err := oxcmail.Import(raw, oxcmail.Options{ArrivalTime: arrival})
	if err != nil {
		return mapi.PropertyValues{}, err
	}
	props := msg.Props
	// #nosec G115 -- matches delivery-time 32-bit PR_MESSAGE_SIZE evaluation property.
	props.Set(mapi.PrMessageSize, int32(len(raw)))
	props.Set(mapi.PrHasAttachments, len(msg.Attachments) > 0)
	if oofActive {
		props.Set(mapi.PrOOFState, true)
	}
	if !props.Has(mapi.PrMessageDeliveryTime) {
		props.Set(mapi.PrMessageDeliveryTime, mapi.UnixToNTTime(arrival))
	}
	injectMessageClassEvalFlags(&props)
	ownerSet := normalizeAddrSet(ownerAddrs)
	addrs, toMe, ccMe, onlyToMe := evalRecipientFacts(msg.Recipients, ownerSet)
	props.Set(mapi.PrRecipientSmtpAddrs, addrs)
	if len(ownerSet) > 0 {
		props.Set(mapi.PrMessageToMe, toMe)
		props.Set(mapi.PrMessageCcMe, ccMe)
		props.Set(mapi.PrMessageRecipMe, toMe || ccMe)
		props.Set(mapi.PrMessageOnlyToMe, onlyToMe)
	}
	return props, nil
}

func (s *Store) loadFolderNameMap() map[int64]string {
	out := map[int64]string{
		int64(mapi.PrivateFIDInbox):        "Inbox",
		int64(mapi.PrivateFIDDeletedItems): "Deleted Items",
		int64(mapi.PrivateFIDJunk):         "Junk Email",
		int64(mapi.PrivateFIDSentItems):    "Sent Items",
		int64(mapi.PrivateFIDDraft):        "Drafts",
	}
	paths, err := s.FolderPaths()
	if err != nil {
		return out
	}
	for i := range paths {
		if paths[i].Path != "" {
			out[paths[i].ID] = paths[i].Path
		}
	}
	return out
}

func (s *Store) evalSimRuleList(rules []Rule, props mapi.PropertyValues, folderNames map[int64]string, sim *InboxRuleSimulation) {
	stopped := false
	for i := range rules {
		r := rules[i]
		entry := InboxRuleSimEntry{RuleID: r.ID, Name: r.Name, Sequence: r.Sequence, Enabled: r.Enabled()}
		if stopped {
			entry.SkippedReason = "stopped_by_earlier_rule"
			sim.Entries = append(sim.Entries, entry)
			continue
		}
		if skip := simRuleSkipReason(r, sim.OOFActive); skip != "" {
			entry.SkippedReason = skip
			sim.Entries = append(sim.Entries, entry)
			continue
		}
		sim.Evaluated++
		if !evalRestriction(r.Condition, props) {
			sim.Entries = append(sim.Entries, entry)
			continue
		}
		entry.Matched = true
		sim.MatchedCount++
		s.describeSimActions(r.Actions, folderNames, &entry, sim)
		if r.State&mapi.RuleStateExitLevel != 0 {
			entry.StoppedByExitLevel = true
			stopped = true
		}
		if entry.Terminal {
			stopped = true
		}
		sim.Entries = append(sim.Entries, entry)
	}
}

func simRuleSkipReason(r Rule, oofActive bool) string {
	if !r.Enabled() {
		return "disabled"
	}
	if r.State&mapi.RuleStateError != 0 {
		return "error_state"
	}
	if !oofActive && r.State&mapi.RuleStateOnlyWhenOOF != 0 {
		return "only_when_oof"
	}
	return ""
}

func (s *Store) describeSimActions(acts mapi.RuleActions, folderNames map[int64]string, entry *InboxRuleSimEntry, sim *InboxRuleSimulation) {
	for i := range acts.Blocks {
		b := acts.Blocks[i]
		s.describeOneSimBlock(b, folderNames, entry, sim)
		if entry.Terminal {
			return
		}
	}
}

func (s *Store) describeOneSimBlock(b mapi.ActionBlock, folderNames map[int64]string, entry *InboxRuleSimEntry, sim *InboxRuleSimulation) {
	switch b.Type {
	case mapi.OpMarkAsRead:
		entry.Actions = append(entry.Actions, "mark_read")
	case mapi.OpTag:
		entry.Actions = append(entry.Actions, "tag")
	case mapi.OpForward:
		if addrs := forwardAddresses(b.Data); len(addrs) > 0 {
			entry.Actions = append(entry.Actions, "forward")
			entry.Forwards = append(entry.Forwards, addrs...)
		}
	case mapi.OpReply:
		s.describeSimReply(b.Data, entry)
	case mapi.OpDeferAction:
		describeSimDeferred(b.Data, entry)
	case mapi.OpCopy:
		describeSimFolderOp("copy", b.Data, folderNames, entry, sim, false)
	case mapi.OpMove:
		describeSimFolderOp("move", b.Data, folderNames, entry, sim, true)
	case mapi.OpDelete:
		describeSimDelete(b.Flags, folderNames, entry, sim)
	}
}

func describeSimDelete(flags uint32, folderNames map[int64]string, entry *InboxRuleSimEntry, sim *InboxRuleSimulation) {
	entry.Actions = append(entry.Actions, "delete")
	entry.Terminal = true
	if flags&mapi.DeleteFlagPermanent != 0 {
		sim.Deleted = true
		entry.TargetFolder = "Recoverable Items"
		return
	}
	entry.TargetFolder = folderNames[int64(mapi.PrivateFIDDeletedItems)]
	sim.FinalFolder = entry.TargetFolder
}

func (s *Store) describeSimReply(data any, entry *InboxRuleSimEntry) {
	var eff InboxRuleActions
	s.collectReplyRuleAction(data, &eff)
	for i := range eff.AutoReplies {
		entry.Actions = append(entry.Actions, "reply")
		subj := strings.TrimSpace(eff.AutoReplies[i].Subject)
		if subj != "" {
			entry.AutoReplies = append(entry.AutoReplies, subj)
		} else {
			entry.AutoReplies = append(entry.AutoReplies, eff.AutoReplies[i].Message)
		}
	}
}

func describeSimDeferred(data any, entry *InboxRuleSimEntry) {
	var eff InboxRuleActions
	collectDeferredAction(data, &eff)
	for i := range eff.Bounces {
		entry.Actions = append(entry.Actions, "reject")
		entry.Bounces = append(entry.Bounces, eff.Bounces[i].Reason)
	}
	for i := range eff.AutoReplies {
		entry.Actions = append(entry.Actions, "vacation")
		entry.AutoReplies = append(entry.AutoReplies, eff.AutoReplies[i].Message)
	}
}

func describeSimFolderOp(op string, data any, folderNames map[int64]string, entry *InboxRuleSimEntry, sim *InboxRuleSimulation, terminal bool) {
	dst, ok := moveTargetFolder(data)
	if !ok {
		return
	}
	name := folderNames[dst]
	if name == "" {
		name = "folder"
	}
	entry.Actions = append(entry.Actions, op)
	entry.TargetFolder = name
	if terminal {
		entry.Terminal = true
		sim.FinalFolder = name
	}
}

// LoadFolderNames returns a folder-ID to human-readable path map for rule previews.
func (s *Store) LoadFolderNames() map[int64]string {
	return s.loadFolderNameMap()
}

// DryRunRuleOnProps evaluates one compiled rule against props in memory without
// modifying SQLite, returning whether it matched, its described actions, target
// folder, and whether it would permanently delete the message.
func (s *Store) DryRunRuleOnProps(rule Rule, props mapi.PropertyValues, folderNames map[int64]string) (bool, InboxRuleSimEntry, bool) {
	if !evalRestriction(rule.Condition, props) {
		return false, InboxRuleSimEntry{}, false
	}
	entry := InboxRuleSimEntry{RuleID: rule.ID, Name: rule.Name, Sequence: rule.Sequence, Enabled: true, Matched: true}
	sim := InboxRuleSimulation{FinalFolder: "Inbox"}
	s.describeSimActions(rule.Actions, folderNames, &entry, &sim)
	return true, entry, sim.Deleted
}

// IsOOFActive reports whether the mailbox out-of-office reply is active at nowUnix.
func (s *Store) IsOOFActive(nowUnix int64) bool {
	return s.oofActive(nowUnix)
}
