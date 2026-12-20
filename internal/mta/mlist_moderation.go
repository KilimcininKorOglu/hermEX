package mta

import (
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/relay"
	"hermex/internal/smtp"
	"hermex/internal/transportrule"
)

// MListModerationReader is optionally implemented by directories that support
// per-list moderation policies.
type MListModerationReader interface {
	GetMListModeration(listAddr string) (directory.MListModerationInfo, bool, error)
}

type moderatedListHold struct {
	info    directory.MListModerationInfo
	members []string
}

func isMListModerator(sender string, info directory.MListModerationInfo) bool {
	s := strings.ToLower(strings.TrimSpace(sender))
	if s == "" {
		return false
	}
	if len(info.Moderators) > 0 {
		for i := range info.Moderators {
			if strings.EqualFold(info.Moderators[i], s) {
				return true
			}
		}
		return false
	}
	return info.Owner != "" && strings.EqualFold(info.Owner, s)
}

func lookupActiveListModeration(accounts directory.Accounts, from, listAddr string) (directory.MListModerationInfo, bool) {
	mr, ok := accounts.(MListModerationReader)
	if !ok {
		return directory.MListModerationInfo{}, false
	}
	info, found, err := mr.GetMListModeration(listAddr)
	if err != nil || !found || !info.Enabled {
		return directory.MListModerationInfo{}, false
	}
	if isMListModerator(from, info) {
		return directory.MListModerationInfo{}, false
	}
	return info, true
}

func resolveListModerators(cfg *transportRuleConfig, info directory.MListModerationInfo) []string {
	if len(info.Moderators) > 0 {
		return dedupeLowerAddrs(info.Moderators)
	}
	if info.Owner != "" {
		return []string{strings.ToLower(strings.TrimSpace(info.Owner))}
	}
	if cfg != nil && info.DomainID > 0 {
		admins, err := cfg.dir.DomainOrgAdminEmails(info.DomainID)
		if err == nil && len(admins) > 0 {
			return dedupeLowerAddrs(admins)
		}
	}
	if cfg != nil && cfg.hostname != "" {
		return []string{"postmaster@" + cfg.hostname}
	}
	return nil
}

func holdOneMListModeration(cfg *transportRuleConfig, accounts directory.Accounts, spool *relay.Spool, from, authUser string, raw []byte, hold moderatedListHold, when time.Time) error {
	if cfg == nil || len(hold.members) == 0 {
		return nil
	}
	now := when.Unix()
	defaultHours := resolveDefaultExpireHours(cfg)
	var expiresAt int64
	if defaultHours > 0 {
		expiresAt = now + int64(defaultHours)*3600
	}
	mods := resolveListModerators(cfg, hold.info)
	subj := subjectOf(raw)
	ruleName := "mlist:" + hold.info.Listname
	id, err := cfg.dir.EnqueueModeration(directory.ModerationEntry{
		RuleID:     hold.info.ListID,
		RuleName:   ruleName,
		ScopeType:  directory.RuleScopeDomain,
		ScopeID:    hold.info.DomainID,
		DomainID:   hold.info.DomainID,
		OrgID:      hold.info.OrgID,
		Direction:  directory.RuleDirInbound,
		AuthUser:   authUser,
		MailFrom:   from,
		Recipients: dedupeLowerAddrs(hold.members),
		Subject:    subj,
		Moderators: mods,
		CreatedAt:  now,
		ExpiresAt:  expiresAt,
	})
	if err != nil {
		return err
	}
	if err := saveModerationBytes(cfg.dir, cfg.modPath, id, raw, now); err != nil {
		if won, rErr := cfg.dir.DecideModeration(id, directory.ModStatusPending, directory.ModStatusRejected, "system", "spool write failed", now); rErr != nil || !won {
			logPassFailure("mlist-mod-cleanup", from, logging.Fields{"id": id, "won": won}, rErr)
		}
		return err
	}
	logRuleAction(cfg.logger, "moderation.held", from, hold.info.Listname, ruleName)
	batch := transportrule.ModeratedBatch{
		RuleID:     hold.info.ListID,
		RuleName:   ruleName,
		ScopeType:  directory.RuleScopeDomain,
		ScopeID:    hold.info.DomainID,
		DomainID:   hold.info.DomainID,
		OrgID:      hold.info.OrgID,
		Direction:  directory.RuleDirInbound,
		Recipients: dedupeLowerAddrs(hold.members),
		Moderators: mods,
	}
	notifyModerators(accounts, spool, cfg.hostname, id, from, subj, batch, mods, when)
	return nil
}

func (s *session) holdSessionModeratedLists(raw []byte, received time.Time) error {
	if len(s.moderatedLists) == 0 {
		return nil
	}
	cfg := trCtx.Load()
	if cfg == nil {
		return nil
	}
	for i := range s.moderatedLists {
		if err := holdOneMListModeration(cfg, s.accounts, s.spool, s.from, s.authUser, raw, s.moderatedLists[i], received); err != nil {
			return &smtp.TempError{Message: "4.3.0 temporary moderation failure, please retry later"}
		}
	}
	return nil
}

func holdSubmissionModeratedLists(accounts directory.Accounts, spool *relay.Spool, from string, recipients []string, raw []byte, received time.Time) (normal []string, allHeld bool, err error) {
	normal, modHolds := splitModeratedRecipients(accounts, from, recipients)
	if len(modHolds) == 0 {
		return normal, false, nil
	}
	cfg := trCtx.Load()
	if cfg == nil {
		for i := range modHolds {
			normal = append(normal, modHolds[i].members...)
		}
		return normal, false, nil
	}
	for i := range modHolds {
		if mErr := holdOneMListModeration(cfg, accounts, spool, from, from, raw, modHolds[i], received); mErr != nil {
			return append(normal, modHolds[i].members...), false, mErr
		}
	}
	return normal, len(normal) == 0, nil
}

func splitModeratedRecipients(accounts directory.Accounts, from string, recipients []string) (normal []string, holds []moderatedListHold) {
	exp, hasExp := accounts.(MListExpander)
	_, hasMod := accounts.(MListModerationReader)
	if !hasExp || !hasMod {
		return recipients, nil
	}
	for i := range recipients {
		rcpt := recipients[i]
		info, shouldHold := lookupActiveListModeration(accounts, from, rcpt)
		if !shouldHold {
			normal = append(normal, rcpt)
			continue
		}
		leaves, isList, res, err := expandMailingList(exp, from, rcpt)
		if err != nil || !isList || res != directory.MListOK {
			normal = append(normal, rcpt)
			continue
		}
		holds = append(holds, moderatedListHold{info: info, members: leaves})
	}
	return normal, holds
}
