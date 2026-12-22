package admin

import (
	"fmt"
	"strings"
	"time"

	"hermex/internal/activesync"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/workspace"
)

type offboardCtx struct {
	dir               OffboardingDir
	store             MailboxStore
	archiveMaildirFor func(string) string
	opts              OffboardingOptions
	target            directory.UserDetail
	manager           directory.UserDetail
	report            OffboardingReport
}

func (c *offboardCtx) add(name, status, detail string) {
	c.report.Steps = append(c.report.Steps, OffboardingStepResult{Name: name, Status: status, Detail: detail})
	switch status {
	case OffboardStatusOK:
		c.report.Summary.OK++
	case OffboardStatusPlanned:
		c.report.Summary.Planned++
	case OffboardStatusSkipped:
		c.report.Summary.Skipped++
	case OffboardStatusFailed:
		c.report.Summary.Failed++
	}
}

func (c *offboardCtx) runAll() {
	c.stepRevokeSessions()
	c.stepRevokeAdmin()
	c.stepClear2FAPush()
	c.stepResetPassword()
	c.stepConvertAndDisable()
	c.stepHideGAL()
	c.stepEASDevices()
	c.stepManagerAccess()
	c.stepOOF()
	c.stepForward()
	c.stepDistributionLists()
	c.stepWorkspaces()
	c.stepLitigationHold()
	c.stepOnlineArchive()
}

func (c *offboardCtx) stepRevokeSessions() {
	const name = "revoke_sessions_tokens"
	if !c.opts.RevokeSessions {
		c.add(name, OffboardStatusSkipped, "disabled by option")
		return
	}
	if c.opts.DryRun {
		c.add(name, OffboardStatusPlanned, "would revoke webmail/admin sessions, OAuth2 grants, app passwords, and user MCP tokens")
		return
	}
	sum, err := c.dir.RevokeAllUserAccess(c.target.Username, "")
	if err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	c.add(name, OffboardStatusOK, fmt.Sprintf("webmail=%d admin=%d oauth=%d app_passwords=%d user_mcp=%d",
		sum.WebmailSessions, sum.AdminSessions, sum.OAuthGrants, sum.AppPasswords, sum.UserMCPTokens))
}

func (c *offboardCtx) stepRevokeAdmin() {
	const name = "revoke_admin_roles"
	if !c.opts.RevokeAdmin {
		c.add(name, OffboardStatusSkipped, "disabled by option")
		return
	}
	if c.opts.DryRun {
		c.add(name, OffboardStatusPlanned, "would delete admin_roles, user_roles, and revoke active/pending JIT grants")
		return
	}
	sum, err := c.dir.RevokeAllUserAdminAccess(c.target.ID, c.target.Username, c.opts.Actor)
	if err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	c.add(name, OffboardStatusOK, fmt.Sprintf("admin_roles=%d user_roles=%d jit_grants=%d",
		sum.AdminRoles, sum.UserRoles, sum.JITGrants))
}

func (c *offboardCtx) stepClear2FAPush() {
	const name = "clear_2fa_push"
	if !c.opts.Clear2FAPush {
		c.add(name, OffboardStatusSkipped, "disabled by option")
		return
	}
	if c.opts.DryRun {
		c.add(name, OffboardStatusPlanned, "would clear TOTP, WebAuthn credentials, recovery codes, and mobile push devices")
		return
	}
	sum, err := c.dir.ClearAllUser2FAAndPush(c.target.Username)
	if err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	c.add(name, OffboardStatusOK, fmt.Sprintf("totp=%d webauthn=%d recovery=%d push_devices=%d",
		sum.TOTPRecords, sum.WebAuthnCreds, sum.RecoveryCodes, sum.MobilePushDevs))
}

func (c *offboardCtx) stepResetPassword() {
	const name = "reset_password"
	if !c.opts.ResetPassword {
		c.add(name, OffboardStatusSkipped, "disabled by option")
		return
	}
	if c.opts.DryRun {
		c.add(name, OffboardStatusPlanned, "would replace password with a random secret")
		return
	}
	pw, err := generateRandomOffboardPassword()
	if err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	if _, err := c.dir.SetPassword(c.target.Username, pw); err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	c.add(name, OffboardStatusOK, "password replaced with random secret")
}

func (c *offboardCtx) stepConvertAndDisable() {
	const name = "convert_shared_and_disable_protocols"
	if !c.opts.ConvertShared && !c.opts.DisableProtocols {
		c.add(name, OffboardStatusSkipped, "disabled by option")
		return
	}
	detail := fmt.Sprintf("convert_shared=%t disable_protocols=%t", c.opts.ConvertShared, c.opts.DisableProtocols)
	if c.opts.DryRun {
		c.add(name, OffboardStatusPlanned, "would update user: "+detail)
		return
	}
	upd := directory.UserUpdate{
		Status: c.target.Status, Lang: c.target.Lang, Timezone: c.target.Timezone,
		DisplayType: c.target.DisplayType, Homeserver: c.target.Homeserver,
		POP3IMAP: c.target.POP3IMAP, SMTP: c.target.SMTP, ChgPasswd: c.target.ChgPasswd,
		Web: c.target.Web, EAS: c.target.EAS, DAV: c.target.DAV,
		Sieve: c.target.Sieve, JMAP: c.target.JMAP, CustomMailTip: c.target.CustomMailTip,
	}
	if c.opts.ConvertShared {
		upd.Status = directory.UserStatusShared
	}
	if c.opts.DisableProtocols {
		upd.POP3IMAP, upd.SMTP, upd.ChgPasswd = false, false, false
		upd.Web, upd.EAS, upd.DAV, upd.Sieve, upd.JMAP = false, false, false, false, false
	}
	if _, err := c.dir.UpdateUser(c.target.Username, upd); err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	c.add(name, OffboardStatusOK, detail)
}

func (c *offboardCtx) stepHideGAL() {
	const name = "hide_from_gal"
	if !c.opts.HideGAL {
		c.add(name, OffboardStatusSkipped, "disabled by option")
		return
	}
	mask := directory.HideFromGAL | directory.HideFromResolve
	if c.opts.DryRun {
		c.add(name, OffboardStatusPlanned, "would apply HideFromGAL|HideFromResolve")
		return
	}
	changed, err := c.dir.HideUserFromGAL(c.target.Username, mask)
	if err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	if !changed {
		c.add(name, OffboardStatusSkipped, "already hidden from GAL and resolve")
		return
	}
	c.add(name, OffboardStatusOK, "hidden mask updated to include "+directory.FormatHideMask(mask))
}

func (c *offboardCtx) stepEASDevices() {
	const name = "eas_devices"
	if c.opts.EASAction == OffboardEASNone {
		c.add(name, OffboardStatusSkipped, "disabled by option")
		return
	}
	if c.store == nil || c.target.Maildir == "" {
		c.add(name, OffboardStatusSkipped, "no mailbox store configured")
		return
	}
	devs, err := c.store.ListDevices(c.target.Maildir)
	if err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	if len(devs) == 0 {
		c.add(name, OffboardStatusSkipped, "no EAS devices found")
		return
	}
	if c.opts.DryRun {
		c.add(name, OffboardStatusPlanned, fmt.Sprintf("would run %s on %d device(s)", c.opts.EASAction, len(devs)))
		return
	}
	c.applyEASAction(name, devs)
}

func (c *offboardCtx) applyEASAction(name string, devs []activesync.DeviceInfo) {
	var acted, failed int
	var firstErr error
	for i := range devs {
		id := devs[i].DeviceID
		var err error
		switch c.opts.EASAction {
		case OffboardEASDelete:
			err = c.store.DeleteDevice(c.target.Maildir, id)
		case OffboardEASWipe:
			err = c.store.WipeDevice(c.target.Maildir, id, false)
		case OffboardEASWipeAccount:
			err = c.store.WipeDevice(c.target.Maildir, id, true)
		}
		if err != nil {
			failed++
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		acted++
	}
	if failed > 0 {
		c.add(name, OffboardStatusFailed, fmt.Sprintf("action=%s ok=%d failed=%d first_err=%s", c.opts.EASAction, acted, failed, firstErr.Error()))
		return
	}
	c.add(name, OffboardStatusOK, fmt.Sprintf("action=%s count=%d", c.opts.EASAction, acted))
}

func (c *offboardCtx) stepManagerAccess() {
	const name = "grant_manager_access"
	if c.opts.Manager == "" {
		c.add(name, OffboardStatusSkipped, "no manager specified")
		return
	}
	wanted := c.wantedManagerGrants()
	if len(wanted) == 0 {
		c.add(name, OffboardStatusSkipped, "no manager access grants enabled")
		return
	}
	if c.store == nil || c.target.Maildir == "" {
		c.add(name, OffboardStatusSkipped, "no mailbox store configured")
		return
	}
	if c.opts.DryRun {
		c.add(name, OffboardStatusPlanned, "would grant "+strings.Join(wanted, ",")+" to "+c.manager.Username)
		return
	}
	applied, err := c.applyManagerGrants()
	if err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	c.add(name, OffboardStatusOK, "granted "+strings.Join(applied, ",")+" to "+c.manager.Username)
}

func (c *offboardCtx) wantedManagerGrants() []string {
	var out []string
	if c.opts.GrantStoreOwner {
		out = append(out, "store_owners")
	}
	if c.opts.GrantDelegate {
		out = append(out, "delegates:write")
	}
	if c.opts.GrantSendAs {
		out = append(out, "send_as")
	}
	if c.opts.GrantSendOnBehalf {
		out = append(out, "send_on_behalf")
	}
	return out
}

func (c *offboardCtx) applyManagerGrants() ([]string, error) {
	maildir := c.target.Maildir
	mgr := c.manager.Username
	var done []string
	if c.opts.GrantStoreOwner {
		if err := ensureMailboxGrant(c.store.GetStoreOwners, c.store.SetStoreOwners, maildir, mgr); err != nil {
			return done, err
		}
		done = append(done, "store_owners")
	}
	if c.opts.GrantDelegate {
		if err := ensureMailboxGrant(c.store.GetDelegates, c.store.SetDelegates, maildir, mgr); err != nil {
			return done, err
		}
		if err := c.store.SetDelegateAccess(maildir, mgr, objectstore.DelegateWrite); err != nil {
			return done, err
		}
		done = append(done, "delegates:write")
	}
	if err := c.applyManagerSendGrants(maildir, mgr, &done); err != nil {
		return done, err
	}
	return done, nil
}

func (c *offboardCtx) applyManagerSendGrants(maildir, mgr string, done *[]string) error {
	if c.opts.GrantSendAs {
		if err := ensureMailboxGrant(c.store.GetSendAs, c.store.SetSendAs, maildir, mgr); err != nil {
			return err
		}
		*done = append(*done, "send_as")
	}
	if c.opts.GrantSendOnBehalf {
		if err := ensureMailboxGrant(c.store.GetSendOnBehalf, c.store.SetSendOnBehalf, maildir, mgr); err != nil {
			return err
		}
		*done = append(*done, "send_on_behalf")
	}
	return nil
}

func ensureMailboxGrant(
	get func(string) ([]string, error),
	set func(string, []string) error,
	maildir, grantee string,
) error {
	cur, err := get(maildir)
	if err != nil {
		return err
	}
	next, changed := appendUniqueFold(cur, grantee)
	if !changed {
		return nil
	}
	return set(maildir, next)
}

func (c *offboardCtx) stepOOF() {
	const name = "oof"
	if !c.opts.OOFEnabled {
		c.add(name, OffboardStatusSkipped, "disabled by option")
		return
	}
	if c.store == nil || c.target.Maildir == "" {
		c.add(name, OffboardStatusSkipped, "no mailbox store configured")
		return
	}
	if c.opts.DryRun {
		c.add(name, OffboardStatusPlanned, "would enable out-of-office reply")
		return
	}
	cfg := objectstore.OOFSettings{
		Enabled:          true,
		InternalReply:    c.opts.OOFInternal,
		ExternalReply:    c.opts.OOFExternal,
		ExternalEnabled:  c.opts.OOFExternal != "",
		ExternalAudience: objectstore.OOFExternalAll,
	}
	if err := c.store.SetOOFSettings(c.target.Maildir, cfg); err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	c.add(name, OffboardStatusOK, fmt.Sprintf("enabled (external=%t)", cfg.ExternalEnabled))
}

func (c *offboardCtx) stepForward() {
	const name = "forward"
	if c.opts.ForwardTo == "" {
		c.add(name, OffboardStatusSkipped, "no forward_to specified")
		return
	}
	ft := directory.ForwardCC
	if c.opts.ForwardType == OffboardForwardRedirect {
		ft = directory.ForwardRedirect
	}
	if c.opts.DryRun {
		c.add(name, OffboardStatusPlanned, fmt.Sprintf("would configure %s forward to %s", c.opts.ForwardType, c.opts.ForwardTo))
		return
	}
	_, err := c.dir.SetForwardWithOptions(c.target.Username, ft, c.opts.ForwardTo, directory.ForwardOptions{
		Note:      "configured by offboarding",
		CreatedBy: c.opts.Actor,
	})
	if err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	c.add(name, OffboardStatusOK, fmt.Sprintf("%s -> %s", c.opts.ForwardType, c.opts.ForwardTo))
}

type mlistStats struct {
	removedMembers    int
	removedSpecifieds int
	transferredOwners int
	clearedOwners     int
	skippedLDAP       []string
	skippedComputed   []string
}

func (c *offboardCtx) stepDistributionLists() {
	const name = "distribution_lists"
	if !c.opts.RemoveMLists && !c.opts.TransferOwnership {
		c.add(name, OffboardStatusSkipped, "disabled by option")
		return
	}
	lists, err := c.dir.ListMLists()
	if err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	stats, pErr := c.processDistributionLists(lists)
	if pErr != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(pErr))
		return
	}
	detail := fmt.Sprintf("members_removed=%d specifieds_removed=%d owners_transferred=%d owners_cleared=%d",
		stats.removedMembers, stats.removedSpecifieds, stats.transferredOwners, stats.clearedOwners)
	if len(stats.skippedLDAP) > 0 {
		detail += " skipped_ldap=" + strings.Join(stats.skippedLDAP, ",")
	}
	if len(stats.skippedComputed) > 0 {
		detail += " skipped_computed=" + strings.Join(stats.skippedComputed, ",")
	}
	status := OffboardStatusOK
	if c.opts.DryRun {
		status = OffboardStatusPlanned
	}
	c.add(name, status, detail)
}

func (c *offboardCtx) processDistributionLists(lists []directory.MListInfo) (mlistStats, error) {
	var st mlistStats
	for i := range lists {
		if err := c.processOneMList(lists[i], &st); err != nil {
			return st, err
		}
	}
	return st, nil
}

func (c *offboardCtx) processOneMList(ml directory.MListInfo, st *mlistStats) error {
	if ml.LDAPMastered {
		st.skippedLDAP = append(st.skippedLDAP, ml.Listname)
		return nil
	}
	if err := c.removeFromMListLists(ml, st); err != nil {
		return err
	}
	if c.opts.TransferOwnership && strings.EqualFold(ml.Owner, c.target.Username) {
		return c.handleMListOwnerTransfer(ml.Listname, st)
	}
	return nil
}

func (c *offboardCtx) removeFromMListLists(ml directory.MListInfo, st *mlistStats) error {
	if !c.opts.RemoveMLists {
		return nil
	}
	if ml.ListType != 0 {
		st.skippedComputed = append(st.skippedComputed, ml.Listname)
		return nil
	}
	if err := c.dropUserFromMListTable(ml.Listname, c.dir.ListMembers, c.dir.SetMembers, &st.removedMembers); err != nil {
		return err
	}
	return c.dropUserFromMListTable(ml.Listname, c.dir.ListSpecifieds, c.dir.SetSpecifieds, &st.removedSpecifieds)
}

func (c *offboardCtx) dropUserFromMListTable(
	listname string,
	listFn func(string) ([]string, error),
	setFn func(string, []string) (bool, error),
	counter *int,
) error {
	cur, err := listFn(listname)
	if err != nil {
		return err
	}
	next, removed := removeEmailFold(cur, c.target.Username)
	if !removed {
		return nil
	}
	if !c.opts.DryRun {
		if _, err := setFn(listname, next); err != nil {
			return err
		}
	}
	*counter++
	return nil
}

func (c *offboardCtx) handleMListOwnerTransfer(listname string, st *mlistStats) error {
	newOwner := c.manager.Username
	if !c.opts.DryRun {
		if _, err := c.dir.SetMListOwner(listname, newOwner); err != nil {
			return err
		}
	}
	if newOwner != "" {
		st.transferredOwners++
		return nil
	}
	st.clearedOwners++
	return nil
}

func (c *offboardCtx) stepWorkspaces() {
	const name = "team_workspaces"
	if !c.opts.RemoveWorkspaces {
		c.add(name, OffboardStatusSkipped, "disabled by option")
		return
	}
	wss, err := c.dir.ListTeamWorkspacesForMember(c.target.Username)
	if err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	if len(wss) == 0 {
		c.add(name, OffboardStatusSkipped, "user belongs to no workspaces")
		return
	}
	var updated, transferred int
	for i := range wss {
		didTransfer, wErr := c.removeUserFromWorkspace(wss[i])
		if wErr != nil {
			c.add(name, OffboardStatusFailed, fmtErrDetail(wErr))
			return
		}
		updated++
		if didTransfer {
			transferred++
		}
	}
	status := OffboardStatusOK
	if c.opts.DryRun {
		status = OffboardStatusPlanned
	}
	c.add(name, status, fmt.Sprintf("updated=%d ownership_transferred=%d", updated, transferred))
}

func (c *offboardCtx) removeUserFromWorkspace(ws directory.TeamWorkspace) (bool, error) {
	next, wasOwner := computeWorkspaceMembersAfterRemoval(ws.Members, c.target.Username, c.manager.Username, c.opts.TransferOwnership)
	transferred := wasOwner && c.manager.Username != "" && c.opts.TransferOwnership
	if c.opts.DryRun {
		return transferred, nil
	}
	upd, _, found, err := c.dir.SetTeamWorkspaceMembers(ws.ID, next, c.opts.Actor)
	if err != nil {
		return false, err
	}
	if err := c.syncWorkspaceStoreGrants(found, upd); err != nil {
		return false, err
	}
	return transferred, nil
}

func (c *offboardCtx) syncWorkspaceStoreGrants(found bool, upd directory.TeamWorkspace) error {
	if !found || c.store == nil {
		return nil
	}
	u, uFound, err := c.dir.GetUser(upd.Address)
	if err != nil {
		return err
	}
	if !uFound || u.Maildir == "" {
		return nil
	}
	return workspace.SyncGrants(c.store, u.Maildir, upd)
}

func computeWorkspaceMembersAfterRemoval(
	cur []directory.TeamWorkspaceMember,
	target, mgr string,
	transfer bool,
) ([]directory.TeamWorkspaceMember, bool) {
	wasOwner := false
	mgrFound := false
	next := make([]directory.TeamWorkspaceMember, 0, len(cur))
	for i := range cur {
		if strings.EqualFold(cur[i].Email, target) {
			wasOwner = wasOwner || cur[i].Role == directory.WorkspaceRoleOwner
			continue
		}
		if mgr != "" && strings.EqualFold(cur[i].Email, mgr) {
			mgrFound = true
		}
		next = append(next, cur[i])
	}
	if !transfer || !wasOwner || mgr == "" {
		return next, wasOwner
	}
	if !mgrFound {
		return append(next, directory.TeamWorkspaceMember{Email: mgr, Role: directory.WorkspaceRoleOwner, CopyInbox: true}), true
	}
	promoteWorkspaceOwner(next, mgr)
	return next, true
}

func promoteWorkspaceOwner(list []directory.TeamWorkspaceMember, mgr string) {
	for i := range list {
		if strings.EqualFold(list[i].Email, mgr) {
			list[i].Role = directory.WorkspaceRoleOwner
		}
	}
}

func (c *offboardCtx) stepLitigationHold() {
	const name = "litigation_hold"
	if !c.opts.LitigationHold {
		c.add(name, OffboardStatusSkipped, "disabled by option")
		return
	}
	existing, found, err := c.dir.GetLitigationHoldByTarget(directory.HoldTargetUser, c.target.ID)
	if err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	if found && existing.IsActive(time.Now()) {
		c.add(name, OffboardStatusSkipped, fmt.Sprintf("hold #%d already active", existing.ID))
		return
	}
	if c.opts.DryRun {
		c.add(name, OffboardStatusPlanned, "would apply indefinite litigation hold")
		return
	}
	if found {
		existing.Enabled = true
		existing.ExpiresAt = 0
		if strings.TrimSpace(existing.Reason) == "" {
			existing.Reason = c.opts.HoldReason
		}
		if _, uErr := c.dir.UpdateLitigationHold(existing); uErr != nil {
			c.add(name, OffboardStatusFailed, fmtErrDetail(uErr))
			return
		}
		c.add(name, OffboardStatusOK, fmt.Sprintf("hold #%d re-enabled", existing.ID))
		return
	}
	id, cErr := c.dir.CreateLitigationHold(directory.LitigationHold{
		TargetType:  directory.HoldTargetUser,
		TargetID:    c.target.ID,
		TargetLabel: c.target.Username,
		Enabled:     true,
		Reason:      c.opts.HoldReason,
		CreatedBy:   c.opts.Actor,
		ExpiresAt:   0,
	})
	if cErr != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(cErr))
		return
	}
	c.add(name, OffboardStatusOK, fmt.Sprintf("created hold #%d", id))
}

func (c *offboardCtx) stepOnlineArchive() {
	const name = "online_archive"
	if !c.opts.EnableArchive {
		c.add(name, OffboardStatusSkipped, "disabled by option")
		return
	}
	if c.target.ArchiveEnabled {
		c.add(name, OffboardStatusSkipped, "online archive already enabled")
		return
	}
	if c.opts.DryRun {
		c.add(name, OffboardStatusPlanned, "would enable In-Place Online Archive")
		return
	}
	var quotaKB *int64
	if c.opts.ArchiveQuotaMB > 0 {
		q := c.opts.ArchiveQuotaMB * 1024
		quotaKB = &q
	}
	archDir := ""
	if c.archiveMaildirFor != nil {
		archDir = c.archiveMaildirFor(c.target.Username)
	}
	st, err := c.dir.EnableUserArchive(c.target.Username, archDir, "", quotaKB)
	if err != nil {
		c.add(name, OffboardStatusFailed, fmtErrDetail(err))
		return
	}
	c.add(name, OffboardStatusOK, "archive enabled guid="+st.GUID)
}
