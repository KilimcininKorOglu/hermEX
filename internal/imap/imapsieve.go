package imap

import (
	"bytes"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/sieve"
)

const maxIMAPSieveBatch = 100

type sieveSettingsReader interface {
	GetSieveSettings() (directory.SieveSettings, bool, error)
}

type sieveGlobalResolver interface {
	ResolveSieveGlobalScript(domain, name string) (directory.SieveGlobalScript, bool, error)
}

func (c *conn) triggerIMAPSieveTarget(cause string, tgt appendTarget, uids []uint32) {
	if c.inIMAPSieve || tgt.remote || tgt.isPublic || tgt.st == nil || len(uids) == 0 {
		return
	}
	mboxName := c.folderDisplayPath(tgt.st, tgt.fid)
	events := make([]imapsieveEvent, 0, len(uids))
	for _, uid := range uids {
		events = append(events, imapsieveEvent{uid: uid})
	}
	c.runIMAPSieveEvents(cause, tgt.st, tgt.fid, mboxName, events)
}

func (c *conn) triggerIMAPSieveFlags(changes []flagChangeItem) {
	if c.inIMAPSieve || c.selRemotePub || c.selPublic || c.sel == nil || len(changes) == 0 {
		return
	}
	st := c.curStore()
	if st == nil {
		return
	}
	events := make([]imapsieveEvent, 0, len(changes))
	for _, ch := range changes {
		events = append(events, imapsieveEvent{
			uid:          ch.uid,
			changedFlags: formatFlags(ch.changedMask, false),
		})
	}
	c.runIMAPSieveEvents("FLAG", st, c.sel.id, c.sel.path, events)
}

type imapsieveEvent struct {
	uid          uint32
	changedFlags string
}

func (c *conn) runIMAPSieveEvents(cause string, st *objectstore.Store, fid int64, mboxName string, events []imapsieveEvent) {
	if !c.sieveAllowedForUser() {
		return
	}
	src, found := c.resolveIMAPSieveScript(st, fid)
	if !found || strings.TrimSpace(src) == "" {
		return
	}
	sc, err := sieve.Parse(src)
	if err != nil {
		c.event(logging.LevelWarn, "imapsieve.parse.fail", logging.Fields{"mailbox": mboxName, "err": err.Error()})
		return
	}

	c.inIMAPSieve = true
	defer func() { c.inIMAPSieve = false }()

	limit := min(len(events), maxIMAPSieveBatch)
	for i := range limit {
		c.evalOneIMAPSieveMessage(cause, sc, st, fid, mboxName, events[i])
	}
}

func (c *conn) sieveAllowedForUser() bool {
	if c.srv == nil || c.srv.Auth == nil {
		return true
	}
	privs, ok := c.srv.Auth.Privileges(c.user)
	if !ok {
		return true
	}
	return privs.Sieve
}

func (c *conn) resolveIMAPSieveScript(st *objectstore.Store, fid int64) (string, bool) {
	dom := domainOfAddr(c.user)
	name, hasMbox, err := st.GetIMAPMetadata(fid, "/shared/imapsieve/script")
	if err == nil && hasMbox {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" {
			return "", false // RFC 6785 §2.3.1: explicit empty mailbox entry blocks fallback
		}
		return c.loadNamedSieveScript(st, dom, trimmed, false)
	}
	return c.resolveFallbackIMAPSieveScript(st, dom)
}

func (c *conn) resolveFallbackIMAPSieveScript(st *objectstore.Store, dom string) (string, bool) {
	if ms := c.srv.metadataDirectory(); ms != nil {
		srvName, hasSrv, serr := ms.GetIMAPServerMetadata("/shared/imapsieve/script")
		if serr == nil && hasSrv && strings.TrimSpace(srvName) != "" {
			return c.loadNamedSieveScript(st, dom, strings.TrimSpace(srvName), true)
		}
	}
	sr, ok := c.srv.SieveDir.(sieveSettingsReader)
	if !ok {
		return "", false
	}
	cfg, okCfg, cerr := sr.GetSieveSettings()
	if cerr != nil || !okCfg || strings.TrimSpace(cfg.DefaultIMAPSieveScript) == "" {
		return "", false
	}
	return c.loadNamedSieveScript(st, dom, strings.TrimSpace(cfg.DefaultIMAPSieveScript), true)
}

func (c *conn) loadNamedSieveScript(st *objectstore.Store, dom, name string, allowGlobal bool) (string, bool) {
	if rec, err := st.GetSieveScript(name); err == nil {
		return rec.Script, true
	}
	if !allowGlobal {
		return "", false
	}
	if gr := c.globalScriptResolver(); gr != nil {
		if g, ok, err := gr.ResolveSieveGlobalScript(dom, name); err == nil && ok {
			return g.Script, true
		}
	}
	return "", false
}

func (c *conn) globalScriptResolver() sieveGlobalResolver {
	if c.srv == nil {
		return nil
	}
	if gr, ok := c.srv.SieveDir.(sieveGlobalResolver); ok {
		return gr
	}
	if gr, ok := c.srv.Auth.(sieveGlobalResolver); ok {
		return gr
	}
	return nil
}

func (c *conn) evalOneIMAPSieveMessage(cause string, sc *sieve.Script, st *objectstore.Store, fid int64, mboxName string, ev imapsieveEvent) {
	info, err := st.MessageByUID(fid, ev.uid)
	if err != nil {
		return
	}
	raw, err := st.GetMessageRaw(fid, ev.uid)
	if err != nil {
		return
	}
	in, cfg := c.buildIMAPSieveInput(cause, st, mboxName, raw, ev.changedFlags)
	out := sieve.Evaluate(sc, in)
	if out.RuntimeErr != nil {
		c.event(logging.LevelWarn, "imapsieve.eval.fail", logging.Fields{"mailbox": mboxName, "uid": ev.uid, "err": out.RuntimeErr.Error()})
		return
	}
	c.applyIMAPSieveOutcome(st, fid, info, raw, out, cfg)
}

func (c *conn) buildIMAPSieveInput(cause string, st *objectstore.Store, mboxName string, raw []byte, changedFlags string) (sieve.Input, directory.SieveSettings) {
	cfg := directory.SieveSettings{
		MaxActions:           sieve.DefaultMaxActions,
		MaxRedirects:         sieve.DefaultMaxRedirects,
		ENotifyMaxPerMessage: directory.DefaultENotifyMaxPerMessage,
	}
	if sr, ok := c.srv.SieveDir.(sieveSettingsReader); ok {
		if loaded, okCfg, err := sr.GetSieveSettings(); err == nil && okCfg {
			if loaded.MaxActions > 0 {
				cfg.MaxActions = loaded.MaxActions
			}
			if loaded.MaxRedirects > 0 {
				cfg.MaxRedirects = loaded.MaxRedirects
			}
			if loaded.ENotifyMaxPerMessage > 0 {
				cfg.ENotifyMaxPerMessage = loaded.ENotifyMaxPerMessage
			}
			cfg.ENotifyWebhookEnabled = loaded.ENotifyWebhookEnabled
			cfg.ENotifyWebhookAllowInternal = loaded.ENotifyWebhookAllowInternal
		}
	}
	var srvMeta serverMetadataStore
	if c.srv != nil {
		srvMeta = c.srv.metadataDirectory()
	}
	in := sieve.Input{
		Raw:        raw,
		OwnerAddrs: []string{c.user},
		Now:        time.Now().UTC(),
		Zone:       directory.UserZone(c.srv.Accounts, c.user),
		Mailboxes:  imapMailboxLookup{st: st},
		MailboxIDs: mta.NewSieveMailboxIDLookup(st),
		ExtLists:   mta.NewSieveExtListLookup(st, c.srv.Accounts, c.user, domainOfAddr(c.user)),
		Scripts:    imapScriptLookup{st: st, global: c.globalScriptResolver(), domain: domainOfAddr(c.user)},
		Metadata:   imapMetadataLookup{st: st, srv: srvMeta},
		IMAPSieve:  true,
		Env: map[string]string{
			"name":              "hermEX",
			"version":           "1.0",
			"location":          "MS",
			"phase":             "post",
			"domain":            domainOfAddr(c.user),
			"host":              c.srv.Hostname,
			"imap.user":         c.user,
			"imap.email":        c.user,
			"imap.cause":        cause,
			"imap.mailbox":      mboxName,
			"imap.changedflags": changedFlags,
		},
		Options: sieve.Options{
			MaxActions:            cfg.MaxActions,
			MaxRedirects:          cfg.MaxRedirects,
			MaxENotifyActions:     cfg.ENotifyMaxPerMessage,
			ENotifyWebhookEnabled: cfg.ENotifyWebhookEnabled,
		},
	}
	return in, cfg
}

func (c *conn) applyIMAPSieveOutcome(st *objectstore.Store, fid int64, info objectstore.MessageInfo, raw []byte, out sieve.Outcome, cfg directory.SieveSettings) {
	now := time.Now().UTC()
	c.runIMAPSieveFileIntos(st, out.FileInto, raw, now)
	if len(out.Redirects) > 0 {
		c.runIMAPSieveRedirects(out.Redirects, raw, now)
	}
	if len(out.Notifications) > 0 {
		var msg *mail.Message
		if parsed, merr := mail.ReadMessage(bytes.NewReader(raw)); merr == nil {
			msg = parsed
		}
		mta.DispatchSieveNotifications(c.srv.Accounts, st, out.Notifications, msg, c.user, now, cfg.ENotifyWebhookEnabled, cfg.ENotifyWebhookAllowInternal)
	}
	newFlags := computeIMAPSieveFlags(info.Flags, out)
	if newFlags == info.Flags {
		return
	}
	if err := st.SetMessageFlags(fid, info.UID, newFlags); err == nil && c.sel != nil && fid == c.sel.id {
		c.updateSelectedFlagsCache(info.UID, newFlags)
	}
}

func (c *conn) runIMAPSieveFileIntos(st *objectstore.Store, fileIntos []sieve.FileAction, raw []byte, now time.Time) {
	for _, fa := range fileIntos {
		targetFID, ok, err := resolveIMAPFileInto(st, fa)
		if err != nil || !ok {
			continue
		}
		mask := applyFlagNames(0, ' ', fa.Flags)
		if _, aerr := st.AppendMessage(targetFID, raw, now, mask); aerr != nil {
			c.event(logging.LevelWarn, "imapsieve.fileinto.fail", logging.Fields{"target": fa.Mailbox, "err": aerr.Error()})
		}
	}
}

func computeIMAPSieveFlags(orig int64, out sieve.Outcome) int64 {
	newFlags := orig
	if out.FlagsModified {
		newFlags = applyFlagNames(0, ' ', out.FinalFlags)
	}
	if !out.ImplicitKeep && !out.ExplicitKeep {
		// RFC 6785 §3.2: discard or non-:copy fileinto/redirect marks original \Deleted.
		newFlags |= objectstore.FlagDeleted
	}
	return newFlags
}

func (c *conn) runIMAPSieveRedirects(redirects []sieve.RedirectAction, raw []byte, now time.Time) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || msg.Header.Get("X-Hermex-Forward") != "" {
		return
	}
	marked := append([]byte("X-Hermex-Forward: "+c.user+"\r\n"), raw...)
	targets := make([]string, 0, len(redirects))
	for _, r := range redirects {
		if r.Address != "" {
			targets = append(targets, r.Address)
		}
	}
	if len(targets) == 0 {
		return
	}
	if c.srv.Spool != nil {
		_, rerr := mta.DeliverAndRelay(c.srv.Accounts, c.srv.Spool, c.user, targets, marked, now)
		if rerr != nil {
			c.event(logging.LevelWarn, "imapsieve.redirect.fail", logging.Fields{"err": rerr.Error()})
		}
		return
	}
	if _, derr := mta.Deliver(c.srv.Accounts, c.user, targets, marked, now); derr != nil {
		c.event(logging.LevelWarn, "imapsieve.redirect.local_fail", logging.Fields{"err": derr.Error()})
	}
}

func (c *conn) updateSelectedFlagsCache(uid uint32, newFlags int64) {
	for i := range c.sel.msgs {
		if c.sel.msgs[i].UID == uid {
			c.sel.msgs[i].Flags = newFlags
			return
		}
	}
}

func (c *conn) folderDisplayPath(st *objectstore.Store, fid int64) string {
	paths, err := st.FolderPaths()
	if err != nil {
		return ""
	}
	for i := range paths {
		if paths[i].ID == fid {
			return paths[i].Path
		}
	}
	return ""
}

func resolveIMAPFileInto(st *objectstore.Store, fa sieve.FileAction) (int64, bool, error) {
	if fa.SpecialUse != "" {
		if fid, ok := objectstore.SpecialUseFolderID(fa.SpecialUse); ok {
			return fid, true, nil
		}
	}
	if fa.Create {
		fid, err := st.EnsureFolderPath(fa.Mailbox)
		return fid, err == nil, err
	}
	return st.ResolveFolderPath(fa.Mailbox)
}

type imapMailboxLookup struct {
	st *objectstore.Store
}

func (l imapMailboxLookup) MailboxExists(name string) (bool, error) {
	fid, ok, err := l.st.ResolveFolderPath(name)
	return ok && fid != 0, err
}

func (l imapMailboxLookup) SpecialUseMailbox(attr string) (string, bool, error) {
	fid, ok := objectstore.SpecialUseFolderID(attr)
	if !ok {
		return "", false, nil
	}
	paths, err := l.st.FolderPaths()
	if err != nil {
		return "", false, err
	}
	for i := range paths {
		if paths[i].ID == fid {
			return paths[i].Path, true, nil
		}
	}
	return "", false, nil
}

func (l imapMailboxLookup) HasSpecialUse(mailbox, attr string) (bool, error) {
	want, ok := objectstore.SpecialUseFolderID(attr)
	if !ok {
		return false, nil
	}
	got, found, err := l.st.ResolveFolderPath(mailbox)
	return err == nil && found && got == want, err
}

type imapScriptLookup struct {
	st     *objectstore.Store
	global sieveGlobalResolver
	domain string
}

func (l imapScriptLookup) GetScript(isGlobal bool, name string) (string, bool, error) {
	if isGlobal {
		if l.global == nil {
			return "", false, nil
		}
		rec, ok, err := l.global.ResolveSieveGlobalScript(l.domain, name)
		return rec.Script, ok, err
	}
	rec, err := l.st.GetSieveScript(name)
	if err == objectstore.ErrNotFound {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return rec.Script, true, nil
}

type imapMetadataLookup struct {
	st  *objectstore.Store
	srv serverMetadataStore
}

func (l imapMetadataLookup) GetMailboxMetadata(mailbox, entry string) (string, bool, error) {
	fid, ok, err := l.st.ResolveFolderPath(mailbox)
	if err != nil || !ok {
		return "", false, err
	}
	return l.st.GetIMAPMetadata(fid, entry)
}

func (l imapMetadataLookup) GetServerMetadata(entry string) (string, bool, error) {
	if l.srv == nil {
		return "", false, nil
	}
	return l.srv.GetIMAPServerMetadata(entry)
}
