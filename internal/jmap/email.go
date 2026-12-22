package jmap

import (
	"hermex/internal/directory"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/irm"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type emailSummary struct {
	id        string
	messageID int64
	folderID  int64
	uid       uint32
	blobID    string
	threadID  string
	keywords  map[string]bool
	size      int64
	received  time.Time
	parsed    parsedMessage
}

func formatEmailID(fid int64, uid uint32) string {
	return "m_" + strconv.FormatInt(fid, 10) + "_" + strconv.FormatUint(uint64(uid), 10)
}

func parseEmailID(id string) (int64, uint32, bool) {
	if !strings.HasPrefix(id, "m_") {
		return 0, 0, false
	}
	rest := strings.Split(strings.TrimPrefix(id, "m_"), "_")
	if len(rest) != 2 {
		return 0, 0, false
	}
	fid, err1 := strconv.ParseInt(rest[0], 10, 64)
	uid, err2 := strconv.ParseUint(rest[1], 10, 32)
	return fid, uint32(uid), err1 == nil && err2 == nil
}

func flagsToKeywords(flags int64) map[string]bool {
	kw := map[string]bool{}
	if flags&objectstore.FlagSeen != 0 {
		kw["$seen"] = true
	}
	if flags&objectstore.FlagAnswered != 0 {
		kw["$answered"] = true
	}
	if flags&objectstore.FlagFlagged != 0 {
		kw["$flagged"] = true
	}
	if flags&objectstore.FlagDraft != 0 {
		kw["$draft"] = true
	}
	return kw
}

func keywordsToFlags(kw map[string]bool) int64 {
	var f int64
	if kw["$seen"] {
		f |= objectstore.FlagSeen
	}
	if kw["$answered"] {
		f |= objectstore.FlagAnswered
	}
	if kw["$flagged"] {
		f |= objectstore.FlagFlagged
	}
	if kw["$draft"] {
		f |= objectstore.FlagDraft
	}
	return f
}

func loadAllEmailSummaries(st *objectstore.Store) ([]emailSummary, error) {
	return loadVisibleEmailSummaries(st, caller{}, "")
}

func loadVisibleEmailSummaries(st *objectstore.Store, c caller, reqAcct string) ([]emailSummary, error) {
	paths, err := st.FolderPaths()
	if err != nil {
		return nil, err
	}
	var out []emailSummary
	for i := range paths {
		fid := paths[i].ID
		isMail, merr := st.IsMailFolder(fid)
		if merr == nil && !isMail {
			continue
		}
		if c.email != "" && !requireFolderRight(st, c, reqAcct, fid, mapi.FrightsReadAny) {
			continue
		}
		msgs, err := st.ListMessages(fid)
		if err != nil {
			return nil, err
		}
		for j := range msgs {
			m := msgs[j]
			raw, rerr := st.GetMessageRaw(fid, m.UID)
			if rerr != nil {
				raw = nil
			}
			out = append(out, buildEmailSummary(st, fid, m, raw))
		}
	}
	return out, nil
}

func buildEmailSummary(st *objectstore.Store, fid int64, m objectstore.MessageInfo, raw []byte) emailSummary {
	pm := parseRawEmail(fid, m.UID, raw)
	msgID := ""
	if len(pm.messageIDs) > 0 {
		msgID = pm.messageIDs[0]
	}
	inReply := ""
	if len(pm.inReplyTo) > 0 {
		inReply = pm.inReplyTo[0]
	}
	kw := flagsToKeywords(m.Flags)
	if extra, kerr := st.GetJMAPKeywords(m.ID); kerr == nil {
		for i := range extra {
			kw[extra[i]] = true
		}
	}
	return emailSummary{
		id:        formatEmailID(fid, m.UID),
		messageID: m.ID,
		folderID:  fid,
		uid:       m.UID,
		blobID:    "e:" + strconv.FormatInt(fid, 10) + ":" + strconv.FormatUint(uint64(m.UID), 10),
		threadID:  threadKeyForSubject(pm.subject, msgID, inReply),
		keywords:  kw,
		size:      int64(len(raw)),
		received:  m.InternalDate,
		parsed:    pm,
	}
}

func loadOneEmailSummary(st *objectstore.Store, fid int64, uid uint32) (emailSummary, bool, error) {
	isMail, merr := st.IsMailFolder(fid)
	if merr == nil && !isMail {
		return emailSummary{}, false, nil
	}
	m, err := st.MessageByUID(fid, uid)
	if err != nil {
		return emailSummary{}, false, nil
	}
	raw, rerr := st.GetMessageRaw(fid, uid)
	if rerr != nil {
		return emailSummary{}, false, rerr
	}
	return buildEmailSummary(st, fid, m, raw), true, nil
}

func handleEmailGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	props := stringSlice(args["properties"])
	fetchText, _ := asBool(args["fetchTextBodyValues"])
	fetchHTML, _ := asBool(args["fetchHTMLBodyValues"])
	fetchAll, _ := asBool(args["fetchAllBodyValues"])
	reqIDs := stringSlice(args["ids"])

	summaries, notFound, err := collectEmailsByIDWithIRM(ctx.srv.IRM, st, ctx.caller, reqAcct, reqIDs, ctx.jcfg)
	if err != nil {
		return "", nil, &SetError{Type: "serverFail"}
	}
	list := make([]map[string]any, 0, len(summaries))
	for i := range summaries {
		list = append(list, serializeEmail(summaries[i], props, fetchText || fetchAll, fetchHTML || fetchAll))
	}
	if len(summaries) > 0 {
		ctx.srv.auditJMAPMailboxAction(ctx, reqAcct, directory.MailboxAuditActionRead, map[string]any{
			"count":   len(summaries),
			"subject": summaries[0].parsed.subject,
		})
	}
	return "Email/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"state":     stateToken(st, "Email"),
		"list":      list,
		"notFound":  nonNilStrings(notFound),
	}, nil
}

func collectEmailsByIDWithIRM(irmProv irm.Provider, st *objectstore.Store, c caller, reqAcct string, reqIDs []string, maxGet int) ([]emailSummary, []string, error) {
	if len(reqIDs) == 0 {
		all, err := loadVisibleEmailSummaries(st, c, reqAcct)
		if err != nil {
			return nil, nil, err
		}
		if maxGet > 0 && len(all) > maxGet {
			all = all[:maxGet]
		}
		return protectJMAPSummaries(irmProv, st, c.email, all), nil, nil
	}
	ems, nf, err := collectExplicitEmailsByID(st, c, reqAcct, reqIDs)
	return protectJMAPSummaries(irmProv, st, c.email, ems), nf, err
}

func protectJMAPSummaries(irmProv irm.Provider, st *objectstore.Store, viewer string, list []emailSummary) []emailSummary {
	if irmProv == nil {
		return list
	}
	now := time.Now()
	for i := range list {
		raw, err := st.GetMessageRaw(list[i].folderID, list[i].uid)
		if err != nil {
			continue
		}
		if lic, protect := irm.ShouldProtectClassicProtocol(irmProv, st, list[i].messageID, raw, viewer, now); protect {
			ph := irm.BuildProtectedPlaceholderMIME(raw, lic)
			m := objectstore.MessageInfo{ID: list[i].messageID, UID: list[i].uid, InternalDate: list[i].received}
			list[i] = buildEmailSummary(st, list[i].folderID, m, ph)
		}
	}
	return list
}

func collectEmailsByID(st *objectstore.Store, c caller, reqAcct string, reqIDs []string, maxGet int) ([]emailSummary, []string, error) {
	if len(reqIDs) == 0 {
		all, err := loadVisibleEmailSummaries(st, c, reqAcct)
		if err != nil {
			return nil, nil, err
		}
		if maxGet > 0 && len(all) > maxGet {
			all = all[:maxGet]
		}
		return all, nil, nil
	}
	return collectExplicitEmailsByID(st, c, reqAcct, reqIDs)
}

func collectExplicitEmailsByID(st *objectstore.Store, c caller, reqAcct string, reqIDs []string) ([]emailSummary, []string, error) {
	var out []emailSummary
	var nf []string
	for i := range reqIDs {
		fid, uid, ok := parseEmailID(reqIDs[i])
		if !ok || (c.email != "" && !requireFolderRight(st, c, reqAcct, fid, mapi.FrightsReadAny)) {
			nf = append(nf, reqIDs[i])
			continue
		}
		em, found, err := loadOneEmailSummary(st, fid, uid)
		if err != nil || !found {
			nf = append(nf, reqIDs[i])
			continue
		}
		out = append(out, em)
	}
	return out, nf, nil
}

func serializeEmail(em emailSummary, props []string, wantText, wantHTML bool) map[string]any {
	full := buildFullEmailMap(em, wantText, wantHTML)
	if len(props) == 0 {
		return full
	}
	projected := map[string]any{"id": em.id}
	for i := range props {
		p := props[i]
		if strings.HasPrefix(p, "header:") {
			projected[p] = extractHeaderField(em.parsed, p)
			continue
		}
		if val, ok := full[p]; ok {
			projected[p] = val
		}
	}
	return projected
}

func buildFullEmailMap(em emailSummary, wantText, wantHTML bool) map[string]any {
	return map[string]any{
		"id":            em.id,
		"blobId":        em.blobID,
		"threadId":      em.threadID,
		"mailboxIds":    map[string]bool{MailboxID(em.folderID): true},
		"keywords":      em.keywords,
		"size":          em.size,
		"receivedAt":    em.received.UTC().Format("2006-01-02T15:04:05Z"),
		"messageId":     nonNilStrings(em.parsed.messageIDs),
		"inReplyTo":     em.parsed.inReplyTo,
		"references":    em.parsed.references,
		"sender":        em.parsed.sender,
		"from":          em.parsed.from,
		"to":            em.parsed.to,
		"cc":            em.parsed.cc,
		"bcc":           em.parsed.bcc,
		"replyTo":       em.parsed.replyTo,
		"subject":       em.parsed.subject,
		"sentAt":        em.parsed.sentAt,
		"hasAttachment": len(em.parsed.attachments) > 0,
		"preview":       em.parsed.preview,
		"bodyStructure": serializeBodyPart(em.parsed.rootPart),
		"bodyValues":    buildBodyValues(em.parsed, wantText, wantHTML),
		"textBody":      serializePartRefs(em.parsed.textParts),
		"htmlBody":      serializePartRefs(em.parsed.htmlParts),
		"attachments":   serializePartRefs(em.parsed.attachments),
	}
}

func serializeBodyPart(p parsedPart) map[string]any {
	sub := make([]map[string]any, 0, len(p.subParts))
	for i := range p.subParts {
		sub = append(sub, serializeBodyPart(p.subParts[i]))
	}
	m := map[string]any{
		"partId": p.partID,
		"blobId": nilIfEmpty(p.blobID),
		"size":   p.size,
		"type":   p.mimeType,
	}
	if p.name != "" {
		m["name"] = p.name
	}
	if p.disposition != "" {
		m["disposition"] = p.disposition
	}
	if p.cid != "" {
		m["cid"] = p.cid
	}
	if len(sub) > 0 {
		m["subParts"] = sub
	}
	return m
}

func serializePartRefs(parts []parsedPart) []map[string]any {
	out := make([]map[string]any, 0, len(parts))
	for i := range parts {
		out = append(out, serializeBodyPart(parts[i]))
	}
	return out
}

func buildBodyValues(pm parsedMessage, wantText, wantHTML bool) map[string]any {
	vals := map[string]any{}
	if wantText {
		for i := range pm.textParts {
			vals[pm.textParts[i].partID] = map[string]any{"value": pm.textParts[i].textContent}
		}
	}
	if wantHTML {
		for i := range pm.htmlParts {
			vals[pm.htmlParts[i].partID] = map[string]any{"value": pm.htmlParts[i].textContent}
		}
	}
	return vals
}

func extractHeaderField(pm parsedMessage, prop string) any {
	rawSpec := strings.TrimPrefix(prop, "header:")
	name, _, _ := strings.Cut(rawSpec, ":")
	vals := pm.headers[textproto.CanonicalMIMEHeaderKey(name)]
	if strings.Contains(rawSpec, ":all") {
		return nonNilStrings(vals)
	}
	if len(vals) == 0 {
		return nil
	}
	return vals[0]
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func handleEmailChanges(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	return handleChangesBase(ctx, args, "Email")
}

func handleEmailParse(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	blobIDs := stringSlice(args["blobIds"])
	props := stringSlice(args["properties"])
	fetchText, _ := asBool(args["fetchTextBodyValues"])
	fetchHTML, _ := asBool(args["fetchHTMLBodyValues"])
	parsed := map[string]any{}
	var notParsable []string
	var notFound []string
	for i := range blobIDs {
		raw, ctype, err := loadBlobContent(st, blobIDs[i])
		if err != nil {
			notFound = append(notFound, blobIDs[i])
			continue
		}
		if ctype == "" {
			notParsable = append(notParsable, blobIDs[i])
			continue
		}
		em := emailSummary{id: blobIDs[i], blobID: blobIDs[i], size: int64(len(raw)), parsed: parseRawEmail(0, 0, raw)}
		parsed[blobIDs[i]] = serializeEmail(em, props, fetchText, fetchHTML)
	}
	return "Email/parse", map[string]any{
		"accountId":   resolvedAccountID(ctx.caller, reqAcct),
		"parsed":      parsed,
		"notParsable": nonNilStrings(notParsable),
		"notFound":    nonNilStrings(notFound),
	}, nil
}

func emailAddressesContain(list []emailAddress, needle string) bool {
	low := strings.ToLower(needle)
	return slices.ContainsFunc(list, func(a emailAddress) bool {
		if strings.Contains(strings.ToLower(a.Email), low) {
			return true
		}
		return a.Name != nil && strings.Contains(strings.ToLower(*a.Name), low)
	})
}
