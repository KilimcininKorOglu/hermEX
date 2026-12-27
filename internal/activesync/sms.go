package activesync

import (
	"bytes"
	"fmt"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"hermex/internal/easpolicy"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

const (
	messageClassSMS = "IPM.Note.Mobile.SMS"
	syncClassEmail  = "Email"
	syncClassSMS    = "SMS"
	smsMaxAddrBytes = 32768
	smsDefaultCPID  = 65001

	// PolicyCompliance values surfaced in DeviceInfo and MDM inventory exports.
	PolicyComplianceNoPolicy          = "no_policy"
	PolicyComplianceCompliant         = "compliant"
	PolicyCompliancePending           = "pending"
	PolicyComplianceNotCompliant      = "not_compliant"
	PolicyComplianceExternallyManaged = "externally_managed"
	PolicyComplianceWipePending       = "wipe_pending"
	PolicyComplianceWiped             = "wiped"
)

var (
	nameSMSFrom = mapi.PropertyName{Kind: mapi.MnidString, GUID: mapi.PsPublicStrings, Name: "HermexSMSFrom"}
	nameSMSTo   = mapi.PropertyName{Kind: mapi.MnidString, GUID: mapi.PsPublicStrings, Name: "HermexSMSTo"}
)

// mailSyncOptions holds the resolved per-class options for a mail collection.
type mailSyncOptions struct {
	syncEmail bool
	syncSMS   bool
	emailFT   int
	smsFT     int
	emailPref bodyPref
	smsPref   bodyPref
}

// policyAllowsSMS returns false only when the resolved EAS policy explicitly
// disables AllowTextMessaging (0) per [MS-ASPROV] 2.2.2.16.
func policyAllowsSMS(pol easpolicy.Policy) bool {
	v, ok := pol.Int("AllowTextMessaging")
	return !ok || v != 0
}

func isSMS140Folder(folderID int64) bool {
	switch folderID {
	case int64(mapi.PrivateFIDInbox), int64(mapi.PrivateFIDOutbox), int64(mapi.PrivateFIDSentItems):
		return true
	default:
		return false
	}
}

func isSMSMessage(st *objectstore.Store, msgID int64) bool {
	return strings.EqualFold(storedMessageClass(st, msgID), messageClassSMS)
}

func messageSyncClass(st *objectstore.Store, msgID int64) string {
	if isSMSMessage(st, msgID) {
		return syncClassSMS
	}
	return syncClassEmail
}

func childNodesByTag(parent *wbxml.Node, tag wbxml.Tag) []*wbxml.Node {
	var out []*wbxml.Node
	for _, ch := range parent.Children {
		if ch != nil && ch.Tag == tag {
			out = append(out, ch)
		}
	}
	return out
}

func savedMailOptions(cstate *collectionState) mailSyncOptions {
	syncEmail := true
	syncSMS := false
	if cstate.HasClassConfig {
		syncEmail = cstate.SyncEmail
		syncSMS = cstate.SyncSMS
	}
	return mailSyncOptions{
		syncEmail: syncEmail,
		syncSMS:   syncSMS,
		emailFT:   cstate.FilterType,
		smsFT:     cstate.SMSFilterType,
		emailPref: bodyPrefFromSaved(cstate.BodyPref),
		smsPref:   bodyPrefFromSaved(cstate.SMSBodyPref),
	}
}

func validateOptionsClassHeader(opts *wbxml.Node, isObject bool, folderID int64, protocol string, pol easpolicy.Policy) (string, bool) {
	if len(childNodesByTag(opts, wbxml.ASClass)) > 1 {
		return "", false
	}
	cls := strings.TrimSpace(opts.ChildText(wbxml.ASClass))
	if isObject {
		if cls == syncClassEmail || cls == syncClassSMS {
			return "", false
		}
		return cls, true
	}
	if cls == "" {
		return syncClassEmail, true
	}
	if cls != syncClassEmail && cls != syncClassSMS {
		return "", false
	}
	if cls == syncClassSMS {
		return cls, smsClassAllowed(folderID, protocol, pol)
	}
	return cls, true
}

func smsClassAllowed(folderID int64, protocol string, pol easpolicy.Policy) bool {
	if !policyAllowsSMS(pol) {
		return false
	}
	if protocol == "14.0" {
		return isSMS140Folder(folderID)
	}
	return protocol >= "14.0"
}

func parseOptionFilterType(opts *wbxml.Node, className string) (int, bool) {
	rawFT := opts.ChildText(wbxml.ASFilterType)
	if rawFT == "" {
		return filterTypeAll, true
	}
	parsed, err := strconv.Atoi(rawFT)
	if err != nil || !validateFilterType(className, parsed) {
		return 0, false
	}
	return parsed, true
}

// resolveMailClassOptions parses up to two <Options> blocks per [MS-ASMS]
// 3.1.4.1 / 3.2.5.1 and persists sticky per-class options into cstate.
func resolveMailClassOptions(c *wbxml.Node, cstate *collectionState, folderID int64, protocol string, pol easpolicy.Policy) (mailSyncOptions, bool) {
	optsList := childNodesByTag(c, wbxml.ASOptions)
	if len(optsList) == 0 {
		cur := savedMailOptions(cstate)
		if cur.syncSMS && !smsClassAllowed(folderID, protocol, pol) {
			return mailSyncOptions{}, false
		}
		return cur, true
	}
	if len(optsList) > 2 {
		return mailSyncOptions{}, false
	}
	next, ok := parseMailOptionsSlice(optsList, folderID, protocol, pol)
	if !ok {
		return mailSyncOptions{}, false
	}
	persistMailOptions(cstate, next)
	return next, true
}

func parseMailOptionsSlice(optsList []*wbxml.Node, folderID int64, protocol string, pol easpolicy.Policy) (mailSyncOptions, bool) {
	var out mailSyncOptions
	for _, opts := range optsList {
		cls, ok := validateOptionsClassHeader(opts, false, folderID, protocol, pol)
		if !ok {
			return mailSyncOptions{}, false
		}
		ft, ok := parseOptionFilterType(opts, cls)
		if !ok {
			return mailSyncOptions{}, false
		}
		pref := parseBodyPrefFromOptions(opts)
		if !assignMailClassOption(&out, cls, ft, pref) {
			return mailSyncOptions{}, false
		}
	}
	return out, true
}

func assignMailClassOption(out *mailSyncOptions, cls string, ft int, pref bodyPref) bool {
	if cls == syncClassSMS {
		if out.syncSMS {
			return false
		}
		out.syncSMS, out.smsFT, out.smsPref = true, ft, pref
		return true
	}
	if out.syncEmail {
		return false
	}
	out.syncEmail, out.emailFT, out.emailPref = true, ft, pref
	return true
}

func persistMailOptions(cstate *collectionState, opt mailSyncOptions) {
	cstate.HasClassConfig = true
	cstate.SyncEmail = opt.syncEmail
	cstate.SyncSMS = opt.syncSMS
	if opt.syncEmail {
		cstate.FilterType = opt.emailFT
		cstate.HasFilterType = true
		cstate.BodyPref = toSavedBodyPref(opt.emailPref)
	}
	if opt.syncSMS {
		cstate.SMSFilterType = opt.smsFT
		cstate.SMSBodyPref = toSavedBodyPref(opt.smsPref)
	}
}

func classEnabledAndFilter(opt mailSyncOptions, cls string) (bool, int) {
	if cls == syncClassSMS {
		return opt.syncSMS, opt.smsFT
	}
	return opt.syncEmail, opt.emailFT
}

func diffMailSnapshotForClasses(st *objectstore.Store, cstate *collectionState, live []objectstore.MessageInfo, cns map[int64]uint64, opt mailSyncOptions, now time.Time) []pendingChange {
	var out []pendingChange
	liveSeen := make(map[string]bool, len(live))
	for _, m := range live {
		sid := strconv.FormatUint(uint64(m.UID), 10)
		cls := messageSyncClass(st, m.ID)
		enabled, ft := classEnabledAndFilter(opt, cls)
		prevFlags, synced := cstate.Items[sid]
		if !enabled || !mailMatchesFilter(m, ft, now) {
			if synced {
				liveSeen[sid] = true
				out = append(out, pendingChange{kind: changeSoftDelete, sid: sid, m: m, class: cls})
			}
			continue
		}
		liveSeen[sid] = true
		curCN := cns[m.ID]
		if !synced {
			out = append(out, pendingChange{kind: changeAdd, sid: sid, m: m, cn: curCN, class: cls})
		} else if ch, changed := diffSyncedMessage(cstate, sid, m, curCN, prevFlags); changed {
			ch.class = cls
			out = append(out, ch)
		}
	}
	return appendSnapshotDeletesWithClass(out, cstate, liveSeen)
}

func appendSnapshotDeletesWithClass(out []pendingChange, cstate *collectionState, liveSeen map[string]bool) []pendingChange {
	before := len(out)
	out = appendSnapshotDeletes(out, cstate.Items, liveSeen)
	for i := before; i < len(out); i++ {
		if cls := cstate.ItemClasses[out[i].sid]; cls != "" {
			out[i].class = cls
		}
	}
	return out
}

func recordItemClass(cstate *collectionState, sid, cls string) {
	if cstate.ItemClasses == nil {
		cstate.ItemClasses = map[string]string{}
	}
	cstate.ItemClasses[sid] = cls
}

func smsAppData(st *objectstore.Store, raw []byte, m objectstore.MessageInfo, pref bodyPref) *wbxml.Node {
	from, to, cpid := readSMSStoredMeta(st, m.ID, raw, m.Sender)
	data := wbxml.Elem(wbxml.ASData)
	if to != "" {
		data.Children = append(data.Children, wbxml.Str(wbxml.EMTo, to))
	}
	if from != "" {
		data.Children = append(data.Children, wbxml.Str(wbxml.EMFrom, from))
	}
	data.Children = append(data.Children,
		wbxml.Str(wbxml.EMDateReceived, m.InternalDate.UTC().Format(easISO8601)),
		wbxml.Str(wbxml.EMImportance, strconv.FormatInt(int64(readSMSImportance(st, m.ID)), 10)),
		wbxml.Str(wbxml.EMRead, readFlag(m.Flags)),
		smsBodyNode(raw, pref),
		wbxml.Str(wbxml.EMInternetCPID, strconv.Itoa(cpid)),
	)
	appendSMSFlagNode(st, data, m.ID)
	convID, convIdx := messageConversation(st, m.ID, raw, m.InternalDate)
	data.Children = append(data.Children,
		wbxml.Opaque(wbxml.EM2ConversationId, convID),
		wbxml.Opaque(wbxml.EM2ConversationIndex, convIdx),
	)
	return data
}

func readSMSStoredMeta(st *objectstore.Store, msgID int64, raw []byte, fallbackSender string) (from, to string, cpid int) {
	cpid = smsDefaultCPID
	if st != nil {
		if ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{nameSMSFrom, nameSMSTo}); err == nil {
			from, to, cpid = loadSMSProps(st, msgID, ids)
		}
	}
	if from == "" || to == "" {
		hf, ht := readSMSHeaders(raw)
		if from == "" {
			from = firstNonEmpty(hf, fallbackSender)
		}
		if to == "" {
			to = ht
		}
	}
	return from, to, cpid
}

func namedUnicodeTag(ids []uint16, idx int) mapi.PropTag {
	if idx >= len(ids) || ids[idx] == 0 {
		return 0
	}
	return mapi.MakeTag(ids[idx], mapi.PtUnicode)
}

func loadSMSProps(st *objectstore.Store, msgID int64, ids []uint16) (from, to string, cpid int) {
	cpid = smsDefaultCPID
	fromTag, toTag := namedUnicodeTag(ids, 0), namedUnicodeTag(ids, 1)
	tags := []mapi.PropTag{mapi.PrInternetCodepage}
	if fromTag != 0 {
		tags = append(tags, fromTag)
	}
	if toTag != 0 {
		tags = append(tags, toTag)
	}
	pv, err := st.GetMessageProperties(msgID, tags...)
	if err != nil {
		return "", "", cpid
	}
	if fromTag != 0 {
		from = stringProp(pv, fromTag)
	}
	if toTag != 0 {
		to = stringProp(pv, toTag)
	}
	return from, to, readSMSCodepage(pv)
}

func readSMSCodepage(pv mapi.PropertyValues) int {
	if v, ok := pv.Get(mapi.PrInternetCodepage); ok {
		if n, ok := v.(int32); ok && n > 0 {
			return int(n)
		}
	}
	return smsDefaultCPID
}

func readSMSHeaders(raw []byte) (from, to string) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", ""
	}
	return strings.TrimSpace(msg.Header.Get("X-Hermex-SMS-From")), strings.TrimSpace(msg.Header.Get("X-Hermex-SMS-To"))
}

func readSMSImportance(st *objectstore.Store, msgID int64) int32 {
	if st == nil {
		return 1
	}
	pv, err := st.GetMessageProperties(msgID, mapi.PrImportance)
	if err != nil {
		return 1
	}
	return readImportanceValue(pv)
}

func appendSMSFlagNode(st *objectstore.Store, data *wbxml.Node, msgID int64) {
	if st == nil {
		return
	}
	if flg, err := st.GetFollowupFlag(msgID); err == nil && flg.Status != objectstore.FlagStatusNone {
		if fn := buildEmailFlagNode(flg); fn != nil {
			data.Children = append(data.Children, fn)
		}
	}
}

func smsBodyNode(raw []byte, pref bodyPref) *wbxml.Node {
	content := extractSMSPlainBody(raw)
	full := len(content)
	fields := []*wbxml.Node{
		wbxml.Str(wbxml.ABType, strconv.Itoa(bodyTypePlain)),
		wbxml.Str(wbxml.ABEstimatedDataSize, strconv.Itoa(full)),
	}
	omit := false
	if pref.truncation > 0 && full > pref.truncation {
		fields = append(fields, wbxml.Str(wbxml.ABTruncated, "1"))
		if pref.allOrNone {
			omit = true
		} else {
			content = content[:pref.truncation]
		}
	}
	if !omit {
		fields = append(fields, wbxml.Str(wbxml.ABData, string(content)))
	}
	return wbxml.Elem(wbxml.ABBody, fields...)
}

func extractSMSPlainBody(raw []byte) []byte {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(msg.Body); err != nil {
		return nil
	}
	return buf.Bytes()
}

type smsAddInput struct {
	from       string
	to         string
	body       string
	receivedAt time.Time
	flags      int64
	importance int32
	cpid       int32
	flag       objectstore.FollowupFlag
	hasFlag    bool
}

func parseSMSAddInput(data *wbxml.Node) (smsAddInput, bool) {
	if data.Child(wbxml.EM2ConversationId) != nil || data.Child(wbxml.EM2ConversationIndex) != nil {
		return smsAddInput{}, false
	}
	in := smsAddInput{
		from:       data.ChildText(wbxml.EMFrom),
		to:         data.ChildText(wbxml.EMTo),
		receivedAt: time.Now().UTC(),
		importance: 1,
		cpid:       smsDefaultCPID,
	}
	if len(in.from) > smsMaxAddrBytes || len(in.to) > smsMaxAddrBytes {
		return smsAddInput{}, false
	}
	if rawDate := strings.TrimSpace(data.ChildText(wbxml.EMDateReceived)); rawDate != "" {
		tm, ok := parseEASISO(rawDate)
		if !ok {
			return smsAddInput{}, false
		}
		in.receivedAt = tm
	}
	return finishSMSAddParse(data, in)
}

func finishSMSAddParse(data *wbxml.Node, in smsAddInput) (smsAddInput, bool) {
	imp, _, impOK := parseEmailImportance(data)
	if !impOK {
		return smsAddInput{}, false
	}
	in.importance = imp
	if read := strings.TrimSpace(data.ChildText(wbxml.EMRead)); read != "" {
		if read != "0" && read != "1" {
			return smsAddInput{}, false
		}
		in.flags = applyReadBit(0, read)
	}
	cpid, ok := parseSMSCPID(data.ChildText(wbxml.EMInternetCPID))
	if !ok {
		return smsAddInput{}, false
	}
	in.cpid = cpid
	if fn := data.Child(wbxml.EMFlag); fn != nil {
		f, clearFlag, flagOK := parseAndValidateEmailFlag(fn)
		if !flagOK {
			return smsAddInput{}, false
		}
		in.flag, in.hasFlag = f, !clearFlag
	}
	in.body = readSMSAddBody(data.Child(wbxml.ABBody))
	return in, true
}

func parseSMSCPID(raw string) (int32, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return smsDefaultCPID, true
	}
	n, err := strconv.ParseInt(s, 10, 32)
	if err != nil || n <= 0 {
		return 0, false
	}
	return int32(n), true
}

func readSMSAddBody(body *wbxml.Node) string {
	if body == nil {
		return ""
	}
	if dn := body.Child(wbxml.ABData); dn != nil {
		if len(dn.Opaque) > 0 {
			return string(dn.Opaque)
		}
		return dn.Text
	}
	return ""
}

func sanitizeHeaderLine(s string) string {
	repl := strings.NewReplacer("\r", " ", "\n", " ")
	return strings.TrimSpace(repl.Replace(s))
}

func buildSMSRFC5322(in smsAddInput) []byte {
	hdr := fmt.Sprintf(
		"From: sms@local.invalid\r\nTo: sms@local.invalid\r\nSubject: SMS\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\nX-Hermex-Message-Class: %s\r\nX-Hermex-SMS-From: %s\r\nX-Hermex-SMS-To: %s\r\n\r\n%s",
		in.receivedAt.UTC().Format(time.RFC1123Z),
		messageClassSMS,
		sanitizeHeaderLine(in.from),
		sanitizeHeaderLine(in.to),
		in.body,
	)
	return []byte(hdr)
}

func applySMSAddCommand(ctx draftContext, cmd *wbxml.Node) *wbxml.Node {
	clientID := cmd.ChildText(wbxml.ASClientID)
	data := cmd.Child(wbxml.ASData)
	if clientID == "" || data == nil || !smsClassAllowed(ctx.folderID, ctx.protocol, ctx.srv.devicePolicy(ctx.sess)) {
		return draftErrorResp(wbxml.ASAdd, wbxml.ASClientID, clientID, syncStatusProtocolError)
	}
	if refusal := refuseAddWhenFull(ctx.st, cmd); refusal != nil {
		return refusal
	}
	in, ok := parseSMSAddInput(data)
	if !ok {
		return draftErrorResp(wbxml.ASAdd, wbxml.ASClientID, clientID, syncStatusProtocolError)
	}
	raw := buildSMSRFC5322(in)
	info, err := ctx.st.AppendMessage(ctx.folderID, raw, in.receivedAt, in.flags)
	if err != nil {
		return draftErrorResp(wbxml.ASAdd, wbxml.ASClientID, clientID, syncStatusCannotComplete)
	}
	if err := persistSMSMessageProps(ctx.st, info.ID, in); err != nil {
		if delErr := ctx.st.DeleteMessage(ctx.folderID, info.UID); delErr != nil {
			ctx.st.LogSwallowedError("activesync.sms-rollback", delErr)
		}
		return draftErrorResp(wbxml.ASAdd, wbxml.ASClientID, clientID, syncStatusCannotComplete)
	}
	sid := strconv.FormatUint(uint64(info.UID), 10)
	recordMailSnapshot(ctx.st, ctx.folderID, ctx.cstate, sid, info.ID, info.Flags)
	recordItemClass(ctx.cstate, sid, syncClassSMS)
	convID, convIdx := messageConversation(ctx.st, info.ID, raw, info.InternalDate)
	return wbxml.Elem(wbxml.ASAdd,
		wbxml.Str(wbxml.ASClientID, clientID),
		wbxml.Str(wbxml.ASServerID, sid),
		wbxml.Str(wbxml.ASStatus, strconv.Itoa(syncStatusOK)),
		wbxml.Elem(wbxml.ASData,
			wbxml.Opaque(wbxml.EM2ConversationId, convID),
			wbxml.Opaque(wbxml.EM2ConversationIndex, convIdx),
		),
	)
}

func persistSMSMessageProps(st *objectstore.Store, msgID int64, in smsAddInput) error {
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{nameSMSFrom, nameSMSTo})
	if err != nil || len(ids) < 2 || ids[0] == 0 || ids[1] == 0 {
		return fmt.Errorf("resolve sms named props: %w", err)
	}
	props := mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: messageClassSMS},
		{Tag: mapi.PrInternetCodepage, Value: in.cpid},
		{Tag: mapi.PrImportance, Value: in.importance},
		{Tag: mapi.MakeTag(ids[0], mapi.PtUnicode), Value: in.from},
		{Tag: mapi.MakeTag(ids[1], mapi.PtUnicode), Value: in.to},
	}
	if err := st.ModifyMessageProperties(msgID, props); err != nil {
		return err
	}
	if in.hasFlag {
		return st.SetFollowupFlag(msgID, in.flag)
	}
	return nil
}

// applySMSChangeCommand enforces [MS-ASMS] 3.1.4.1.2: a client may only change
// email:Read and email:Flag on an SMS item.
func applySMSChangeCommand(ctx draftContext, sid string, m objectstore.MessageInfo, cmd *wbxml.Node) *wbxml.Node {
	data := cmd.Child(wbxml.ASData)
	if data == nil {
		return nil
	}
	for _, ch := range data.Children {
		if ch.Tag != wbxml.EMRead && ch.Tag != wbxml.EMFlag {
			return draftErrorResp(wbxml.ASChange, wbxml.ASServerID, sid, syncStatusProtocolError)
		}
	}
	valid, err := applyFlagEdit(ctx.st, m.ID, data)
	if !valid {
		return draftErrorResp(wbxml.ASChange, wbxml.ASServerID, sid, syncStatusProtocolError)
	}
	if err != nil {
		return draftErrorResp(wbxml.ASChange, wbxml.ASServerID, sid, syncStatusCannotComplete)
	}
	applyNonDraftReadBit(ctx.st, ctx.folderID, m.UID, sid, ctx.cstate, m, data)
	if refreshed, rerr := ctx.st.MessageByUID(ctx.folderID, m.UID); rerr == nil {
		recordMailSnapshot(ctx.st, ctx.folderID, ctx.cstate, sid, refreshed.ID, refreshed.Flags)
	} else {
		recordMailSnapshot(ctx.st, ctx.folderID, ctx.cstate, sid, m.ID, m.Flags)
	}
	recordItemClass(ctx.cstate, sid, syncClassSMS)
	return wbxml.Elem(wbxml.ASChange,
		wbxml.Str(wbxml.ASServerID, sid),
		wbxml.Str(wbxml.ASStatus, strconv.Itoa(syncStatusOK)),
	)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
