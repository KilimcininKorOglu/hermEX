package activesync

import (
	"net/http"
	"strconv"
	"time"

	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

// easDateDashes is the ActiveSync dashed UTC timestamp (DATE_DASHES) used for OOF
// schedule bounds, the same format the Sync command emits for dates.
const easDateDashes = "2006-01-02T15:04:05.000Z"

// OofState values (MS-ASCMD Settings): disabled, enabled globally, or enabled for
// a scheduled window.
const (
	oofDisabled  = "0"
	oofGlobal    = "1"
	oofTimeBased = "2"
)

// handleSettings answers the MS-ASCMD Settings command. It serves the sub-requests
// a client sends in one Settings document, UserInformation Get (the account's
// addresses), Oof Get/Set (the out-of-office auto-reply), and DeviceInformation /
// DevicePassword Set (acknowledged), each with its own Status, Get responses
// before Set responses (the order the protocol uses).
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request, sess *session) {
	root, err := readWBXML(r)
	if err != nil {
		s.failRequest(w, r, "wbxml.parse.fail", err, http.StatusBadRequest, "invalid WBXML")
		return
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.failRequest(w, r, "settings.fail", err, http.StatusInternalServerError, "an internal error occurred")
		return
	}
	defer s.closeStore(sess.user, st)

	var getNodes, setNodes []*wbxml.Node
	for _, sub := range root.Children {
		get, set, err := s.settingsSubRequest(st, sess, sub)
		if err != nil {
			s.failRequest(w, r, "settings.fail", err, http.StatusInternalServerError, "an internal error occurred")
			return
		}
		if get != nil {
			getNodes = append(getNodes, get)
		}
		if set != nil {
			setNodes = append(setNodes, set)
		}
	}

	resp := make([]*wbxml.Node, 0, len(getNodes)+len(setNodes)+1)
	resp = append(resp, wbxml.Str(wbxml.STStatus, "1"))
	resp = append(resp, getNodes...)
	resp = append(resp, setNodes...)
	writeWBXML(w, wbxml.Elem(wbxml.STSettings, resp...))
}

// settingsSubRequest serves one sub-request of a Settings document and returns
// its Get response, its Set response, or neither. A sub-request this server does
// not serve is ignored, which is what the protocol expects of an unknown one.
func (s *Server) settingsSubRequest(st *objectstore.Store, sess *session, sub *wbxml.Node) (get, set *wbxml.Node, err error) {
	switch sub.Tag {
	case wbxml.STOof:
		return oofSubRequest(st, sub)
	case wbxml.STUserInformation:
		if sub.Child(wbxml.STGet) != nil {
			return userInformationResponse(sess), nil, nil
		}
	case wbxml.STDeviceInformation:
		if setNode := sub.Child(wbxml.STSet); setNode != nil {
			res, rerr := s.deviceInfoSetResponse(st, sess, setNode)
			return nil, res, rerr
		}
	case wbxml.STDevicePassword:
		if setNode := sub.Child(wbxml.STSet); setNode != nil {
			res, rerr := s.devicePasswordSetResponse(st, sess, setNode)
			return nil, res, rerr
		}
	case wbxml.STRightsManagementInformation:
		if sub.Child(wbxml.STGet) != nil {
			return s.rightsManagementGetResponse()
		}
	}
	return nil, nil, nil
}

func (s *Server) deviceInfoSetResponse(st *objectstore.Store, sess *session, set *wbxml.Node) (*wbxml.Node, error) {
	info := parseDeviceInformation(set)
	if !validDeviceSMSInfo(info) {
		return wbxml.Elem(wbxml.STDeviceInformation, wbxml.Str(wbxml.STStatus, "5")), nil
	}
	if info.EnableOutboundSMS == "1" && !policyAllowsSMS(s.devicePolicy(sess)) {
		return wbxml.Elem(wbxml.STDeviceInformation, wbxml.Str(wbxml.STStatus, "7")), nil
	}
	if err := recordDeviceInformation(st, sess.req.deviceID, info); err != nil {
		return nil, err
	}
	return wbxml.Elem(wbxml.STDeviceInformation, wbxml.Str(wbxml.STStatus, "1")), nil
}

func validDeviceSMSInfo(info deviceInformationFields) bool {
	if info.EnableOutboundSMS != "" && info.EnableOutboundSMS != "0" && info.EnableOutboundSMS != "1" {
		return false
	}
	return len(info.PhoneNumber) <= 1024
}

func (s *Server) devicePasswordSetResponse(st *objectstore.Store, sess *session, set *wbxml.Node) (*wbxml.Node, error) {
	pol := s.devicePolicy(sess)
	if rec, hasRec := pol.Int("PasswordRecoveryEnabled"); hasRec && rec == 0 {
		return wbxml.Elem(wbxml.STDevicePassword,
			wbxml.Elem(wbxml.STSet, wbxml.Str(wbxml.STStatus, "7"))), nil
	}
	rawPass := set.ChildText(wbxml.STPassword)
	if err := recordDevicePassword(st, sess.req.deviceID, rawPass, s.KeySecret); err != nil {
		return nil, err
	}
	return wbxml.Elem(wbxml.STDevicePassword,
		wbxml.Elem(wbxml.STSet, wbxml.Str(wbxml.STStatus, "1"))), nil
}

func (s *Server) rightsManagementGetResponse() (*wbxml.Node, *wbxml.Node, error) {
	if s.IRM == nil {
		return irmDisabledGetResponse(), nil, nil
	}
	cfg, found, err := s.IRM.GetIRMSettings()
	if err != nil {
		return nil, nil, err
	}
	if !found || !cfg.Enabled {
		return irmDisabledGetResponse(), nil, nil
	}
	tpls, err := s.IRM.ListEnabledIRMTemplates()
	if err != nil {
		return nil, nil, err
	}
	nodes := make([]*wbxml.Node, 0, len(tpls))
	for _, t := range tpls {
		nodes = append(nodes, wbxml.Elem(wbxml.RMRightsManagementTemplate,
			wbxml.Str(wbxml.RMTemplateID, t.TemplateUUID),
			wbxml.Str(wbxml.RMTemplateName, t.Name),
			wbxml.Str(wbxml.RMTemplateDescription, t.Description),
		))
	}
	return wbxml.Elem(wbxml.STRightsManagementInformation,
		wbxml.Str(wbxml.STStatus, "1"),
		wbxml.Elem(wbxml.STGet, wbxml.Elem(wbxml.RMRightsManagementTemplates, nodes...)),
	), nil, nil
}

func irmDisabledGetResponse() *wbxml.Node {
	return wbxml.Elem(wbxml.STRightsManagementInformation,
		wbxml.Str(wbxml.STStatus, "168"),
		wbxml.Elem(wbxml.STGet, wbxml.Empty(wbxml.RMRightsManagementTemplates)),
	)
}

// oofSubRequest serves the Oof sub-request, which carries either a Get or a Set.
func oofSubRequest(st *objectstore.Store, sub *wbxml.Node) (get, set *wbxml.Node, err error) {
	if sub.Child(wbxml.STGet) != nil {
		return oofGetResponse(st), nil, nil
	}
	node := sub.Child(wbxml.STSet)
	if node == nil {
		return nil, nil, nil
	}
	if status := oofSetStatus(node); status != "1" {
		return nil, wbxml.Elem(wbxml.STOof, wbxml.Str(wbxml.STStatus, status)), nil
	}
	if err := applyOofSet(st, node); err != nil {
		return nil, nil, err
	}
	return nil, wbxml.Elem(wbxml.STOof, wbxml.Str(wbxml.STStatus, "1")), nil
}

// oofSetStatus checks an Oof Set before anything is stored, answering its Status
// ([MS-ASCMD] 2.2.3.177.15): 2 when only one of StartTime and EndTime is sent
// (2.2.3.176.2, 2.2.3.61.2), 5 for an OofState outside 0-2 (2.2.3.124), a time
// that does not parse or a time-based state without its window, and 6 for a
// window that ends before it starts.
func oofSetStatus(set *wbxml.Node) string {
	startText, endText := set.ChildText(wbxml.STStartTime), set.ChildText(wbxml.STEndTime)
	if (startText == "") != (endText == "") {
		return "2"
	}
	state := set.ChildText(wbxml.STOofState)
	switch state {
	case "", oofDisabled, oofGlobal:
		return "1"
	case oofTimeBased:
	default:
		return "5"
	}
	start, end := parseEASTime(startText), parseEASTime(endText)
	if start == 0 || end == 0 {
		return "5"
	}
	if end <= start {
		return "6"
	}
	return "1"
}

// oofGetResponse reads the mailbox OOF settings and renders the Oof Get response.
// hermEX's single external reply text is sent to both EAS external buckets, but
// their Enabled bits follow the audience: ExternalKnown is enabled whenever
// external replies are on, while ExternalUnknown is enabled only for the All
// audience, so a known-only configuration reports unknown senders as not replied
// to.
func oofGetResponse(st *objectstore.Store) *wbxml.Node {
	cfg, err := st.GetOOFSettings()
	if err != nil {
		return wbxml.Elem(wbxml.STOof, wbxml.Str(wbxml.STStatus, "2"))
	}
	state := oofDisabled
	if cfg.Enabled {
		if cfg.Start != 0 && cfg.End != 0 {
			state = oofTimeBased
		} else {
			state = oofGlobal
		}
	}
	get := []*wbxml.Node{wbxml.Str(wbxml.STOofState, state)}
	if state == oofTimeBased {
		get = append(get,
			wbxml.Str(wbxml.STStartTime, time.Unix(cfg.Start, 0).UTC().Format(easDateDashes)),
			wbxml.Str(wbxml.STEndTime, time.Unix(cfg.End, 0).UTC().Format(easDateDashes)),
		)
	}
	get = append(get,
		oofMessage(wbxml.STAppliesToInternal, cfg.Enabled, cfg.InternalReply),
		oofMessage(wbxml.STAppliesToExternalKnown, cfg.ExternalEnabled, cfg.ExternalReply),
		oofMessage(wbxml.STAppliesToExternalUnknown,
			cfg.ExternalEnabled && cfg.ExternalAudience == objectstore.OOFExternalAll, cfg.ExternalReply),
	)
	return wbxml.Elem(wbxml.STOof,
		wbxml.Str(wbxml.STStatus, "1"),
		wbxml.Elem(wbxml.STGet, get...),
	)
}

// oofMessage builds one OofMessage block: an AppliesTo discriminator plus the
// reply state.
func oofMessage(appliesTo wbxml.Tag, enabled bool, reply string) *wbxml.Node {
	return wbxml.Elem(wbxml.STOofMessage,
		wbxml.Empty(appliesTo),
		wbxml.Str(wbxml.STEnabled, boolBit(enabled)),
		wbxml.Str(wbxml.STReplyMessage, reply),
		wbxml.Str(wbxml.STBodyType, "Text"),
	)
}

// applyOofSet writes an Oof Set into the mailbox OOF settings. It read-merges so a
// field the EAS wire does not carry, the per-audience subjects set via webmail or
// the admin UI, survives. The two EAS external buckets map onto hermEX's single
// external reply plus an audience selector: ExternalUnknown enabled is the All
// audience, only ExternalKnown enabled is the Known (contacts-only) audience, and
// neither enabled turns external replies off. The reply text comes from the
// ExternalKnown bucket a client always sends, falling back to ExternalUnknown.
func applyOofSet(st *objectstore.Store, set *wbxml.Node) error {
	return st.UpdateOOFSettings(func(cfg *objectstore.OOFSettings) error {
		applyOofState(cfg, set)
		known, unknown := readOofBuckets(cfg, set)
		applyOofExternal(cfg, known, unknown)
		return nil
	})
}

// applyOofState applies the Set's OofState: off, on globally, or on for a window.
func applyOofState(cfg *objectstore.OOFSettings, set *wbxml.Node) {
	switch set.ChildText(wbxml.STOofState) {
	case oofDisabled:
		cfg.Enabled = false
	case oofGlobal:
		cfg.Enabled = true
		cfg.Start, cfg.End = 0, 0
	case oofTimeBased:
		cfg.Enabled = true
		cfg.Start = parseEASTime(set.ChildText(wbxml.STStartTime))
		cfg.End = parseEASTime(set.ChildText(wbxml.STEndTime))
	}
}

// oofBucket is one external OofMessage the client sent.
type oofBucket struct {
	sent    bool
	enabled bool
	reply   string
}

// readOofBuckets applies the internal reply directly and returns the two external
// buckets, which only make sense read together.
func readOofBuckets(cfg *objectstore.OOFSettings, set *wbxml.Node) (known, unknown oofBucket) {
	for _, m := range set.Children {
		if m.Tag != wbxml.STOofMessage {
			continue
		}
		b := oofBucket{sent: true, enabled: m.ChildText(wbxml.STEnabled) == "1", reply: m.ChildText(wbxml.STReplyMessage)}
		switch {
		case m.Child(wbxml.STAppliesToInternal) != nil:
			cfg.InternalReply = b.reply
		case m.Child(wbxml.STAppliesToExternalKnown) != nil:
			known = b
		case m.Child(wbxml.STAppliesToExternalUnknown) != nil:
			unknown = b
		}
	}
	return known, unknown
}

// applyOofExternal folds the two EAS external buckets onto the single external
// reply plus its audience selector.
func applyOofExternal(cfg *objectstore.OOFSettings, known, unknown oofBucket) {
	if !known.sent && !unknown.sent {
		return
	}
	switch {
	case unknown.enabled:
		cfg.ExternalEnabled, cfg.ExternalAudience = true, objectstore.OOFExternalAll
	case known.enabled:
		cfg.ExternalEnabled, cfg.ExternalAudience = true, objectstore.OOFExternalKnown
	default:
		cfg.ExternalEnabled = false
	}
	switch {
	case known.sent && known.reply != "":
		cfg.ExternalReply = known.reply
	case unknown.sent && unknown.reply != "":
		cfg.ExternalReply = unknown.reply
	}
}

// userInformationResponse renders the account's addresses in the shape the
// negotiated protocol version expects: 14.1+ nests EmailAddresses under
// Accounts > Account, while 12.0–14.0 places EmailAddresses directly under Get.
// The wrong shape leaves a client unable to read its own address.
func userInformationResponse(sess *session) *wbxml.Node {
	addrs := wbxml.Elem(wbxml.STEmailAddresses, wbxml.Str(wbxml.STSmtpAddress, sess.user))
	var get *wbxml.Node
	if protoAtLeast(sess.protocol, 14.1) {
		get = wbxml.Elem(wbxml.STGet,
			wbxml.Elem(wbxml.STAccounts, wbxml.Elem(wbxml.STAccount, addrs)))
	} else {
		get = wbxml.Elem(wbxml.STGet, addrs)
	}
	return wbxml.Elem(wbxml.STUserInformation, wbxml.Str(wbxml.STStatus, "1"), get)
}

// parseEASTime parses an ActiveSync dashed UTC timestamp to unix seconds, tolerating
// the milliseconds-omitted form some clients send; an unparseable value is 0
// (unbounded).
func parseEASTime(s string) int64 {
	if s == "" {
		return 0
	}
	if t, err := time.Parse(easDateDashes, s); err == nil {
		return t.Unix()
	}
	if t, err := time.Parse("2006-01-02T15:04:05Z", s); err == nil {
		return t.Unix()
	}
	return 0
}

// protoAtLeast reports whether the negotiated protocol version string is at least
// min (e.g. 14.1).
func protoAtLeast(v string, min float64) bool {
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return false
	}
	return f >= min
}

// boolBit renders a boolean as the "1"/"0" EAS uses for flag elements.
func boolBit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}
