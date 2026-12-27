package activesync

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/easpolicy"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

// provisionToken maps each EASProvisionDoc policy field to its WBXML token. Every
// easpolicy.Field name must appear here; TestProvisionTokenCoverage guards that.
var provisionToken = map[string]wbxml.Tag{
	"DevicePasswordEnabled":                       wbxml.PVDevicePasswordEnabled,
	"AlphanumericDevicePasswordRequired":          wbxml.PVAlphanumericDevicePasswordRequired,
	"RequireStorageCardEncryption":                wbxml.PVRequireStorageCardEncryption,
	"PasswordRecoveryEnabled":                     wbxml.PVPasswordRecoveryEnabled,
	"AttachmentsEnabled":                          wbxml.PVAttachmentsEnabled,
	"MinDevicePasswordLength":                     wbxml.PVMinDevicePasswordLength,
	"MaxInactivityTimeDeviceLock":                 wbxml.PVMaxInactivityTimeDeviceLock,
	"MaxDevicePasswordFailedAttempts":             wbxml.PVMaxDevicePasswordFailedAttempts,
	"MaxAttachmentSize":                           wbxml.PVMaxAttachmentSize,
	"AllowSimpleDevicePassword":                   wbxml.PVAllowSimpleDevicePassword,
	"DevicePasswordExpiration":                    wbxml.PVDevicePasswordExpiration,
	"DevicePasswordHistory":                       wbxml.PVDevicePasswordHistory,
	"AllowStorageCard":                            wbxml.PVAllowStorageCard,
	"AllowCamera":                                 wbxml.PVAllowCamera,
	"RequireDeviceEncryption":                     wbxml.PVRequireDeviceEncryption,
	"AllowUnsignedApplications":                   wbxml.PVAllowUnsignedApplications,
	"AllowUnsignedInstallationPackages":           wbxml.PVAllowUnsignedInstallationPackages,
	"MinDevicePasswordComplexCharacters":          wbxml.PVMinDevicePasswordComplexCharacters,
	"AllowWiFi":                                   wbxml.PVAllowWiFi,
	"AllowTextMessaging":                          wbxml.PVAllowTextMessaging,
	"AllowPOPIMAPEmail":                           wbxml.PVAllowPOPIMAPEmail,
	"AllowBluetooth":                              wbxml.PVAllowBluetooth,
	"AllowIrDA":                                   wbxml.PVAllowIrDA,
	"RequireManualSyncWhenRoaming":                wbxml.PVRequireManualSyncWhenRoaming,
	"AllowDesktopSync":                            wbxml.PVAllowDesktopSync,
	"MaxCalendarAgeFilter":                        wbxml.PVMaxCalendarAgeFilter,
	"AllowHTMLEmail":                              wbxml.PVAllowHTMLEmail,
	"MaxEmailAgeFilter":                           wbxml.PVMaxEmailAgeFilter,
	"MaxEmailBodyTruncationSize":                  wbxml.PVMaxEmailBodyTruncationSize,
	"MaxEmailHTMLBodyTruncationSize":              wbxml.PVMaxEmailHTMLBodyTruncationSize,
	"RequireSignedSMIMEMessages":                  wbxml.PVRequireSignedSMIMEMessages,
	"RequireEncryptedSMIMEMessages":               wbxml.PVRequireEncryptedSMIMEMessages,
	"RequireSignedSMIMEAlgorithm":                 wbxml.PVRequireSignedSMIMEAlgorithm,
	"RequireEncryptionSMIMEAlgorithm":             wbxml.PVRequireEncryptionSMIMEAlgorithm,
	"AllowSMIMEEncryptionAlgorithmNegotiation":    wbxml.PVAllowSMIMEEncryptionAlgorithmNegotiation,
	"AllowSMIMESoftCerts":                         wbxml.PVAllowSMIMESoftCerts,
	"AllowBrowser":                                wbxml.PVAllowBrowser,
	"AllowConsumerEmail":                          wbxml.PVAllowConsumerEmail,
	"AllowRemoteDesktop":                          wbxml.PVAllowRemoteDesktop,
	"AllowInternetSharing":                        wbxml.PVAllowInternetSharing,
	easpolicy.FieldUnapprovedInROMApplicationList: wbxml.PVUnapprovedInROMApplicationList,
	easpolicy.FieldApprovedApplicationList:        wbxml.PVApprovedApplicationList,
}

// defaultSyncPolicyProvider is the optional directory capability the Provision handler
// uses to read the server-wide default device policy; the concrete SQLDirectory
// satisfies it. The accounts interface stays minimal, only this handler needs it.
type defaultSyncPolicyProvider interface {
	GetDefaultSyncPolicy() (easpolicy.Policy, error)
}

// domainSyncPolicyProvider is the optional directory capability for a domain's
// device-policy override, the middle inheritance layer between the server default
// and the per-user override. The concrete SQLDirectory satisfies it.
type domainSyncPolicyProvider interface {
	GetDomainSyncPolicy(domain string) (easpolicy.Policy, error)
}

// devicePolicy resolves the policy a device must be served by merging three layers
// in order of increasing specificity: the server-wide default, the user's domain
// override, and the mailbox's per-user override. A missing layer contributes
// nothing, so an unconfigured server serves no policy. Errors are swallowed to a
// less-restrictive policy rather than failing provisioning, which would lock the
// device out of mail entirely.
//
// Swallowed, but recorded. A layer that fails to read contributes nothing, and a
// policy that merges to nothing has the baseline key, which is exactly the value
// the enforcement check treats as "this device needs no policy". So a directory
// outage does not just lose a setting, it stops challenging devices to
// re-provision, and without this log the operator has no way to know it happened.
func (s *Server) devicePolicy(sess *session) easpolicy.Policy {
	var def, dom easpolicy.Policy
	if p, ok := s.accounts.(defaultSyncPolicyProvider); ok {
		var err error
		if def, err = p.GetDefaultSyncPolicy(); err != nil {
			s.logPolicyReadFail("default", sess, err)
		}
	}
	if p, ok := s.accounts.(domainSyncPolicyProvider); ok {
		if at := strings.LastIndexByte(sess.user, '@'); at >= 0 {
			var err error
			if dom, err = p.GetDomainSyncPolicy(sess.user[at+1:]); err != nil {
				s.logPolicyReadFail("domain", sess, err)
			}
		}
	}
	var override easpolicy.Policy
	if sess.mailbox != "" {
		st, err := objectstore.OpenExisting(sess.mailbox)
		if err != nil {
			s.logPolicyReadFail("mailbox", sess, err)
		} else {
			if override, err = st.GetSyncPolicy(); err != nil {
				s.logPolicyReadFail("mailbox", sess, err)
			}
			s.closeStore(sess.user, st)
		}
	}
	return easpolicy.Merge(easpolicy.Merge(def, dom), override)
}

// logPolicyReadFail records a device-policy layer that could not be read, so a
// weakened enforcement window is visible in the log store rather than only in its
// consequences.
func (s *Server) logPolicyReadFail(layer string, sess *session, err error) {
	s.Logger.Emit(logging.Event{
		Level:      logging.LevelWarn,
		Subsystem:  logging.ActiveSync,
		Name:       "policy.read.fail",
		User:       sess.user,
		RemoteAddr: sess.tel.IP,
		Fields:     logging.Fields{"layer": layer, "device": sess.req.deviceID, "error": err.Error()},
	})
}

// handleProvision answers the two-phase EAS provisioning handshake ([MS-ASPROV]).
// Phase one (the request carries no policy key, or key 0) returns a temporary
// policy key plus the policy document; phase two (the device acknowledges with
// that temporary key) returns the final key, the policy's generation token
// (easpolicy.Key). The final key changes when the resolved policy changes, which
// is how a later command carrying a stale key is detected and forced to
// re-provision. When a remote wipe is outstanding the response also carries the
// wipe directive, and the device's acknowledgement in the request advances the
// wipe to completed.
func (s *Server) handleProvision(w http.ResponseWriter, r *http.Request, sess *session) {
	root, err := readWBXML(r)
	if err != nil {
		s.failRequest(w, r, "wbxml.parse.fail", err, http.StatusBadRequest, "invalid WBXML")
		return
	}
	s.persistProvisionDeviceInfo(sess, root)
	wipe := s.provisionWipe(sess, requestWipeAck(root))
	if t := requestPolicyType(root); t != "" && t != provisionPolicyType {
		writeWBXML(w, provisionRefused(policyStatusUnknownType, wipe))
		return
	}
	merged := s.devicePolicy(sess)
	final := easpolicy.Key(merged)
	if code := complianceRefusal(root, final); code != 0 {
		s.persistComplianceRefusal(sess, code)
		writeWBXML(w, appendWipe(wbxml.Elem(wbxml.PVProvision, wbxml.Str(wbxml.PVStatus, strconv.Itoa(code))), wipe))
		return
	}
	key, status, err := s.provisionKey(sess, root, final)
	if err != nil {
		s.failRequest(w, r, "provision.key.fail", err, http.StatusServiceUnavailable, "device state unavailable")
		return
	}
	if status != 0 {
		writeWBXML(w, provisionRefused(status, wipe))
		return
	}
	var policy easpolicy.Policy
	if phaseOne(root) {
		policy = merged // the document rides only on phase one
	}
	resp := provisionResponse(key, phaseOne(root), wipe, policy)
	if hasDeviceInfoSet(root) {
		resp.Children = append(resp.Children, wbxml.Elem(wbxml.STDeviceInformation, wbxml.Str(wbxml.STStatus, "1")))
	}
	writeWBXML(w, resp)
}

func hasDeviceInfoSet(root *wbxml.Node) bool {
	di := root.Child(wbxml.STDeviceInformation)
	return di != nil && di.Child(wbxml.STSet) != nil
}

func (s *Server) persistProvisionDeviceInfo(sess *session, root *wbxml.Node) {
	if !hasDeviceInfoSet(root) || sess.req.deviceID == "" || sess.mailbox == "" {
		return
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		return
	}
	defer s.closeStore(sess.user, st)
	info := parseDeviceInformation(root.Child(wbxml.STDeviceInformation).Child(wbxml.STSet))
	if err := recordDeviceInformation(st, sess.req.deviceID, info); err != nil {
		s.recordSwallowed(sess, "provision.deviceinfo.fail", err)
	}
}

func (s *Server) persistComplianceRefusal(sess *session, code int) {
	if sess.req.deviceID == "" || sess.mailbox == "" {
		return
	}
	status := PolicyComplianceNotCompliant
	if code == provisionStatusExternallyManaged {
		status = PolicyComplianceExternallyManaged
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		return
	}
	defer s.closeStore(sess.user, st)
	if err := recordDevicePolicyStatus(st, sess.req.deviceID, status, time.Now().Unix()); err != nil {
		s.recordSwallowed(sess, "provision.compliance.fail", err)
	}
}

// The Provision Status values a device that cannot comply with the policy is
// refused with ([MS-ASPROV] Provision command errors): 139 when it applied the
// policy only in part, 145 when it is externally managed.
const (
	provisionStatusNotCompliant      = 139
	provisionStatusExternallyManaged = 145
)

// complianceRefusal returns the Provision Status an acknowledgement is refused
// with when the device did not report the policy applied in full, or 0. Only a
// device that applied it (Status 1) earns the final key: one that applied part or
// none of it, or reports nothing, is 139, and an externally managed one is 145.
// A mailbox with no policy, phase one and a request with no Policies element have
// nothing to comply with.
func complianceRefusal(root *wbxml.Node, final string) int {
	policies := root.Child(wbxml.PVPolicies)
	if final == "1" || policies == nil || policies.Child(wbxml.PVPolicy) == nil || phaseOne(root) {
		return 0
	}
	switch policies.Child(wbxml.PVPolicy).ChildText(wbxml.PVStatus) {
	case "1":
		return 0
	case "4":
		return provisionStatusExternallyManaged
	}
	return provisionStatusNotCompliant
}

// phaseOne reports whether a Provision request asks for the policy (no policy
// key, or the not-provisioned key 0) rather than acknowledging one.
func phaseOne(root *wbxml.Node) bool {
	k := requestPolicyKey(root)
	return k == "" || k == "0"
}

// provisionKey returns the policy key a Provision reply hands out, or the Policy
// Status the request is refused with. final is the current policy's key.
//
// With no policy configured final is the baseline 1 and nothing is stored, since
// no command is gated. A request with no Policies element (a bare wipe
// acknowledgement) touches no key state either: the key it is answered with earns
// nothing, because the command gate reads what the device acknowledged.
// Otherwise phase one stores and returns a fresh temporary key, and phase two
// earns final only by acknowledging that temporary key while its policy is still
// current; anything else is Status 5, so the device starts over. The key is never
// handed out unless the state behind it was written.
func (s *Server) provisionKey(sess *session, root *wbxml.Node, final string) (string, int, error) {
	if final == "1" || root.Child(wbxml.PVPolicies) == nil {
		if !phaseOne(root) && requestPolicyKey(root) != final {
			return "", policyStatusKeyMismatch, nil
		}
		return final, 0, nil
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		return "", 0, err
	}
	defer s.closeStore(sess.user, st)
	if phaseOne(root) {
		temp, err := issuePendingKey(st, sess.req.deviceID, final)
		return temp, 0, err
	}
	ok, err := acknowledgePendingKey(st, sess.req.deviceID, requestPolicyKey(root), final)
	if err != nil {
		return "", 0, err
	}
	if !ok {
		return "", policyStatusKeyMismatch, nil
	}
	return final, 0, nil
}

// The one PolicyType this server serves, and the Policy Status values a request is
// refused with ([MS-ASPROV] 2.2.2.54.1 Status (Policy)). MS-WAP-Provisioning-XML
// belongs to protocol 2.5, which this server does not offer.
const (
	provisionPolicyType     = "MS-EAS-Provisioning-WBXML"
	policyStatusUnknownType = 3
	policyStatusKeyMismatch = 5
)

// provisionRefused builds the reply to a refused Provision: the Policy carries the
// status alone, with no key and no document, and an outstanding remote wipe still
// rides along.
func provisionRefused(status, wipe int) *wbxml.Node {
	reply := wbxml.Elem(wbxml.PVProvision,
		wbxml.Str(wbxml.PVStatus, "1"),
		wbxml.Elem(wbxml.PVPolicies, wbxml.Elem(wbxml.PVPolicy,
			wbxml.Str(wbxml.PVPolicyType, provisionPolicyType),
			wbxml.Str(wbxml.PVStatus, strconv.Itoa(status)))))
	return appendWipe(reply, wipe)
}

// requestPolicyType extracts Provision > Policies > Policy > PolicyType, or "".
func requestPolicyType(root *wbxml.Node) string {
	if root == nil || root.Child(wbxml.PVPolicies) == nil || root.Child(wbxml.PVPolicies).Child(wbxml.PVPolicy) == nil {
		return ""
	}
	return root.Child(wbxml.PVPolicies).Child(wbxml.PVPolicy).ChildText(wbxml.PVPolicyType)
}

// provisionWipe advances and reports the device's outstanding remote wipe for
// this Provision exchange (wipeEmitNone/Full/Account). A store error or a
// device-less request yields wipeEmitNone, so a transient failure never wipes a
// device prematurely.
func (s *Server) provisionWipe(sess *session, acked bool) int {
	if sess.req.deviceID == "" {
		return wipeEmitNone
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.logWipeReadFail(sess, err)
		return wipeEmitNone
	}
	defer s.closeStore(sess.user, st)
	emit, err := advanceProvisionWipe(st, sess.req.deviceID, acked)
	if err != nil {
		s.logWipeReadFail(sess, err)
		return wipeEmitNone
	}
	return emit
}

// logWipeReadFail records a remote-wipe state that could not be read or advanced.
// The device is then served no wipe directive, so without this event a wipe the
// operator ordered would silently never reach it.
func (s *Server) logWipeReadFail(sess *session, err error) {
	s.Logger.Emit(logging.Event{
		Level:      logging.LevelError,
		Subsystem:  logging.ActiveSync,
		Name:       "wipe.read.fail",
		User:       sess.user,
		RemoteAddr: sess.tel.IP,
		Fields:     logging.Fields{"device": sess.req.deviceID, "error": err.Error()},
	})
}

// requestWipeAck reports whether the Provision request carries the device's
// acknowledgement of a remote wipe, a RemoteWipe or AccountOnlyRemoteWipe
// element, which the device sends once it has completed the wipe.
func requestWipeAck(root *wbxml.Node) bool {
	if root == nil {
		return false
	}
	return root.Child(wbxml.PVRemoteWipe) != nil || root.Child(wbxml.PVAccountOnlyRemoteWipe) != nil
}

// requestPolicyKey extracts Provision > Policies > Policy > PolicyKey, or "".
func requestPolicyKey(root *wbxml.Node) string {
	if root == nil {
		return ""
	}
	policies := root.Child(wbxml.PVPolicies)
	if policies == nil {
		return ""
	}
	policy := policies.Child(wbxml.PVPolicy)
	if policy == nil {
		return ""
	}
	return policy.ChildText(wbxml.PVPolicyKey)
}

// provisionResponse builds the Provision reply. When withDoc is set (phase one) it
// includes the EAS provision document carrying the resolved device policy, the fields
// set in pol, in canonical wire order; an empty policy yields the permissive
// DevicePasswordEnabled=0 document, matching the unconfigured default. When wipe is not
// wipeEmitNone it appends the corresponding empty remote-wipe element after the
// policies.
func provisionResponse(key string, withDoc bool, wipe int, pol easpolicy.Policy) *wbxml.Node {
	policy := []*wbxml.Node{
		wbxml.Str(wbxml.PVPolicyType, provisionPolicyType),
		wbxml.Str(wbxml.PVStatus, "1"),
		wbxml.Str(wbxml.PVPolicyKey, key),
	}
	if withDoc {
		var doc []*wbxml.Node
		for _, f := range easpolicy.Fields { // canonical wire order
			doc = appendPolicyDocNode(doc, f, pol)
		}
		if len(doc) == 0 {
			doc = append(doc, wbxml.Str(wbxml.PVDevicePasswordEnabled, "0"))
		}
		policy = append(policy, wbxml.Elem(wbxml.PVData,
			wbxml.Elem(wbxml.PVEASProvisionDoc, doc...)))
	}
	return appendWipe(wbxml.Elem(wbxml.PVProvision,
		wbxml.Str(wbxml.PVStatus, "1"),
		wbxml.Elem(wbxml.PVPolicies, wbxml.Elem(wbxml.PVPolicy, policy...))), wipe)
}

func appendPolicyDocNode(doc []*wbxml.Node, f easpolicy.Field, pol easpolicy.Policy) []*wbxml.Node {
	if f.Kind == easpolicy.List {
		items, ok := pol.List(f.Name)
		if !ok {
			return doc
		}
		childTag := wbxml.PVHash
		if f.Name == easpolicy.FieldUnapprovedInROMApplicationList {
			childTag = wbxml.PVApplicationName
		}
		children := make([]*wbxml.Node, 0, len(items))
		for _, item := range items {
			children = append(children, wbxml.Str(childTag, item))
		}
		return append(doc, wbxml.Elem(provisionToken[f.Name], children...))
	}
	v, ok := pol.Int(f.Name)
	if !ok {
		return doc
	}
	return append(doc, wbxml.Str(provisionToken[f.Name], strconv.Itoa(v)))
}

// appendWipe adds the empty remote-wipe element wipe names after the policies, or
// nothing for wipeEmitNone.
func appendWipe(reply *wbxml.Node, wipe int) *wbxml.Node {
	switch wipe {
	case wipeEmitFull:
		reply.Children = append(reply.Children, wbxml.Elem(wbxml.PVRemoteWipe))
	case wipeEmitAccount:
		reply.Children = append(reply.Children, wbxml.Elem(wbxml.PVAccountOnlyRemoteWipe))
	}
	return reply
}
