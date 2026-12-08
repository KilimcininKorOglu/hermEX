package ews

import (
	"bytes"
	"encoding/xml"
	"net/http"
	"sync/atomic"

	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/serve"
)

// DefaultMaxRequestBody caps a SOAP request body; it is the fallback when no operator
// limit has been set.
const DefaultMaxRequestBody = 8 << 20

// reqBodyLimit holds the operator-set SOAP request-body cap (bytes; 0 = use the
// default), set by SetMaxRequestBody and read live by readEnvelope, so the EWS daemon's
// poll can apply an edit without a restart. The EWS service is a per-process singleton,
// so a package-level value is the right scope (mirrors objectstore's default logger).
var reqBodyLimit atomic.Int64

// SetMaxRequestBody sets the maximum accepted SOAP request body in bytes (0 restores
// the built-in default). It is safe to call concurrently with request handling, so an
// operator's edit applies without a restart.
func SetMaxRequestBody(n int64) {
	if n < 0 {
		n = 0
	}
	reqBodyLimit.Store(n)
}

// DefaultFreeBusyTargets caps how many mailboxes one availability request may fan
// out to when no operator limit is set. Each target costs a store open and a full
// calendar scan, and the request body admits tens of thousands of list entries, so
// the count needs its own bound; the byte cap does not provide one.
const DefaultFreeBusyTargets = 100

// freeBusyTargetLimit holds the operator-set availability target cap (0 = use the
// default), set by SetMaxFreeBusyTargets and read live per request.
var freeBusyTargetLimit atomic.Int64

// SetMaxFreeBusyTargets sets how many mailboxes one availability request may fan out
// to (0 restores the built-in default). It is safe to call concurrently with request
// handling, so an operator's edit applies without a restart.
func SetMaxFreeBusyTargets(n int64) {
	if n < 0 {
		n = 0
	}
	freeBusyTargetLimit.Store(n)
}

// maxFreeBusyTargets returns the cap in force.
func maxFreeBusyTargets() int {
	if n := freeBusyTargetLimit.Load(); n > 0 {
		return int(n)
	}
	return DefaultFreeBusyTargets
}

// DefaultSubscriptionTimeoutMin is how long a notification subscription may stay
// UNUSED before the server drops it, in minutes, when no operator value is set.
//
// [MS-OXWSNTIF] lets a PULL subscription carry its own Timeout, so this is the
// fallback for a request that names none and the whole policy for a STREAMING
// subscription, whose request has no Timeout element at all. A client gap longer
// than this loses the subscription, and the client cannot tell without
// subscribing again, so an operator whose clients sleep or roam raises it.
const DefaultSubscriptionTimeoutMin = 30

// subTimeoutLimit holds the operator-set subscription idle timeout in minutes
// (0 = use the default), set by SetSubscriptionTimeout and read when a
// subscription is registered, so the EWS daemon's poll applies an edit without a
// restart. The value is read at registration and then rides in the
// SubscriptionId, so an edit governs NEW subscriptions and leaves existing ones
// on the timeout they were created with.
var subTimeoutLimit atomic.Int64

// SetSubscriptionTimeout sets the notification-subscription idle timeout in
// minutes (0 restores the built-in default). It is safe to call concurrently with
// request handling, so an operator's edit applies without a restart.
func SetSubscriptionTimeout(minutes int64) {
	if minutes < 0 {
		minutes = 0
	}
	subTimeoutLimit.Store(minutes)
}

// subscriptionTimeoutMin returns the idle timeout in force, in minutes. It is
// clamped to the [MS-OXWSNTIF] 2.2.4.24 ceiling, because the value also rides in
// the SubscriptionId as a 32-bit field and an operator typo must not create a
// subscription the server would keep for longer than the spec allows.
func subscriptionTimeoutMin() int {
	n := subTimeoutLimit.Load()
	if n <= 0 {
		return DefaultSubscriptionTimeoutMin
	}
	return min(int(n), maxSubscriptionTimeoutMin)
}

// EWS XML namespaces (MS-OXWS). Clients are namespace-aware (they match on the
// URI, not the prefix), so responses declare these as the relevant element's
// namespace and the exact prefix string does not matter.
const (
	nsSOAP     = "http://schemas.xmlsoap.org/soap/envelope/"
	nsTypes    = "http://schemas.microsoft.com/exchange/services/2006/types"
	nsMessages = "http://schemas.microsoft.com/exchange/services/2006/messages"
)

// serverVersion is the single EWS schema version v1 advertises in every response
// header's ServerVersionInfo. Exchange2010_SP2 (14.2) is EWS-complete and needs
// no MAPI/ROP, so it is the honest floor for a mail-only EWS server.
const serverVersion = "Exchange2010_SP2"

// soapEnvelope decodes just enough of a request envelope: the SOAP header (for an
// optional ExchangeImpersonation directive) and the raw operation element from the
// body. The operation is left as innerxml so each handler unmarshals its own
// request type.
type soapEnvelope struct {
	XMLName xml.Name   `xml:"http://schemas.xmlsoap.org/soap/envelope/ Envelope"`
	Header  soapHeader `xml:"http://schemas.xmlsoap.org/soap/envelope/ Header"`
	Body    struct {
		Inner []byte `xml:",innerxml"`
	} `xml:"http://schemas.xmlsoap.org/soap/envelope/ Body"`
}

// soapHeader holds the request SOAP header fields hermEX reads. Only
// ExchangeImpersonation is consulted; its ConnectingSID names the user to
// impersonate. The inner element tags are matched by local name (Go's xml matches
// across namespaces on input), so the types-namespace prefix the client uses does
// not have to be reproduced here.
type managementRoleHeader struct {
	UserRoles        []string `xml:"UserRoles>Role"`
	ApplicationRoles []string `xml:"ApplicationRoles>Role"`
}

type soapHeader struct {
	Impersonation *struct {
		ConnectingSID connectingSID `xml:"ConnectingSID"`
	} `xml:"ExchangeImpersonation"`
	ManagementRole *managementRoleHeader `xml:"ManagementRole"`
}

// connectingSID is the ConnectingSID choice ([MS-OXWSCDATA] 2.2.4.14): the
// account to impersonate, named by exactly one of these forms. hermEX resolves
// the address forms against the directory; a bare SID has no directory to resolve
// against and is reported unsupported.
type connectingSID struct {
	PrincipalName      string `xml:"PrincipalName"`
	PrimarySmtpAddress string `xml:"PrimarySmtpAddress"`
	SmtpAddress        string `xml:"SmtpAddress"`
	SID                string `xml:"SID"`
}

// target reduces a ConnectingSID to the address to impersonate, or flags a
// SID-only header as unsupported. It returns nil when no usable identity is
// present (an empty ConnectingSID is treated as no impersonation).
func (h soapHeader) target() *impersonationTarget {
	if h.Impersonation == nil {
		return nil
	}
	c := h.Impersonation.ConnectingSID
	switch {
	case c.PrimarySmtpAddress != "":
		return &impersonationTarget{addr: c.PrimarySmtpAddress}
	case c.SmtpAddress != "":
		return &impersonationTarget{addr: c.SmtpAddress}
	case c.PrincipalName != "":
		return &impersonationTarget{addr: c.PrincipalName}
	case c.SID != "":
		return &impersonationTarget{isSID: true}
	default:
		return nil
	}
}

// readEnvelope reads and parses the SOAP request, returning the operation name
// (the local name of the first child of soap:Body), the operation element's raw
// XML for the handler to unmarshal, and the ExchangeImpersonation target (nil when
// the header is absent).
func readEnvelope(r *http.Request) (op string, inner []byte, imp *impersonationTarget, err error) {
	op, inner, imp, _, err = readEnvelopeWithRole(r)
	return op, inner, imp, err
}

func readEnvelopeWithRole(r *http.Request) (op string, inner []byte, imp *impersonationTarget, role *managementRoleHeader, err error) {
	limit := int64(DefaultMaxRequestBody)
	if v := reqBodyLimit.Load(); v > 0 {
		limit = v
	}
	body, err := serve.ReadBody(r.Body, limit)
	if err != nil {
		return "", nil, nil, nil, err
	}
	var env soapEnvelope
	if err := xml.Unmarshal(body, &env); err != nil {
		return "", nil, nil, nil, err
	}
	return firstElementName(env.Body.Inner), env.Body.Inner, env.Header.target(), env.Header.ManagementRole, nil
}

// firstElementName returns the local name of the first XML element in a fragment,
// or "" if there is none.
func firstElementName(fragment []byte) string {
	dec := xml.NewDecoder(bytes.NewReader(fragment))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		if se, ok := tok.(xml.StartElement); ok {
			return se.Name.Local
		}
	}
}

// soapEnvelopeOpen / soapEnvelopeClose wrap an operation response. The header
// carries ServerVersionInfo (clients reject a response without it); the
// soap/types/messages namespaces are declared once on the envelope so response
// bodies need no per-element namespace boilerplate.
const soapEnvelopeOpen = xml.Header +
	`<soap:Envelope xmlns:soap="` + nsSOAP + `"` +
	` xmlns:t="` + nsTypes + `"` +
	` xmlns:m="` + nsMessages + `">` +
	`<soap:Header><t:ServerVersionInfo MajorVersion="14" MinorVersion="2"` +
	` MajorBuildNumber="390" MinorBuildNumber="3" Version="` + serverVersion + `"/></soap:Header>` +
	`<soap:Body>`

const soapEnvelopeClose = `</soap:Body></soap:Envelope>`

// closeStore closes a mailbox store and records a failed close. The request's
// outcome is already decided, so the failure is recorded rather than returned.
func closeStore(st *objectstore.Store) {
	if err := st.Close(); err != nil {
		st.LogSwallowedError("ews.close", err)
	}
}

// writeReply writes a complete HTTP response body after headers have been sent,
// recording any write failure to l.
func writeReply(w http.ResponseWriter, body []byte, l *logging.Logger) {
	// #nosec G705 -- body is an internally generated SOAP/XML response payload
	if _, err := w.Write(body); err != nil {
		l.Emit(logging.Event{
			Level:     logging.LevelWarn,
			Subsystem: logging.EWS,
			Name:      "response.write.fail",
			Err:       err.Error(),
		})
	}
}

// writeSOAP wraps a marshalled operation response in the SOAP envelope and writes
// it with the EWS content type.
func writeSOAP(w http.ResponseWriter, innerXML []byte) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	body := make([]byte, 0, len(soapEnvelopeOpen)+len(innerXML)+len(soapEnvelopeClose))
	body = append(body, soapEnvelopeOpen...)
	body = append(body, innerXML...)
	body = append(body, soapEnvelopeClose...)
	writeReply(w, body, nil)
}

// writeResponse marshals an operation response struct and wraps it in the SOAP
// envelope. On a marshal error it falls back to a SOAP Fault.
func writeResponse(w http.ResponseWriter, v any) {
	out, err := xml.Marshal(v)
	if err != nil {
		// v is a server-built response struct, so a marshal failure is an internal
		// bug, not client data; return a generic fault rather than the raw error.
		writeSOAPFault(w, "ErrorInternalServerError", "an internal error occurred")
		return
	}
	writeSOAP(w, out)
}

// soapFault logs the full internal error server-side and returns a SOAP Fault
// carrying only the generic faultstring and response code, so raw Go error
// strings (file paths, store and library internals) never reach the client. The
// per-request "operation" event dispatch emits already carries the user and
// RemoteAddr, so this records the failing error text alone. faultstring is the
// sanitized text the client sees; err is the detail kept server-side.
func (s *Server) soapFault(w http.ResponseWriter, code, faultstring string, err error) {
	s.Logger.Emit(logging.Event{
		Level:     logging.LevelError,
		Subsystem: logging.EWS,
		Name:      "operation.fail",
		Fields:    logging.Fields{"code": code},
		Err:       err.Error(),
	})
	writeSOAPFault(w, code, faultstring)
}

// writeSOAPFault writes an envelope-level SOAP 1.1 Fault carrying an EWS
// response code in the detail. Used for malformed envelopes and unsupported
// operations (the request never reaches a per-operation response message).
func writeSOAPFault(w http.ResponseWriter, code, faultstring string) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	body := xml.Header + `<soap:Envelope xmlns:soap="` + nsSOAP + `">` +
		`<soap:Body><soap:Fault>` +
		`<faultcode>soap:Client</faultcode>` +
		`<faultstring xml:lang="en-US">` + xmlEscapeString(faultstring) + `</faultstring>` +
		`<detail><m:ResponseCode xmlns:m="` + nsMessages + `">` + code + `</m:ResponseCode></detail>` +
		`</soap:Fault></soap:Body></soap:Envelope>`
	writeReply(w, []byte(body), nil)
}

// xmlEscapeString returns s with XML special characters escaped.
func xmlEscapeString(s string) string {
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return ""
	}
	return buf.String()
}
