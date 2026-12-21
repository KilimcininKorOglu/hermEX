package ews

import (
	"context"
	"encoding/xml"
	"net/http"
	"net/url"
	"strings"

	"hermex/internal/logging"
	"hermex/internal/serve"
)

// SOAP Autodiscover ([MS-OXWSADISC]) is the discovery transport Outlook uses to
// find a mailbox's EWS endpoint. It is distinct from the Outlook-schema POX
// Autodiscover (autodiscover.xml, served above): the request and response are
// SOAP, and the messages live in their own namespace, separate from the EWS
// types/messages namespaces. The response additionally uses WS-Addressing for the
// Action header and XML-Schema-instance for the i:type / i:nil attributes the wire
// format carries on each setting.
const (
	nsAutodiscover = "http://schemas.microsoft.com/exchange/2010/Autodiscover"
	nsWSAddressing = "http://www.w3.org/2005/08/addressing"
	nsXSI          = "http://www.w3.org/2001/XMLSchema-instance"
)

// adSoapRequest decodes a SOAP Autodiscover request envelope far enough to tell a
// GetUserSettings request from the other autodiscover operations and to read the
// requested settings. Element local names are matched across namespaces (Go's xml
// matches on input regardless of prefix), so the a: autodiscover prefix the client
// uses need not be reproduced.
type adSoapRequest struct {
	XMLName xml.Name `xml:"Envelope"`
	Body    struct {
		UserReq   *adUserSettingsRequest   `xml:"GetUserSettingsRequestMessage"`
		DomainReq *adDomainSettingsRequest `xml:"GetDomainSettingsRequestMessage"`
	} `xml:"Body"`
}

// adUserSettingsRequest is the GetUserSettingsRequestMessage body: the mailboxes to
// describe and the per-mailbox settings the client wants returned.
type adUserSettingsRequest struct {
	Request struct {
		Users struct {
			User []struct {
				Mailbox string `xml:"Mailbox"`
			} `xml:"User"`
		} `xml:"Users"`
		RequestedSettings struct {
			Setting []string `xml:"Setting"`
		} `xml:"RequestedSettings"`
	} `xml:"Request"`
}

// adDomainSettingsRequest is the GetDomainSettingsRequestMessage body: the domains
// to describe and the per-domain settings the client wants returned.
type adDomainSettingsRequest struct {
	Request struct {
		Domains struct {
			Domain []string `xml:"Domain"`
		} `xml:"Domains"`
		RequestedSettings struct {
			Setting []string `xml:"Setting"`
		} `xml:"RequestedSettings"`
	} `xml:"Request"`
}

// serveAutodiscoverSOAP answers the SOAP Autodiscover endpoint
// (/autodiscover/autodiscover.svc, [MS-OXWSADISC]). It authenticates, then for a
// GetUserSettings request returns the per-user settings hermEX can speak for: the
// EWS endpoint URL (host-global) and the caller's own identity. As with POX
// Autodiscover the authenticated identity is authoritative for the echoed address;
// the request body's Mailbox is not trusted, so the response never reveals another
// user's settings.
func (s *Server) serveAutodiscoverSOAP(w http.ResponseWriter, r *http.Request) {
	user, _, ok := s.basicAuth(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := serve.ReadBody(r.Body, maxAutodiscoverBody)
	if err != nil {
		s.Logger.Emit(logging.Event{
			Level:      logging.LevelWarn,
			Subsystem:  logging.EWS,
			Name:       "autodiscover.read.fail",
			RemoteAddr: serve.ClientAddr(r),
			Err:        err.Error(),
		})
		http.Error(w, "cannot read request body", http.StatusBadRequest)
		return
	}
	var req adSoapRequest
	if err := xml.Unmarshal(body, &req); err != nil {
		http.Error(w, "could not parse Autodiscover request", http.StatusBadRequest)
		return
	}

	host := s.hostname
	if host == "" {
		// The configured hostname is authoritative; fall back to the request Host
		// only when it is a valid public FQDN, since that header is client-supplied
		// and must not steer a client at an attacker-chosen address. The POX and
		// ActiveSync Autodiscover surfaces gate the same fallback the same way.
		if serve.ValidPublicHost(r.Host) {
			host = r.Host
		} else {
			http.Error(w, "autodiscover unavailable: server hostname not configured", http.StatusServiceUnavailable)
			return
		}
	}
	switch {
	case req.Body.UserReq != nil:
		s.writeUserSettings(r.Context(), w, host, user, req.Body.UserReq)
	case req.Body.DomainReq != nil:
		s.writeDomainSettings(w, host, req.Body.DomainReq)
	default:
		http.Error(w, "unsupported Autodiscover request", http.StatusBadRequest)
	}
}

// writeUserSettings emits the GetUserSettingsResponseMessage. One UserResponse is
// returned per requested User (one when the request named none); authorized
// delegate or shared mailbox targets return their own identity and MailboxId URLs
// without chaining AlternateMailboxes.
func (s *Server) writeUserSettings(ctx context.Context, w http.ResponseWriter, host, user string, req *adUserSettingsRequest) {
	oabURL := s.oabURLForUser(ctx, host, user)
	requested := make([]string, 0, len(req.Request.Users.User))
	for i := range req.Request.Users.User {
		requested = append(requested, req.Request.Users.User[i].Mailbox)
	}
	if len(requested) == 0 {
		requested = []string{""}
	}
	parts := []string{adResponseOpen("GetUserSettingsResponseMessage", "GetUserSettingsResponse"), "<UserResponses>"}
	for _, rawMB := range requested {
		target, displayName, isSecondary := s.resolveAutodiscoverTarget(ctx, user, rawMB)
		parts = append(parts, s.formatUserResponseXML(ctx, host, user, target, displayName, oabURL, isSecondary, req.Request.RequestedSettings.Setting))
	}
	parts = append(parts, "</UserResponses>", adResponseClose("GetUserSettingsResponseMessage"))
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	writeReply(w, []byte(strings.Join(parts, "")), s.Logger)
}

func (s *Server) formatUserResponseXML(ctx context.Context, host, user, target, displayName, oabURL string, isSecondary bool, settings []string) string {
	parts := make([]string, 0, len(settings)+2)
	parts = append(parts, `<UserResponse><ErrorCode>NoError</ErrorCode><ErrorMessage>No error.</ErrorMessage><RedirectTarget i:nil="true"/><UserSettingErrors/><UserSettings>`)
	for _, name := range settings {
		if name == "AlternateMailboxes" {
			if !isSecondary {
				if elem, ok := s.formatAlternateMailboxSetting(ctx, host, user); ok {
					parts = append(parts, elem)
				}
			}
			continue
		}
		if v, ok := userSettingValue(name, host, target, displayName, oabURL); ok {
			parts = append(parts, formatADSetting("UserSetting", "StringSetting", name, v))
		}
	}
	parts = append(parts, `</UserSettings></UserResponse>`)
	return strings.Join(parts, "")
}

// writeDomainSettings emits the GetDomainSettingsResponseMessage. One DomainResponse
// is returned per requested Domain (one when the request named none); each carries
// the requested domain settings hermEX can answer, omitting any it has no value for.
// Domain settings carry the DomainStringSetting type, distinct from the user form.
func (s *Server) writeDomainSettings(w http.ResponseWriter, host string, req *adDomainSettingsRequest) {
	ewsURL := "https://" + host + "/EWS/Exchange.asmx"
	n := len(req.Request.Domains.Domain)
	if n == 0 {
		n = 1
	}
	parts := []string{adResponseOpen("GetDomainSettingsResponseMessage", "GetDomainSettingsResponse"), "<DomainResponses>"}
	for i := 0; i < n; i++ {
		parts = append(parts, "<DomainResponse>"+
			"<ErrorCode>NoError</ErrorCode>"+
			"<ErrorMessage>No error.</ErrorMessage>"+
			"<DomainSettingErrors/>"+
			"<DomainSettings>")
		for _, name := range req.Request.RequestedSettings.Setting {
			if v, ok := domainSettingValue(name, ewsURL); ok {
				parts = append(parts, formatADSetting("DomainSetting", "DomainStringSetting", name, v))
			}
		}
		parts = append(parts, "</DomainSettings></DomainResponse>")
	}
	parts = append(parts, "</DomainResponses>", adResponseClose("GetDomainSettingsResponseMessage"))
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	writeReply(w, []byte(strings.Join(parts, "")), s.Logger)
}

// userSettingValue maps a requested setting name to the value hermEX serves for it,
// or ok=false when hermEX has no value (the setting is then omitted from the
// response). The EWS and web frontend URLs are host-global; identity settings reflect
// the validated target (the caller or an authorized delegate/shared mailbox).
func userSettingValue(name, host, target, displayName, oabURL string) (string, bool) {
	if v, ok := mapiHTTPUserSetting(name, host, target); ok {
		return v, true
	}
	switch name {
	case "ExternalEwsUrl", "InternalEwsUrl":
		return "https://" + host + "/EWS/Exchange.asmx", true
	case "ExternalEcpUrl", "InternalEcpUrl":
		return "https://" + host + "/", true
	case "ExternalOABUrl", "InternalOABUrl":
		if oabURL != "" {
			return oabURL, true
		}
	case "AutoDiscoverSMTPAddress":
		return target, true
	case "UserDisplayName":
		return displayName, true
	case "EwsSupportedSchemas":
		return "Exchange2007, Exchange2007_SP1, Exchange2010, Exchange2010_SP1, Exchange2010_SP2", true
	}
	return "", false
}

func mapiHTTPUserSetting(name, host, target string) (string, bool) {
	switch name {
	case "MapiHttpEnabled":
		return "true", true
	case "ExternalMapiHttpMailStoreUrl", "InternalMapiHttpMailStoreUrl":
		return "https://" + host + "/mapi/emsmdb/?MailboxId=" + url.QueryEscape(target), true
	case "ExternalMapiHttpAddressBookUrl", "InternalMapiHttpAddressBookUrl":
		return "https://" + host + "/mapi/nspi/?MailboxId=" + url.QueryEscape(target), true
	}
	return "", false
}

// adResponseOpen builds the SOAP Autodiscover response prologue up to (and
// including) the outer Response element's NoError status: the s:Envelope, the
// WS-Addressing Action header, the default-namespaced message element, and the
// Response element declaring the i: (XML-Schema-instance) prefix the settings use.
func adResponseOpen(msgElem, action string) string {
	return xml.Header +
		`<s:Envelope xmlns:s="` + nsSOAP + `" xmlns:a="` + nsWSAddressing + `">` +
		`<s:Header><a:Action s:mustUnderstand="1">` + nsAutodiscover + `/Autodiscover/` + action + `</a:Action></s:Header>` +
		`<s:Body><` + msgElem + ` xmlns="` + nsAutodiscover + `">` +
		`<Response xmlns:i="` + nsXSI + `">` +
		`<ErrorCode>NoError</ErrorCode><ErrorMessage/>`
}

// adResponseClose closes the Response, message, body, and envelope opened by
// adResponseOpen.
func adResponseClose(msgElem string) string {
	return `</Response></` + msgElem + `></s:Body></s:Envelope>`
}

// domainSettingValue maps a requested domain setting name to the value hermEX
// serves for it, or ok=false when hermEX has no value (the setting is then omitted).
// The EWS URLs are host-global, so a domain query answers them the same as a user
// query does.
func domainSettingValue(name, ewsURL string) (string, bool) {
	switch name {
	case "ExternalEwsUrl", "InternalEwsUrl":
		return ewsURL, true
	}
	return "", false
}

// formatADSetting builds one setting element (UserSetting or DomainSetting) in the
// StringSetting form the wire format uses, carrying the given xsi:type (StringSetting
// for user settings, DomainStringSetting for domain settings). The name is a fixed
// vocabulary string; the value (which may carry an address or URL) is XML-escaped.
func formatADSetting(elem, xsiType, name, value string) string {
	return "<" + elem + ` i:type="` + xsiType + `"><Name>` + name + "</Name><Value>" +
		xmlEscapeString(value) + "</Value></" + elem + ">"
}
