package ews

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"hermex/internal/logging"
	"hermex/internal/serve"
)

// autodiscoverJSONPrefix is the Autodiscover v2 path: a client asks for one
// protocol's endpoint with GET /autodiscover/autodiscover.json/v1.0/<address>
// ?Protocol=<name> (or ?Email=&Protocol= on the bare path) and gets back the
// protocol name and its URL as JSON. Like Exchange, the request is not
// authenticated; the answer names only the host-global endpoint (echoing any
// syntactically valid address only in MapiHttp's MailboxId query without looking
// it up in the directory), so it says nothing about whether the address exists.
const autodiscoverJSONPrefix = "/autodiscover/autodiscover.json"

type adJSONReply struct {
	Protocol string `json:"Protocol"`
	URL      string `json:"Url"`
}

type adJSONError struct {
	ErrorCode    string `json:"ErrorCode"`
	ErrorMessage string `json:"ErrorMessage"`
}

// adJSONPaths maps a lower-case protocol name to the path of its endpoint.
var adJSONPaths = map[string]struct{ name, path string }{
	"ews":            {"EWS", "/EWS/Exchange.asmx"},
	"activesync":     {"ActiveSync", "/Microsoft-Server-ActiveSync"},
	"autodiscoverv1": {"AutodiscoverV1", "/autodiscover/autodiscover.xml"},
	"mapihttp":       {"MapiHttp", "/mapi/emsmdb/"},
}

// serveAutodiscoverJSON answers an Autodiscover v2 request.
func (s *Server) serveAutodiscoverJSON(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	proto, ok := adJSONPaths[strings.ToLower(queryParamCI(r.URL.Query(), "Protocol"))]
	if !ok {
		s.writeADJSON(w, http.StatusBadRequest, adJSONError{"InvalidProtocol", "The given protocol value is invalid or not supported."})
		return
	}
	host := s.resolvePublicHost(w, r)
	if host == "" {
		return
	}
	targetURL := "https://" + host + proto.path
	if proto.name == "MapiHttp" {
		if email, hasEmail := extractADJSONEmail(r); hasEmail {
			targetURL += "?MailboxId=" + url.QueryEscape(email)
		}
	}
	s.writeADJSON(w, http.StatusOK, adJSONReply{Protocol: proto.name, URL: targetURL})
}

func (s *Server) resolvePublicHost(w http.ResponseWriter, r *http.Request) string {
	if s.hostname != "" {
		return s.hostname
	}
	if serve.ValidPublicHost(r.Host) {
		return r.Host
	}
	http.Error(w, "autodiscover unavailable: server hostname not configured", http.StatusServiceUnavailable)
	return ""
}

func queryParamCI(q url.Values, name string) string {
	if v := q.Get(name); v != "" {
		return v
	}
	for k, vals := range q {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func extractADJSONEmail(r *http.Request) (string, bool) {
	lower := strings.ToLower(r.URL.Path)
	v1Prefix := autodiscoverJSONPrefix + "/v1.0/"
	raw := ""
	if strings.HasPrefix(lower, v1Prefix) {
		raw = r.URL.Path[len(v1Prefix):]
		if cut := strings.IndexByte(raw, '/'); cut >= 0 {
			raw = raw[:cut]
		}
	}
	if raw == "" {
		raw = queryParamCI(r.URL.Query(), "Email")
	}
	return validADEmailSyntax(raw)
}

func validADEmailSyntax(raw string) (string, bool) {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n/\\?#&") {
		return "", false
	}
	at := strings.IndexByte(raw, '@')
	if at <= 0 || at != strings.LastIndexByte(raw, '@') {
		return "", false
	}
	domain := raw[at+1:]
	if len(domain) < 3 || !strings.ContainsRune(domain, '.') {
		return "", false
	}
	return raw, true
}

func (s *Server) writeADJSON(w http.ResponseWriter, status int, v any) {
	out, err := json.Marshal(v)
	if err != nil {
		s.Logger.Emit(logging.Event{
			Level: logging.LevelError, Subsystem: logging.EWS, Name: "autodiscover_json.marshal.fail", Err: err.Error(),
		})
		http.Error(w, "an internal error occurred", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	writeReply(w, append(out, '\n'), s.Logger)
}
