package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/easpolicy"
)

// policyFieldView is one policy field rendered for the editor: its name, kind
// flags (Bool, List), current value, and explicit mode/lines for app lists.
type policyFieldView struct {
	Name  string
	Bool  bool
	List  bool
	Value string
	Mode  string
	Lines string
}

// policyView projects a policy onto the canonical ordered field list, marking each
// field's current value or blank when it is unset (inherited).
func policyView(p easpolicy.Policy) []policyFieldView {
	out := make([]policyFieldView, 0, len(easpolicy.Fields))
	for _, f := range easpolicy.Fields {
		if f.Kind == easpolicy.List {
			mode, lines := "", ""
			if items, ok := p.List(f.Name); ok {
				mode = "set"
				lines = strings.Join(items, "\n")
			}
			out = append(out, policyFieldView{Name: f.Name, List: true, Mode: mode, Lines: lines})
			continue
		}
		v := ""
		if val, ok := p.Int(f.Name); ok {
			v = strconv.Itoa(val)
		}
		out = append(out, policyFieldView{Name: f.Name, Bool: f.Kind == easpolicy.Bool, Value: v})
	}
	return out
}

// policyFromForm reads a submitted policy editor: a field left blank is omitted (it
// inherits the layer below), a field with a value is enforced. An unparseable, invalid
// mode, or out-of-range value is reported rather than silently dropped.
func policyFromForm(r *http.Request) (easpolicy.Policy, error) {
	p := easpolicy.Policy{}
	for _, f := range easpolicy.Fields {
		if err := readPolicyFormField(p, r, f); err != nil {
			return nil, err
		}
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

func readPolicyFormField(p easpolicy.Policy, r *http.Request, f easpolicy.Field) error {
	if f.Kind == easpolicy.List {
		mode := strings.TrimSpace(r.PostFormValue(f.Name + "_mode"))
		items := parsePolicyListLines(r.PostFormValue(f.Name))
		if mode != "" && mode != "set" {
			return fmt.Errorf("%s: invalid list mode %q", f.Name, mode)
		}
		if mode == "set" || len(items) > 0 {
			p.SetList(f.Name, items)
		}
		return nil
	}
	v := strings.TrimSpace(r.PostFormValue(f.Name))
	if v == "" {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("%s: %q is not a number", f.Name, v)
	}
	p.SetInt(f.Name, n)
	return nil
}

func parsePolicyListLines(raw string) []string {
	var out []string
	for line := range strings.SplitSeq(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}

// invalidPolicy is the message a policy form shows for a value policyFromForm
// refused. The error is written by policyFromForm and the policy package and names
// the offending field, with no driver or filesystem text, so the form shows it as
// the JSON API returns it. It is the operator's input at fault, not the server, so
// nothing is recorded.
func invalidPolicy(err error) string {
	return msg("fail.invalidValue", err.Error())
}

// handleGetUserSyncPolicy returns a user's per-user device-policy override (system
// administrators only); an unset field is simply absent and inherits the default.
func (s *Server) handleGetUserSyncPolicy(w http.ResponseWriter, r *http.Request) {
	maildir, ok := s.resolveMaildir(w, r)
	if !ok {
		return
	}
	p, err := s.store.GetSyncPolicy(maildir)
	if err != nil {
		s.fail(w, "could not read sync policy", err, http.StatusInternalServerError)
		return
	}
	if p == nil {
		p = easpolicy.Policy{}
	}
	writeJSON(w, p)
}

// handleSetUserSyncPolicy replaces a user's per-user device-policy override (system
// administrators only). An unknown field is refused so it cannot be stored and then
// dropped at provisioning.
func (s *Server) handleSetUserSyncPolicy(w http.ResponseWriter, r *http.Request) {
	maildir, ok := s.resolveMaildir(w, r)
	if !ok {
		return
	}
	var in easpolicy.Policy
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	// Validate's message is written by the policy package and names the offending
	// field, so it is the API's answer to "which field did I get wrong". It carries
	// no driver or filesystem text and is returned to the caller as-is.
	if err := in.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.store.SetSyncPolicy(maildir, in); err != nil {
		s.fail(w, "could not set sync policy", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleUIUserSyncPolicy saves a user's device-policy override from the detail form and
// returns the refreshed status panel.
func (s *Server) handleUIUserSyncPolicy(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	data := map[string]any{}
	switch {
	case err != nil:
		data["Error"] = s.notice(userUnread, err)
	case !ok:
		data["Error"] = "userDetail.noSuchUser"
	default:
		p, perr := policyFromForm(r)
		switch {
		case perr != nil:
			data["Error"] = invalidPolicy(perr)
		default:
			if err := s.store.SetSyncPolicy(u.Maildir, p); err != nil {
				data["Error"] = s.notice("userDetail.saveSyncPolicyFailed", err)
			} else {
				data["Saved"] = true
			}
		}
	}
	s.render(w, r, "user-status", data)
}

// handleGetDefaultSyncPolicy returns the server-wide default device policy (system
// administrators only).
func (s *Server) handleGetDefaultSyncPolicy(w http.ResponseWriter, r *http.Request) {
	p, err := s.dir.GetDefaultSyncPolicy()
	if err != nil {
		s.fail(w, "could not read default sync policy", err, http.StatusInternalServerError)
		return
	}
	if p == nil {
		p = easpolicy.Policy{}
	}
	writeJSON(w, p)
}

// handleSetDefaultSyncPolicy replaces the server-wide default device policy (system
// administrators only).
func (s *Server) handleSetDefaultSyncPolicy(w http.ResponseWriter, r *http.Request) {
	var in easpolicy.Policy
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	// Validate's message is written by the policy package and names the offending
	// field, so it is the API's answer to "which field did I get wrong". It carries
	// no driver or filesystem text and is returned to the caller as-is.
	if err := in.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetDefaultSyncPolicy(in); err != nil {
		s.fail(w, "could not set default sync policy", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleGetDomainSyncPolicy returns a domain's device-policy override. The route
// carries the domain id; the directory stores the policy by name, so the domain is
// resolved first (an unknown id is 404).
func (s *Server) handleGetDomainSyncPolicy(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return
	}
	dd, found, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such domain", http.StatusNotFound)
		return
	}
	p, err := s.dir.GetDomainSyncPolicy(dd.Name)
	if err != nil {
		s.fail(w, "could not read sync policy", err, http.StatusInternalServerError)
		return
	}
	if p == nil {
		p = easpolicy.Policy{}
	}
	writeJSON(w, p)
}

// handleSetDomainSyncPolicy replaces a domain's device-policy override. An unknown
// field is refused so it cannot be stored and then dropped at provisioning.
func (s *Server) handleSetDomainSyncPolicy(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return
	}
	dd, found, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such domain", http.StatusNotFound)
		return
	}
	var in easpolicy.Policy
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	// Validate's message is written by the policy package and names the offending
	// field, so it is the API's answer to "which field did I get wrong". It carries
	// no driver or filesystem text and is returned to the caller as-is.
	if err := in.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, err := s.dir.SetDomainSyncPolicy(dd.Name, in); err != nil {
		s.fail(w, "could not set sync policy", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleUISaveDomainSyncPolicy saves a domain's device-policy override from the
// domain detail form and returns the refreshed status panel.
func (s *Server) handleUISaveDomainSyncPolicy(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	data := map[string]any{}
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		data["Error"] = "domains.invalidID"
		s.render(w, r, "user-status", data)
		return
	}
	dd, found, err := s.dir.GetDomain(id)
	switch {
	case err != nil:
		data["Error"] = s.notice(domainUnread, err)
	case !found:
		data["Error"] = "domains.noSuchDomain"
	default:
		p, perr := policyFromForm(r)
		switch {
		case perr != nil:
			data["Error"] = invalidPolicy(perr)
		default:
			if _, err := s.dir.SetDomainSyncPolicy(dd.Name, p); err != nil {
				data["Error"] = s.notice("userDetail.saveSyncPolicyFailed", err)
			} else {
				data["Saved"] = true
			}
		}
	}
	s.render(w, r, "user-status", data)
}

// handleUISyncPolicy renders the server-default device-policy editor page.
func (s *Server) handleUISyncPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	p, err := s.dir.GetDefaultSyncPolicy()
	failed := readFailures{}
	data := map[string]any{"Nav": "syncpolicy", "CSRF": csrfCookieValue(r), "ReadFailed": failed}
	if s.noteRead(failed, "policy", "what.defaultPolicy", err) {
		data["Fields"] = policyView(p)
	}
	s.render(w, r, "syncpolicy.html", data)
}

// handleUISaveSyncPolicy saves the server-default device policy from the editor and
// returns the refreshed status panel.
func (s *Server) handleUISaveSyncPolicy(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	p, err := policyFromForm(r)
	data := map[string]any{}
	switch {
	case err != nil:
		data["Error"] = invalidPolicy(err)
	default:
		if err := s.dir.SetDefaultSyncPolicy(p); err != nil {
			data["Error"] = s.notice("userDetail.saveFailed", err)
		} else {
			data["Saved"] = true
		}
	}
	s.render(w, r, "user-status", data)
}
