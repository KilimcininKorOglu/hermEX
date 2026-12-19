package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
)

// forwardPayload is the JSON shape of a user's mail-forward directive: the forward
// type (0=CC, 1=Redirect), destination address, and optional expiry metadata.
type forwardPayload struct {
	ForwardType int    `json:"forwardType"`
	Destination string `json:"destination"`
	ExpiresAt   int64  `json:"expiresAt,omitempty"`
	Note        string `json:"note,omitempty"`
}

// handleGetUserForward returns a user's mail-forward directive (system administrators
// only); an unset or expired forward is an empty payload.
func (s *Server) handleGetUserForward(w http.ResponseWriter, r *http.Request) {
	fi, ok, err := s.dir.GetForward(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		writeJSON(w, forwardPayload{})
		return
	}
	writeJSON(w, forwardPayload{ForwardType: fi.Type, Destination: fi.Destination, ExpiresAt: fi.ExpiresAt, Note: fi.Note})
}

// handleSetUserForward sets or clears a user's mail-forward directive (system
// administrators only). An empty destination clears the forward.
func (s *Server) handleSetUserForward(w http.ResponseWriter, r *http.Request) {
	var in forwardPayload
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if in.Destination != "" && directory.ValidateForwardDestination(in.Destination) != nil {
		http.Error(w, "invalid forward destination", http.StatusBadRequest)
		return
	}
	if in.Destination != "" {
		if err := s.validateForwardExpiryPolicy(in.Destination, in.ExpiresAt, false); err != nil {
			s.fail(w, "forward policy violation", err, http.StatusBadRequest)
			return
		}
	}
	found, err := s.saveForwardWithMeta(r.PathValue("email"), in.ForwardType, in.Destination, in.ExpiresAt, in.Note, claimsOf(r).Login)
	if err != nil {
		s.fail(w, "could not set forward", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) saveForwardWithMeta(email string, ftype int, dest string, expiresAt int64, note, actor string) (bool, error) {
	if st, ok := s.expiringGrantStore(); ok && (expiresAt > 0 || strings.TrimSpace(note) != "") {
		return st.SetForwardWithOptions(email, ftype, dest, directory.ForwardOptions{
			ExpiresAt: expiresAt, Note: note, CreatedBy: actor,
		})
	}
	return s.dir.SetForward(email, ftype, dest)
}

// forwardView is the forward section's template model.
type forwardView struct {
	Type        string
	Destination string
	ExpiresAt   string
	Note        string
}

// forwardViewOf builds the forward section model from a directory lookup.
func (s *Server) forwardViewOf(username string) (forwardView, error) {
	fi, ok, err := s.dir.GetForward(username)
	if err != nil || !ok {
		return forwardView{}, err
	}
	view := forwardView{Type: "cc", Destination: fi.Destination, Note: fi.Note}
	if fi.Type == directory.ForwardRedirect {
		view.Type = "redirect"
	}
	if fi.ExpiresAt > 0 {
		view.ExpiresAt = time.Unix(fi.ExpiresAt, 0).UTC().Format("2006-01-02T15:04")
	}
	return view, nil
}

// handleUIUserForward saves the user's forward directive from the detail form.
func (s *Server) handleUIUserForward(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	ftype, destination, expiresAt, note, validExp := forwardFromForm(r)
	data := map[string]any{}
	if !validExp {
		data["Error"] = "expgrants.invalidExpiry"
		s.render(w, r, "user-status", data)
		return
	}
	if destination != "" && directory.ValidateForwardDestination(destination) != nil {
		data["Error"] = "userDetail.forwardInvalid"
		s.render(w, r, "user-status", data)
		return
	}
	if destination != "" {
		if err := s.validateForwardExpiryPolicy(destination, expiresAt, false); err != nil {
			data["Error"] = s.notice("userDetail.saveForwardFailed", err)
			s.render(w, r, "user-status", data)
			return
		}
	}
	found, err := s.saveForwardWithMeta(r.PathValue("email"), ftype, destination, expiresAt, note, cl.Login)
	switch {
	case err != nil:
		data["Error"] = s.notice("userDetail.saveForwardFailed", err)
	case !found:
		data["Error"] = "userDetail.noSuchUser"
	default:
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

func forwardFromForm(r *http.Request) (forwardType int, destination string, expiresAt int64, note string, validExp bool) {
	destination = strings.TrimSpace(r.PostFormValue("destination"))
	note = strings.TrimSpace(r.PostFormValue("note"))
	expiresAt, validExp = parseUIExpiryUnix(r.PostFormValue("expires_at"))
	switch r.PostFormValue("forwardtype") {
	case "redirect":
		return directory.ForwardRedirect, destination, expiresAt, note, validExp
	case "cc":
		return directory.ForwardCC, destination, expiresAt, note, validExp
	default:
		return directory.ForwardCC, "", 0, "", true
	}
}
