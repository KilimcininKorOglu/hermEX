package webmailapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// delegationJSON is what webmail keeps about a grant beyond the store: the id it
// hands the SPA and when the grant was made. The grant itself is the store's: who
// is a delegate and who may send are its delegate, send-as and send-on-behalf
// lists, and the access is the permission each delegate folder holds, the same
// lists and permissions Outlook, EWS and the admin panel write. Rights is always
// read back from those permissions.
type delegationJSON struct {
	ID                             string   `json:"id"`
	Grantee                        string   `json:"grantee"`
	Rights                         []string `json:"rights"`
	CanSendAs                      bool     `json:"canSendAs"`
	CanSendOnBehalf                bool     `json:"canSendOnBehalf"`
	ReceiveCopiesOfMeetingMessages bool     `json:"receiveCopiesOfMeetingMessages"`
	ViewPrivateItems               bool     `json:"viewPrivateItems"`
	AutoMap                        *bool    `json:"autoMap,omitempty"`
	CreatedAt                      string   `json:"createdAt"`
	ExpiresAt                      int64    `json:"expiresAt,omitempty"`
	Reason                         string   `json:"reason,omitempty"`
}

// readDelegations decodes the stored delegation rows. A list that does not
// decode is an error, so an edit never saves over rows it could not read.
func readDelegations(m map[string]json.RawMessage) ([]delegationJSON, error) {
	var d []delegationJSON
	err := decodeSetting(m, "webmailDelegations", &d)
	return d, err
}

// delegationOut builds the SPA's Delegation object. owner and mailbox are the
// authenticated user (self-service delegation is always over the own mailbox).
func delegationOut(owner string, d delegationJSON) map[string]any {
	autoMap := true
	if d.AutoMap != nil {
		autoMap = *d.AutoMap
	}
	return map[string]any{
		"id":                             d.ID,
		"owner":                          owner,
		"grantee":                        d.Grantee,
		"mailbox":                        owner,
		"rights":                         strings.Join(d.Rights, ","),
		"canSendAs":                      d.CanSendAs,
		"canSendOnBehalf":                d.CanSendOnBehalf,
		"receiveCopiesOfMeetingMessages": d.ReceiveCopiesOfMeetingMessages,
		"viewPrivateItems":               d.ViewPrivateItems,
		"autoMap":                        autoMap,
		"createdAt":                      d.CreatedAt,
		"expiresAt":                      d.ExpiresAt,
		"reason":                         d.Reason,
	}
}

// storeGrants are the three store lists a delegation is made of. The delegate
// list is the shared-mailbox open gate (callerMayOpenShared) and grants no send of
// its own; the send-as list puts only this mailbox on the message; the
// send-on-behalf list puts this mailbox in From and the delegate in Sender.
type storeGrants struct {
	delegates, sendAs, onBehalf []string
}

func loadGrants(st *objectstore.Store) (storeGrants, error) {
	var g storeGrants
	var err error
	if g.delegates, err = st.GetDelegates(); err != nil {
		return g, err
	}
	if g.sendAs, err = st.GetSendAs(); err != nil {
		return g, err
	}
	g.onBehalf, err = st.GetSendOnBehalf()
	return g, err
}

// applyGrants applies edit to each of the three store lists, each read and
// written inside its own store transaction. EWS, the Outlook address book and
// the admin panel write these lists from other processes, so an edit applied to
// a copy read earlier would erase theirs. edit must change one grantee only,
// which keeps it correct when it sees one list at a time.
func applyGrants(st *objectstore.Store, edit func(*storeGrants)) error {
	on := func(pick func(*storeGrants) *[]string) func([]string) []string {
		return func(cur []string) []string {
			var g storeGrants
			*pick(&g) = cur
			edit(&g)
			return *pick(&g)
		}
	}
	if err := st.UpdateDelegates(on(func(g *storeGrants) *[]string { return &g.delegates })); err != nil {
		return err
	}
	if err := st.UpdateSendAs(on(func(g *storeGrants) *[]string { return &g.sendAs })); err != nil {
		return err
	}
	return st.UpdateSendOnBehalf(on(func(g *storeGrants) *[]string { return &g.onBehalf }))
}

// grantees lists everyone the store lists name, once each, in list order.
func (g storeGrants) grantees() []string {
	var out []string
	for _, list := range [][]string{g.delegates, g.onBehalf, g.sendAs} {
		for _, a := range list {
			if indexFold(out, a) < 0 {
				out = append(out, a)
			}
		}
	}
	return out
}

// set puts grantee on the delegate list and on each send list its flags ask for,
// and takes it off a send list whose flag is off.
func (g *storeGrants) set(grantee string, sendAs, onBehalf bool) {
	g.delegates = withMember(g.delegates, grantee, true)
	g.sendAs = withMember(g.sendAs, grantee, sendAs)
	g.onBehalf = withMember(g.onBehalf, grantee, onBehalf)
}

// remove takes grantee off every list.
func (g *storeGrants) remove(grantee string) {
	g.set(grantee, false, false)
	g.delegates = withMember(g.delegates, grantee, false)
}

// withMember returns list with addr present or absent, matched without regard to
// case, keeping every other entry and its order.
func withMember(list []string, addr string, present bool) []string {
	i := indexFold(list, addr)
	switch {
	case present && i < 0:
		return append(list, addr)
	case !present && i >= 0:
		return slices.Delete(slices.Clone(list), i, i+1)
	}
	return list
}

func indexFold(list []string, addr string) int {
	return slices.IndexFunc(list, func(a string) bool { return strings.EqualFold(a, addr) })
}

// grantID is the id of a grant webmail has no record of: stable across reads, so
// the SPA can delete it by the id it listed.
func grantID(grantee string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(grantee)))
	return "g" + hex.EncodeToString(sum[:4])
}

// delegationRows joins the store lists with webmail's own records: every grantee
// the lists name is a row, its send flags read from the lists, and its id, access
// and date taken from webmail's record when there is one.
func delegationRows(g storeGrants, saved []delegationJSON) []delegationJSON {
	grantees := g.grantees()
	rows := make([]delegationJSON, 0, len(grantees))
	for _, a := range grantees {
		row := delegationJSON{ID: grantID(a)}
		if i := slices.IndexFunc(saved, func(d delegationJSON) bool { return strings.EqualFold(d.Grantee, a) }); i >= 0 {
			row = saved[i]
		}
		row.Grantee = a
		row.CanSendAs = indexFold(g.sendAs, a) >= 0
		row.CanSendOnBehalf = indexFold(g.onBehalf, a) >= 0
		rows = append(rows, row)
	}
	return rows
}

// folderRights is the rights mask the SPA's access choice sets on each delegate
// folder: "write" makes the delegate an Editor, "read" a Reviewer, and no choice
// removes the folder grant.
func folderRights(rights []string) uint32 {
	switch {
	case slices.Contains(rights, "write"):
		return objectstore.DelegateWrite.Rights()
	case slices.Contains(rights, "read"):
		return objectstore.DelegateRead.Rights()
	}
	return 0
}

// accessNames reads the access a grantee holds back from the delegate folders,
// whichever surface granted it: "read" when any folder lets them read every item,
// "write" when any lets them delete every item, the right the shared-mailbox write
// gate checks.
func accessNames(byFolder map[int64]uint32) []string {
	var union uint32
	for _, r := range byFolder {
		union |= r
	}
	var out []string
	if union&mapi.FrightsReadAny != 0 {
		out = append(out, "read")
	}
	if union&mapi.FrightsDeleteAny != 0 {
		out = append(out, "write")
	}
	return out
}

// withFolderAccess sets each row's access to what the delegate folders grant.
func withFolderAccess(st *objectstore.Store, rows []delegationJSON) error {
	for i := range rows {
		byFolder, err := st.DelegateFolderRights(rows[i].Grantee)
		if err != nil {
			return err
		}
		rows[i].Rights = accessNames(byFolder)
	}
	return nil
}

func grantsUnavailable(err error) settingsFailure {
	return settingsFailure{status: http.StatusInternalServerError, msg: "delegates unavailable", event: "delegates.read", err: err}
}

func grantsUnsaved(err error) settingsFailure {
	return settingsFailure{status: http.StatusInternalServerError, msg: "could not save delegates", event: "delegates.write", err: err}
}

func (s *Server) handleGetDelegations(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		g, err := loadGrants(st)
		if err != nil {
			return grantsUnavailable(err), false
		}
		saved, err := readDelegations(m)
		if err != nil {
			return grantsUnavailable(err), false
		}
		ds, err := st.GetDelegateSettings()
		if err != nil {
			return grantsUnavailable(err), false
		}
		rows := delegationRows(g, saved)
		if err := withFolderAccess(st, rows); err != nil {
			return grantsUnavailable(err), false
		}
		s.mergeDelegationExpiries(c.Email, rows)
		out := make([]map[string]any, 0, len(rows))
		for i := range rows {
			d := rows[i]
			fl := ds.Flags[strings.ToLower(strings.TrimSpace(d.Grantee))]
			d.ReceiveCopiesOfMeetingMessages = fl.ReceiveCopiesOfMeetingMessages
			d.ViewPrivateItems = fl.ViewPrivateItems
			am := fl.AutoMapEnabled()
			d.AutoMap = &am
			out = append(out, delegationOut(c.Email, d))
		}
		return map[string]any{
			"delegations":            out,
			"deliverMeetingRequests": ds.DeliverMeetingRequests,
		}, false
	})
}

type postDelegationIn struct {
	Grantee                        string   `json:"grantee"`
	Rights                         []string `json:"rights"`
	CanSendAs                      bool     `json:"canSendAs"`
	CanSendOnBehalf                bool     `json:"canSendOnBehalf"`
	ReceiveCopiesOfMeetingMessages bool     `json:"receiveCopiesOfMeetingMessages"`
	ViewPrivateItems               bool     `json:"viewPrivateItems"`
	AutoMap                        *bool    `json:"autoMap"`
	ExpiresAt                      int64    `json:"expiresAt"`
	Reason                         string   `json:"reason"`
}

func (s *Server) buildDelegationFromPost(owner string, in postDelegationIn) (delegationJSON, bool, string) {
	grantee := strings.TrimSpace(in.Grantee)
	if grantee == "" {
		return delegationJSON{}, false, "a grantee address is required"
	}
	if reach, err := directory.MayReach(s.accounts, owner, grantee); err != nil || !reach || strings.EqualFold(grantee, owner) {
		return delegationJSON{}, false, "no mailbox in your organization matches that address"
	}
	if errMsg := s.validateDelegationExpiry(in.ExpiresAt); errMsg != "" {
		return delegationJSON{}, false, errMsg
	}
	autoMap := true
	if in.AutoMap != nil {
		autoMap = *in.AutoMap
	}
	return delegationJSON{
		ID:                             randomHex()[:8],
		Grantee:                        grantee,
		Rights:                         in.Rights,
		CanSendAs:                      in.CanSendAs,
		CanSendOnBehalf:                in.CanSendOnBehalf,
		ReceiveCopiesOfMeetingMessages: in.ReceiveCopiesOfMeetingMessages,
		ViewPrivateItems:               in.ViewPrivateItems,
		AutoMap:                        &autoMap,
		CreatedAt:                      time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:                      in.ExpiresAt,
		Reason:                         strings.TrimSpace(in.Reason),
	}, autoMap, ""
}

func (s *Server) handlePostDelegation(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var in postDelegationIn
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	d, autoMap, errMsg := s.buildDelegationFromPost(c.Email, in)
	if errMsg != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": errMsg})
		return
	}
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		if f, failed := saveDelegation(st, m, d); failed {
			return f, false
		}
		err := st.UpdateDelegateSettings(func(ds *objectstore.DelegateSettings) {
			am := autoMap
			ds.Flags[strings.ToLower(d.Grantee)] = objectstore.DelegateFlags{
				ReceiveCopiesOfMeetingMessages: d.ReceiveCopiesOfMeetingMessages,
				ViewPrivateItems:               d.ViewPrivateItems,
				AutoMap:                        &am,
			}
		})
		if err != nil {
			return grantsUnsaved(err), false
		}
		s.syncWebmailDelegationGrants(c.Email, d)
		s.recordWebmailAudit(r, c.Jti, c.Email, directory.AuditActorOwner, "mailbox.delegate_grant", directory.AuditOutcomeSuccess, d.Grantee, map[string]any{
			"send_as": d.CanSendAs, "send_on_behalf": d.CanSendOnBehalf, "rights": d.Rights, "expires_at": d.ExpiresAt,
		})
		return delegationOut(c.Email, d), true
	})
}

type delegateSettingsIn struct {
	DeliverMeetingRequests         string `json:"deliverMeetingRequests"`
	Grantee                        string `json:"grantee"`
	ReceiveCopiesOfMeetingMessages *bool  `json:"receiveCopiesOfMeetingMessages"`
	ViewPrivateItems               *bool  `json:"viewPrivateItems"`
	AutoMap                        *bool  `json:"autoMap"`
}

func (s *Server) handlePutDelegateSettings(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var in delegateSettingsIn
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	scope, grantee, errMsg := validateWebmailDelegateSettings(in)
	if errMsg != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": errMsg})
		return
	}
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		return s.applyWebmailDelegateSettings(r, c, st, scope, grantee, in)
	})
}

func validateWebmailDelegateSettings(in delegateSettingsIn) (string, string, string) {
	scope := strings.TrimSpace(in.DeliverMeetingRequests)
	if scope != "" && !objectstore.ValidDeliverMeetingRequests(scope) {
		return "", "", "invalid deliverMeetingRequests"
	}
	grantee := strings.ToLower(strings.TrimSpace(in.Grantee))
	if scope == "" && grantee == "" {
		return "", "", "settings update required"
	}
	return scope, grantee, ""
}

func (s *Server) applyWebmailDelegateSettings(r *http.Request, c sessionClaims, st *objectstore.Store, scope, grantee string, in delegateSettingsIn) (any, bool) {
	if grantee != "" {
		allowed, err := webmailDelegateOrOwner(st, grantee)
		if err != nil {
			return grantsUnavailable(err), false
		}
		if !allowed {
			return settingsFailure{status: http.StatusNotFound, msg: "delegate not found"}, false
		}
	}
	if err := st.UpdateDelegateSettings(func(ds *objectstore.DelegateSettings) {
		mutateWebmailDelegateSettings(ds, scope, grantee, in)
	}); err != nil {
		return grantsUnsaved(err), false
	}
	ds, err := st.GetDelegateSettings()
	if err != nil {
		return grantsUnavailable(err), false
	}
	s.recordWebmailAudit(r, c.Jti, c.Email, directory.AuditActorOwner, "mailbox.delegate_settings", directory.AuditOutcomeSuccess, grantee, map[string]any{
		"deliver_meeting_requests": ds.DeliverMeetingRequests,
	})
	return map[string]any{"deliverMeetingRequests": ds.DeliverMeetingRequests, "flags": ds.Flags}, false
}

func webmailDelegateOrOwner(st *objectstore.Store, grantee string) (bool, error) {
	g, err := loadGrants(st)
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(g.grantees(), func(a string) bool { return strings.EqualFold(a, grantee) }) {
		return true, nil
	}
	return st.IsStoreOwner(grantee)
}

func mutateWebmailDelegateSettings(ds *objectstore.DelegateSettings, scope, grantee string, in delegateSettingsIn) {
	if scope != "" {
		ds.DeliverMeetingRequests = scope
	}
	if grantee == "" {
		return
	}
	cur := ds.Flags[grantee]
	if in.ReceiveCopiesOfMeetingMessages != nil {
		cur.ReceiveCopiesOfMeetingMessages = *in.ReceiveCopiesOfMeetingMessages
	}
	if in.ViewPrivateItems != nil {
		cur.ViewPrivateItems = *in.ViewPrivateItems
	}
	if in.AutoMap != nil {
		v := *in.AutoMap
		cur.AutoMap = &v
	}
	ds.Flags[grantee] = cur
}

// saveDelegation grants d's rights in the store and records d in place of any
// earlier row for the same grantee, reporting the failure to answer with.
func saveDelegation(st *objectstore.Store, m map[string]json.RawMessage, d delegationJSON) (settingsFailure, bool) {
	stored, err := readDelegations(m)
	if err != nil {
		return grantsUnavailable(err), true
	}
	edit := func(g *storeGrants) { g.set(d.Grantee, d.CanSendAs, d.CanSendOnBehalf) }
	if err := applyGrants(st, edit); err != nil {
		return grantsUnsaved(err), true
	}
	if err := st.SetDelegateFolderRights(d.Grantee, folderRights(d.Rights)); err != nil {
		return grantsUnsaved(err), true
	}
	saved := slices.DeleteFunc(stored, func(o delegationJSON) bool { return strings.EqualFold(o.Grantee, d.Grantee) })
	if err := putSetting(m, "webmailDelegations", append(saved, d)); err != nil {
		return grantsUnsaved(err), true
	}
	return settingsFailure{}, false
}

func (s *Server) handleDeleteDelegation(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c, sessOK := s.session(r)
	if !sessOK {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		g, err := loadGrants(st)
		if err != nil {
			return grantsUnavailable(err), false
		}
		saved, err := readDelegations(m)
		if err != nil {
			return grantsUnavailable(err), false
		}
		rows := delegationRows(g, saved)
		i := slices.IndexFunc(rows, func(d delegationJSON) bool { return d.ID == id })
		if i < 0 {
			return settingsFailure{status: http.StatusNotFound, msg: "no such delegation"}, false
		}
		grantee := rows[i].Grantee
		if err := applyGrants(st, func(g *storeGrants) { g.remove(grantee) }); err != nil {
			return grantsUnsaved(err), false
		}
		if err := st.SetDelegateFolderRights(grantee, 0); err != nil {
			return grantsUnsaved(err), false
		}
		if err := st.UpdateDelegateSettings(func(ds *objectstore.DelegateSettings) {
			delete(ds.Flags, strings.ToLower(strings.TrimSpace(grantee)))
		}); err != nil {
			return grantsUnsaved(err), false
		}
		if err := putSetting(m, "webmailDelegations", slices.DeleteFunc(saved, func(d delegationJSON) bool { return strings.EqualFold(d.Grantee, grantee) })); err != nil {
			return grantsUnsaved(err), false
		}
		s.revokeWebmailDelegationGrants(c.Email, grantee)
		s.recordWebmailAudit(r, c.Jti, c.Email, directory.AuditActorOwner, "mailbox.delegate_revoke", directory.AuditOutcomeSuccess, grantee, nil)
		return map[string]bool{"ok": true}, true
	})
}

func (s *Server) validateDelegationExpiry(expiresAt int64) string {
	st, ok := s.expiringGrantsStore()
	if !ok {
		return ""
	}
	pol, err := st.GetExpiringGrantSettings()
	if err != nil {
		return "could not verify delegation policy"
	}
	if err := directory.ValidateExpiringGrantPolicy(pol, directory.GrantTypeDelegate, false, expiresAt, time.Now().UTC().Unix(), true); err != nil {
		return err.Error()
	}
	return ""
}

func (s *Server) syncWebmailDelegationGrants(owner string, d delegationJSON) {
	st, ok := s.expiringGrantsStore()
	if !ok {
		return
	}
	now := time.Now().UTC().Unix()
	s.revokeWebmailDelegationGrants(owner, d.Grantee)
	if d.ExpiresAt <= 0 {
		return
	}
	types := []string{directory.GrantTypeDelegate}
	if d.CanSendAs {
		types = append(types, directory.GrantTypeSendAs)
	}
	if d.CanSendOnBehalf {
		types = append(types, directory.GrantTypeSendOnBehalf)
	}
	for _, gt := range types {
		if _, err := st.UpsertExpiringGrant(directory.ExpiringGrant{
			OwnerUsername: owner, GrantType: gt, Target: d.Grantee,
			Reason: d.Reason, ExpiresAt: d.ExpiresAt, CreatedBy: owner, CreatedAt: now,
		}); err != nil {
			continue
		}
	}
}

func (s *Server) revokeWebmailDelegationGrants(owner, grantee string) {
	st, ok := s.expiringGrantsStore()
	if !ok {
		return
	}
	now := time.Now().UTC().Unix()
	for _, gt := range []string{directory.GrantTypeDelegate, directory.GrantTypeSendAs, directory.GrantTypeSendOnBehalf} {
		if _, err := st.RevokeExpiringGrantsByMatch(owner, gt, grantee, owner, now); err != nil {
			continue
		}
	}
}

func (s *Server) mergeDelegationExpiries(owner string, rows []delegationJSON) {
	st, ok := s.expiringGrantsStore()
	if !ok {
		return
	}
	active, err := st.ListExpiringGrants(directory.ExpiringGrantFilter{
		OwnerUsername: owner, Status: directory.GrantStatusActive, Limit: 200,
	})
	if err != nil {
		return
	}
	byTarget := map[string]directory.ExpiringGrant{}
	for i := range active {
		g := active[i]
		if g.GrantType == directory.GrantTypeDelegate {
			byTarget[strings.ToLower(strings.TrimSpace(g.Target))] = g
		}
	}
	for i := range rows {
		if g, found := byTarget[strings.ToLower(strings.TrimSpace(rows[i].Grantee))]; found {
			rows[i].ExpiresAt = g.ExpiresAt
			rows[i].Reason = g.Reason
		}
	}
}
