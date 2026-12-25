package webmailapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

type cannedAuthWrapper struct {
	directory.StaticAccounts
	byDomain map[string][]directory.CannedResponse
}

func (w cannedAuthWrapper) ListDomainCannedResponsesByDomain(domain string) ([]directory.CannedResponse, error) {
	return w.byDomain[strings.ToLower(domain)], nil
}

type cannedExtFake struct {
	directory.StaticAccounts
	domIDs     map[string]int64
	workspaces map[string][]directory.TeamWorkspace
	items      []directory.CannedResponse
	atts       []directory.CannedResponseAttachment
	nextID     int64
	nextAttID  int64
}

func (f *cannedExtFake) DomainID(domain string) (int64, bool, error) {
	id, ok := f.domIDs[strings.ToLower(domain)]
	return id, ok, nil
}

func (f *cannedExtFake) ListTeamWorkspacesForMember(memberEmail string) ([]directory.TeamWorkspace, error) {
	return f.workspaces[strings.ToLower(memberEmail)], nil
}

func (f *cannedExtFake) hydrate(cr directory.CannedResponse) directory.CannedResponse {
	var atts []directory.CannedResponseAttachment
	for i := range f.atts {
		if f.atts[i].CannedID == cr.ID {
			m := f.atts[i]
			m.Data = nil
			atts = append(atts, m)
		}
	}
	cr.Attachments = atts
	return cr
}

func (f *cannedExtFake) ListCannedResponsesForUser(domain, userEmail string) ([]directory.CannedResponse, error) {
	domID := f.domIDs[strings.ToLower(domain)]
	member := map[string]bool{}
	for _, ws := range f.workspaces[strings.ToLower(userEmail)] {
		member[ws.ID] = true
	}
	var out []directory.CannedResponse
	for _, cr := range f.items {
		if cr.DomainID != domID {
			continue
		}
		visible := cr.Scope == directory.CannedScopeDomain || strings.EqualFold(cr.OwnerEmail, userEmail)
		if !visible && cr.Scope == directory.CannedScopeTeam {
			for _, id := range cr.WorkspaceIDs {
				if member[id] {
					visible = true
					break
				}
			}
		}
		if visible {
			out = append(out, f.hydrate(cr))
		}
	}
	return out, nil
}

func (f *cannedExtFake) GetCannedResponse(domainID, id int64) (directory.CannedResponse, bool, error) {
	for i := range f.items {
		if f.items[i].DomainID == domainID && f.items[i].ID == id {
			return f.hydrate(f.items[i]), true, nil
		}
	}
	return directory.CannedResponse{}, false, nil
}

func (f *cannedExtFake) CreateDomainCannedResponse(cr directory.CannedResponse) (int64, error) {
	if err := directory.ValidateCannedResponse(&cr); err != nil {
		return 0, err
	}
	f.nextID++
	cr.ID = f.nextID
	f.items = append(f.items, cr)
	return cr.ID, nil
}

func (f *cannedExtFake) UpdateDomainCannedResponse(cr directory.CannedResponse) (bool, error) {
	if err := directory.ValidateCannedResponse(&cr); err != nil {
		return false, err
	}
	for i := range f.items {
		if f.items[i].ID == cr.ID && f.items[i].DomainID == cr.DomainID {
			f.items[i] = cr
			return true, nil
		}
	}
	return false, nil
}

func (f *cannedExtFake) DeleteDomainCannedResponse(domainID, id int64) (bool, error) {
	for i := range f.items {
		if f.items[i].ID == id && f.items[i].DomainID == domainID {
			f.items = append(f.items[:i], f.items[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *cannedExtFake) AddCannedResponseAttachment(domainID, cannedID int64, filename string, data []byte) (directory.CannedResponseAttachment, error) {
	clean, ct, sum, err := directory.ValidateCannedAttachment(filename, data)
	if err != nil {
		return directory.CannedResponseAttachment{}, err
	}
	f.nextAttID++
	att := directory.CannedResponseAttachment{
		ID: f.nextAttID, CannedID: cannedID, Filename: clean, ContentType: ct,
		SizeBytes: len(data), SHA256: sum, Data: append([]byte(nil), data...),
	}
	f.atts = append(f.atts, att)
	att.Data = nil
	return att, nil
}

func (f *cannedExtFake) GetCannedResponseAttachment(domainID, cannedID, attID int64) (directory.CannedResponseAttachment, bool, error) {
	for i := range f.atts {
		if f.atts[i].CannedID == cannedID && f.atts[i].ID == attID {
			return f.atts[i], true, nil
		}
	}
	return directory.CannedResponseAttachment{}, false, nil
}

func (f *cannedExtFake) DeleteCannedResponseAttachment(domainID, cannedID, attID int64) (bool, error) {
	for i := range f.atts {
		if f.atts[i].CannedID == cannedID && f.atts[i].ID == attID {
			f.atts = append(f.atts[:i], f.atts[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func TestTemplatesValidationRenameAndDomainShared(t *testing.T) {
	aliceDir := freshMailbox(t)
	auth := cannedAuthWrapper{
		StaticAccounts: directory.StaticAccounts{"alice@hermex.test": {Password: "pw", MailboxPath: aliceDir}},
		byDomain: map[string][]directory.CannedResponse{
			"hermex.test": {{ID: 10, DomainID: 1, Name: "SLA Ack", Category: "Support", Shortcut: "sla", Subject: "Ticket {{subject}}", Body: "Hi {{sender_name}}", Scope: directory.CannedScopeDomain}},
			"other.test":  {{ID: 11, DomainID: 2, Name: "Other Tenant", Shortcut: "secret", Body: "Leak", Scope: directory.CannedScopeDomain}},
		},
	}
	secret := []byte("templates-test-secret")
	srv := NewServer(auth, auth.StaticAccounts, nil, "mail.hermex.test", secret, "", false)
	do := sessionRequestFunc(t, srv, secret, "alice@hermex.test", aliceDir)

	wantStatus(t, "empty name", do(http.MethodPost, "/api/v1/templates", `{"name":"  ","body":"hello"}`), http.StatusBadRequest)
	wantStatus(t, "bad shortcut", do(http.MethodPost, "/api/v1/templates", `{"name":"T1","shortcut":"bad space","body":"hello"}`), http.StatusBadRequest)
	wantStatus(t, "oversized body", do(http.MethodPost, "/api/v1/templates", `{"name":"T1","body":"`+strings.Repeat("a", maxTemplateBodyLen+1)+`"}`), http.StatusBadRequest)
	wantStatus(t, "delete empty name", do(http.MethodDelete, "/api/v1/templates?name=", ""), http.StatusBadRequest)
	wantStatus(t, "create tpl 1", do(http.MethodPost, "/api/v1/templates", `{"name":"Quick Greet","category":"Sales","shortcut":"/Hi","subject":"Hello {{sender_name}}","body":"<p>Hi</p>","is_html":true}`), http.StatusOK)
	wantStatus(t, "dup shortcut", do(http.MethodPost, "/api/v1/templates", `{"name":"Another","shortcut":"hi","body":"B"}`), http.StatusBadRequest)
	wantStatus(t, "rename tpl 1", do(http.MethodPost, "/api/v1/templates", `{"originalName":"Quick Greet","name":"Sales Intro","category":"Sales","shortcut":"intro","subject":"Hi","body":"Updated","is_html":false}`), http.StatusOK)

	getRec := do(http.MethodGet, "/api/v1/templates", "")
	wantStatus(t, "get templates", getRec, http.StatusOK)
	var out struct {
		Templates       []templateJSON `json:"templates"`
		SharedTemplates []templateJSON `json:"sharedTemplates"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode templates: %v", err)
	}
	if len(out.Templates) != 1 || out.Templates[0].Name != "Sales Intro" || out.Templates[0].Shortcut != "intro" {
		t.Fatalf("personal templates = %+v", out.Templates)
	}
	if len(out.SharedTemplates) != 1 || out.SharedTemplates[0].Name != "SLA Ack" || out.SharedTemplates[0].Scope != "domain" {
		t.Fatalf("shared templates = %+v", out.SharedTemplates)
	}
	if strings.Contains(getRec.Body.String(), "Other Tenant") {
		t.Errorf("leaked cross-domain shared template: %s", getRec.Body.String())
	}
	wantStatus(t, "delete renamed", do(http.MethodDelete, "/api/v1/templates?name=Sales+Intro", ""), http.StatusOK)
}

func doTemplateUpload(t *testing.T, srv *Server, secret []byte, email, mbDir, path, filename string, data []byte) *httptest.ResponseRecorder {
	t.Helper()
	boundary := "tpl-test-boundary"
	var buf bytes.Buffer
	mustNoErr(t, "write boundary header", writeAll(&buf, "--"+boundary+"\r\nContent-Disposition: form-data; name=\"file\"; filename=\""+filename+"\"\r\nContent-Type: text/plain\r\n\r\n"))
	mustNoErr(t, "write body", writeBytes(&buf, data))
	mustNoErr(t, "write boundary tail", writeAll(&buf, "\r\n--"+boundary+"--\r\n"))
	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	tok := mustMintToken(t, secret, sessionClaims{
		Email: email, Mailbox: mbDir, Exp: time.Now().Add(time.Hour).Unix(),
	})
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func writeAll(buf *bytes.Buffer, s string) error {
	n, err := buf.WriteString(s)
	if err != nil {
		return err
	}
	if n != len(s) {
		return bytes.ErrTooLarge
	}
	return nil
}

func writeBytes(buf *bytes.Buffer, b []byte) error {
	n, err := buf.Write(b)
	if err != nil {
		return err
	}
	if n != len(b) {
		return bytes.ErrTooLarge
	}
	return nil
}

func TestTemplatesExtendedTeamSharingAndAttachments(t *testing.T) {
	aliceDir, bobDir, eveDir := freshMailbox(t), freshMailbox(t), freshMailbox(t)
	auth := &cannedExtFake{
		StaticAccounts: directory.StaticAccounts{
			"alice@hermex.test": {Password: "pw", MailboxPath: aliceDir},
			"bob@hermex.test":   {Password: "pw", MailboxPath: bobDir},
			"eve@hermex.test":   {Password: "pw", MailboxPath: eveDir},
		},
		domIDs: map[string]int64{"hermex.test": 1},
		workspaces: map[string][]directory.TeamWorkspace{
			"alice@hermex.test": {{ID: "ws_sales", DomainID: 1, Name: "Sales"}},
			"bob@hermex.test":   {{ID: "ws_sales", DomainID: 1, Name: "Sales"}},
		},
	}
	secret := []byte("templates-ext-secret")
	srv := NewServer(auth, auth.StaticAccounts, nil, "mail.hermex.test", secret, "", false)
	alice := sessionRequestFunc(t, srv, secret, "alice@hermex.test", aliceDir)
	bob := sessionRequestFunc(t, srv, secret, "bob@hermex.test", bobDir)
	eve := sessionRequestFunc(t, srv, secret, "eve@hermex.test", eveDir)

	// Users cannot create domain-wide templates or bind non-member workspaces.
	wantStatus(t, "domain scope forbidden", alice(http.MethodPost, "/api/v1/templates", `{"name":"Dom","scope":"domain","body":"x"}`), http.StatusForbidden)
	wantStatus(t, "foreign ws forbidden", alice(http.MethodPost, "/api/v1/templates", `{"name":"Bad","scope":"team","workspace_ids":["ws_secret"],"body":"x"}`), http.StatusForbidden)

	crRec := alice(http.MethodPost, "/api/v1/templates", `{"name":"Sales Deck","scope":"team","workspace_ids":["ws_sales"],"default_to":["lead@x.test"],"body":"Hi {first_name}"}`)
	wantStatus(t, "create team template", crRec, http.StatusOK)
	var crOut struct {
		Template templateJSON `json:"template"`
	}
	if err := json.Unmarshal(crRec.Body.Bytes(), &crOut); err != nil || crOut.Template.ID <= 0 {
		t.Fatalf("decode created: %v %s", err, crRec.Body.String())
	}

	// Bob (team member) can read; Eve (non-member) cannot; neither can mutate or delete.
	bobList := bob(http.MethodGet, "/api/v1/templates", "")
	wantStatus(t, "bob list", bobList, http.StatusOK)
	if !strings.Contains(bobList.Body.String(), "Sales Deck") {
		t.Errorf("bob missing team template: %s", bobList.Body.String())
	}
	eveList := eve(http.MethodGet, "/api/v1/templates", "")
	if strings.Contains(eveList.Body.String(), "Sales Deck") {
		t.Errorf("eve leaked team template: %s", eveList.Body.String())
	}

	attRec := doTemplateUpload(t, srv, secret, "alice@hermex.test", aliceDir, "/api/v1/templates/1/attachments", "brochure.html", []byte("<script>x</script>"))
	wantStatus(t, "alice upload att", attRec, http.StatusCreated)
	wantStatus(t, "bob upload att forbidden", doTemplateUpload(t, srv, secret, "bob@hermex.test", bobDir, "/api/v1/templates/1/attachments", "b.txt", []byte("hi")), http.StatusForbidden)

	dlBob := bob(http.MethodGet, "/api/v1/templates/1/attachments/1", "")
	wantStatus(t, "bob download att", dlBob, http.StatusOK)
	if dlBob.Header().Get("X-Content-Type-Options") != "nosniff" || dlBob.Header().Get("Content-Type") != "application/octet-stream" {
		t.Errorf("unsafe download headers: %v", dlBob.Header())
	}
	wantStatus(t, "eve download att forbidden", eve(http.MethodGet, "/api/v1/templates/1/attachments/1", ""), http.StatusForbidden)
	wantStatus(t, "bob delete att forbidden", bob(http.MethodDelete, "/api/v1/templates/1/attachments/1", ""), http.StatusForbidden)
	wantStatus(t, "bob delete tpl forbidden", bob(http.MethodDelete, "/api/v1/templates?id=1", ""), http.StatusForbidden)
	wantStatus(t, "alice delete att", alice(http.MethodDelete, "/api/v1/templates/1/attachments/1", ""), http.StatusOK)
	wantStatus(t, "alice delete tpl", alice(http.MethodDelete, "/api/v1/templates?id=1", ""), http.StatusOK)
}
