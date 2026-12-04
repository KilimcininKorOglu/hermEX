package webmailapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"hermex/internal/directory"
)

type cannedAuthWrapper struct {
	directory.StaticAccounts
	byDomain map[string][]directory.CannedResponse
}

func (w cannedAuthWrapper) ListDomainCannedResponsesByDomain(domain string) ([]directory.CannedResponse, error) {
	return w.byDomain[strings.ToLower(domain)], nil
}

func TestTemplatesValidationRenameAndDomainShared(t *testing.T) {
	aliceDir := freshMailbox(t)
	auth := cannedAuthWrapper{
		StaticAccounts: directory.StaticAccounts{
			"alice@hermex.test": {Password: "pw", MailboxPath: aliceDir},
		},
		byDomain: map[string][]directory.CannedResponse{
			"hermex.test": {
				{ID: 10, DomainID: 1, Name: "SLA Ack", Category: "Support", Shortcut: "sla", Subject: "Ticket {{subject}}", Body: "Hi {{sender_name}}", IsHTML: false},
			},
			"other.test": {
				{ID: 11, DomainID: 2, Name: "Other Tenant", Shortcut: "secret", Body: "Leak"},
			},
		},
	}
	secret := []byte("templates-test-secret")
	srv := NewServer(auth, auth.StaticAccounts, nil, "mail.hermex.test", secret, "", false)
	do := sessionRequestFunc(t, srv, secret, "alice@hermex.test", aliceDir)

	// Hostile / invalid inputs must return 400.
	wantStatus(t, "empty name", do(http.MethodPost, "/api/v1/templates", `{"name":"  ","body":"hello"}`), http.StatusBadRequest)
	wantStatus(t, "bad shortcut", do(http.MethodPost, "/api/v1/templates", `{"name":"T1","shortcut":"bad space","body":"hello"}`), http.StatusBadRequest)
	wantStatus(t, "oversized body", do(http.MethodPost, "/api/v1/templates", `{"name":"T1","body":"`+strings.Repeat("a", maxTemplateBodyLen+1)+`"}`), http.StatusBadRequest)
	wantStatus(t, "delete empty name", do(http.MethodDelete, "/api/v1/templates?name=", ""), http.StatusBadRequest)

	// Create personal template with category & shortcut.
	wantStatus(t, "create tpl 1", do(http.MethodPost, "/api/v1/templates",
		`{"name":"Quick Greet","category":"Sales","shortcut":"/Hi","subject":"Hello {{sender_name}}","body":"<p>Hi</p>","is_html":true}`), http.StatusOK)

	// Duplicate shortcut in personal list refused (400).
	wantStatus(t, "dup shortcut", do(http.MethodPost, "/api/v1/templates",
		`{"name":"Another","shortcut":"hi","body":"B"}`), http.StatusBadRequest)

	// Rename via originalName updates in place rather than duplicating.
	wantStatus(t, "rename tpl 1", do(http.MethodPost, "/api/v1/templates",
		`{"originalName":"Quick Greet","name":"Sales Intro","category":"Sales","shortcut":"intro","subject":"Hi","body":"Updated","is_html":false}`), http.StatusOK)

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
