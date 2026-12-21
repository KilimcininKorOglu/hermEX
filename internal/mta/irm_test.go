package mta

import (
	"errors"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/irm"
)

type irmTestAccounts struct {
	local map[string]string
	doms  map[string]bool
	cfg   directory.IRMSettings
	tpl   directory.IRMTemplate
}

func (a *irmTestAccounts) Resolve(addr string) (string, bool) {
	p, ok := a.local[strings.ToLower(addr)]
	return p, ok
}
func (a *irmTestAccounts) HasDomain(d string) bool { return a.doms[strings.ToLower(d)] }
func (a *irmTestAccounts) GetIRMSettings() (directory.IRMSettings, bool, error) {
	return a.cfg, true, nil
}
func (a *irmTestAccounts) ListEnabledIRMTemplates() ([]directory.IRMTemplate, error) {
	return []directory.IRMTemplate{a.tpl}, nil
}
func (a *irmTestAccounts) GetIRMTemplateByUUID(u string) (directory.IRMTemplate, bool, error) {
	if strings.EqualFold(u, a.tpl.TemplateUUID) {
		return a.tpl, true, nil
	}
	return directory.IRMTemplate{}, false, nil
}

func TestApplySubmissionIRMPolicies(t *testing.T) {
	tpl := directory.IRMTemplate{
		TemplateUUID: directory.BuiltinDoNotForwardUUID,
		Name:         "Do Not Forward",
		Enabled:      true,
	}
	acc := &irmTestAccounts{
		local: map[string]string{"alice@acme.test": "/tmp/a", "bob@acme.test": "/tmp/b"},
		doms:  map[string]bool{"acme.test": true},
		cfg:   directory.IRMSettings{Enabled: true, ExternalPolicy: directory.IRMExternalAllowHeaders},
		tpl:   tpl,
	}
	raw := []byte("X-Hermex-IRM-Template: " + tpl.TemplateUUID + "\r\nX-Hermex-IRM-Owner: spoof@evil.test\r\nFrom: alice@acme.test\r\n\r\nHi\r\n")
	out, err := applySubmissionIRM(acc, "alice@acme.test", []string{"ext@outside.org"}, raw, time.Now())
	if err != nil {
		t.Fatalf("allow_with_headers should permit external delivery: %v", err)
	}
	meta := irm.ExtractFromHeaders(out)
	if meta.Owner != "alice@acme.test" {
		t.Fatalf("expected authoritative owner, got %+v", meta)
	}
	acc.cfg.ExternalPolicy = directory.IRMExternalBlock
	if _, err := applySubmissionIRM(acc, "alice@acme.test", []string{"ext@outside.org"}, raw, time.Now()); !errors.Is(err, irm.ErrIRMExternalBlocked) {
		t.Fatalf("expected ErrIRMExternalBlocked, got %v", err)
	}
}
