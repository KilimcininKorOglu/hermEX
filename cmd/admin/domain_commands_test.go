package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestDomainCommandsRegistered(t *testing.T) {
	expected := []string{
		"list-domains", "show-domain", "update-domain", "delete-domain",
		"set-catchall", "set-split-domain", "set-domain-gateway",
		"check-dns", "set-domain-branding", "set-domain-sendername",
		"set-domain-defaults", "set-domain-syncpolicy",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestDomainStatusLabel(t *testing.T) {
	if got := domainStatusLabel(0); got != "active" {
		t.Errorf("domainStatusLabel(0) = %q, want active", got)
	}
	if got := domainStatusLabel(1); got != "suspended" {
		t.Errorf("domainStatusLabel(1) = %q, want suspended", got)
	}
}

func TestParseDomainUpdateArgs(t *testing.T) {
	args := []string{"--status=suspended", "--max-users=50", "--plus-addressing=off", "--mta-sts=on"}
	opts, err := parseDomainUpdateArgs(args)
	if err != nil {
		t.Fatalf("parseDomainUpdateArgs failed: %v", err)
	}
	assertUpdateOpts(t, opts)
}

func assertUpdateOpts(t *testing.T, opts domainUpdateOpts) {
	if opts.status == nil || *opts.status != 1 {
		t.Errorf("status = %v, want 1", opts.status)
	}
	if opts.maxUser == nil || *opts.maxUser != 50 {
		t.Errorf("maxUser = %v, want 50", opts.maxUser)
	}
	if opts.plusAddressing == nil || *opts.plusAddressing != false {
		t.Errorf("plusAddressing = %v, want false", opts.plusAddressing)
	}
	if opts.mtaSTS == nil || *opts.mtaSTS != true {
		t.Errorf("mtaSTS = %v, want true", opts.mtaSTS)
	}
}

func TestParseDomainUpdateArgsBad(t *testing.T) {
	bad := []string{"--unknown=flag"}
	if parseErr := checkBadUpdateArgs(bad); parseErr == nil {
		t.Error("parseDomainUpdateArgs should fail on unknown option")
	}
}

func checkBadUpdateArgs(args []string) error {
	var opts domainUpdateOpts
	return parseDomainUpdateFlag(args[0], &opts)
}

func TestParseHostPort(t *testing.T) {
	h, p, err := parseHostPort("mail.example.com:2525")
	if err != nil || h != "mail.example.com" || p != 2525 {
		t.Errorf("parseHostPort(with port) = (%s, %d, %v)", h, p, err)
	}

	h2, p2, err2 := parseHostPort("mail.example.com")
	if err2 != nil || h2 != "mail.example.com" || p2 != 587 {
		t.Errorf("parseHostPort(default) = (%s, %d, %v)", h2, p2, err2)
	}
}

func TestParseBrandingArgs(t *testing.T) {
	args := []string{"--name=Acme Mail", "--logo=https://example.com/logo.png", "--color=#0055ff"}
	b := parseBrandingArgs(args)
	if b.AppName != "Acme Mail" || b.LogoURL != "https://example.com/logo.png" || b.PrimaryColor != "#0055ff" {
		t.Errorf("parseBrandingArgs = %+v", b)
	}
}

func TestParseDefaultsArgs(t *testing.T) {
	args := []string{"--quota=1048576", "--lang=tr"}
	cd := parseDefaultsArgs(args)
	if cd.User.SendKB == nil || *cd.User.SendKB != 1048576 {
		t.Errorf("SendKB = %v, want 1048576", cd.User.SendKB)
	}
	if cd.User.Lang == nil || *cd.User.Lang != "tr" {
		t.Errorf("Lang = %v, want tr", cd.User.Lang)
	}
}

func TestApplyDomainUpdateOpts(t *testing.T) {
	upd := directory.DomainUpdate{Status: 0, MaxUser: 10, PlusAddressing: true, MTASTSEnabled: false}
	st := 1
	mu := int64(20)
	pa := false
	ms := true
	applyDomainUpdateOpts(&upd, domainUpdateOpts{
		status:         &st,
		maxUser:        &mu,
		plusAddressing: &pa,
		mtaSTS:         &ms,
	})
	if upd.Status != 1 || upd.MaxUser != 20 || upd.PlusAddressing != false || upd.MTASTSEnabled != true {
		t.Errorf("applyDomainUpdateOpts result: %+v", upd)
	}
}

func TestParseGatewayFlags(t *testing.T) {
	var gw directory.SMTPGateway
	args := []string{"--user=postmaster", "--password=secret", "--encryption=tls"}
	remove := parseGatewayFlags(args, &gw)
	if remove {
		t.Error("parseGatewayFlags wanted false for delete")
	}
	if gw.Username != "postmaster" || gw.Password != "secret" || gw.Encryption != "tls" {
		t.Errorf("gw = %+v", gw)
	}

	delArgs := []string{"--delete"}
	if !parseGatewayFlags(delArgs, &gw) {
		t.Error("parseGatewayFlags wanted true for delete")
	}
}
