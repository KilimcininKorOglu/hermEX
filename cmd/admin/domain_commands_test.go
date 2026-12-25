package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestDomainCommandsRegistered(t *testing.T) {
	expected := []string{
		"list-domains", "show-domain", "update-domain", "set-domain-homeserver", "delete-domain",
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
	args := []string{"--status=suspended", "--homeserver=3", "--max-users=50", "--plus-addressing=off", "--mta-sts=on", "--wkd=on"}
	opts, err := parseDomainUpdateArgs(args)
	if err != nil {
		t.Fatalf("parseDomainUpdateArgs failed: %v", err)
	}
	assertUpdateOpts(t, opts)
	if opts.homeserver == nil || *opts.homeserver != 3 {
		t.Errorf("homeserver = %v, want 3", opts.homeserver)
	}
	if _, badErr := parseDomainUpdateArgs([]string{"--homeserver=256"}); badErr == nil {
		t.Fatal("expected out-of-range --homeserver=256 to fail")
	}
}

func assertBoolOpt(t *testing.T, name string, got *bool, want bool) {
	t.Helper()
	if got == nil || *got != want {
		t.Errorf("%s = %v, want %t", name, got, want)
	}
}

func assertUpdateOpts(t *testing.T, opts domainUpdateOpts) {
	t.Helper()
	if opts.status == nil || *opts.status != 1 {
		t.Errorf("status = %v, want 1", opts.status)
	}
	if opts.maxUser == nil || *opts.maxUser != 50 {
		t.Errorf("maxUser = %v, want 50", opts.maxUser)
	}
	assertBoolOpt(t, "plusAddressing", opts.plusAddressing, false)
	assertBoolOpt(t, "mtaSTS", opts.mtaSTS, true)
	assertBoolOpt(t, "wkd", opts.wkd, true)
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
	args := []string{"--name=Acme Mail", "--logo=https://example.com/logo.png", "--color=#0055ff", "--footer=Acme"}
	var b directory.DomainBranding
	if err := parseBrandingOptions(args, &b); err != nil {
		t.Fatalf("parseBrandingOptions failed: %v", err)
	}
	if b.AppName != "Acme Mail" || b.LogoURL != "https://example.com/logo.png" || b.PrimaryColor != "#0055ff" || b.FooterText != "Acme" {
		t.Errorf("parseBrandingOptions = %+v", b)
	}
	if err := parseBrandingOptions([]string{"--unknown=x"}, &b); err == nil {
		t.Error("parseBrandingOptions should fail on unknown option")
	}
}

func TestParseDefaultsArgs(t *testing.T) {
	var cd directory.CreateDefaults
	args := []string{"--quota=1024", "--lang=tr"}
	if err := parseDefaultsOptions(args, &cd); err != nil {
		t.Fatalf("parseDefaultsOptions failed: %v", err)
	}
	if cd.User.StorageKB == nil || *cd.User.StorageKB != 1024*1024 {
		t.Errorf("StorageKB = %v, want %d", cd.User.StorageKB, 1024*1024)
	}
	if cd.User.Lang == nil || *cd.User.Lang != "tr" {
		t.Errorf("Lang = %v, want tr", cd.User.Lang)
	}
}

func TestParseDefaultsArgsRejectsInvalid(t *testing.T) {
	for _, bad := range [][]string{{"--storage-mb=-1"}, {"--quota=abc"}, {"--bogus=1"}} {
		var cd directory.CreateDefaults
		if err := parseDefaultsOptions(bad, &cd); err == nil {
			t.Errorf("parseDefaultsOptions(%v) succeeded with %+v, want error", bad, cd)
		}
	}
}

func TestParseDomainUpdateStrictValidation(t *testing.T) {
	opts, err := parseDomainUpdateArgs([]string{"--plus-addressing=true", "--mta-sts=no"})
	if err != nil {
		t.Fatalf("parseDomainUpdateArgs failed: %v", err)
	}
	if opts.plusAddressing == nil || !*opts.plusAddressing {
		t.Errorf("plusAddressing = %v, want true", opts.plusAddressing)
	}
	if opts.mtaSTS == nil || *opts.mtaSTS {
		t.Errorf("mtaSTS = %v, want false", opts.mtaSTS)
	}
	for _, bad := range [][]string{{"--status=bogus"}, {"--plus-addressing=maybe"}, {"--mta-sts=yep"}, {"--max-users=-1"}} {
		if got, bErr := parseDomainUpdateArgs(bad); bErr == nil {
			t.Errorf("parseDomainUpdateArgs(%v) = %+v, want error", bad, got)
		}
	}
}

func TestParseHostPortAndGatewayStrict(t *testing.T) {
	for _, bad := range []string{"", "--disable", "mail.example.com:99999", "mail.example.com:0", ":587"} {
		if h, p, err := parseHostPort(bad); err == nil {
			t.Errorf("parseHostPort(%q) = (%q, %d), want error", bad, h, p)
		}
	}
	stored := directory.SMTPGateway{Enabled: true, Host: "smtp.example.com", Port: 587, Username: "u", Password: "secret"}
	gw, remove, err := applyGatewayUpdateArgs(stored, true, []string{"--disable"})
	if err != nil || remove || gw.Enabled || gw.Host != "smtp.example.com" || gw.Password != "secret" {
		t.Fatalf("flag-only gateway update = (%+v, remove=%t, err=%v)", gw, remove, err)
	}
	if gwBad, remBad, bErr := applyGatewayUpdateArgs(directory.SMTPGateway{}, false, []string{"--disable"}); bErr == nil {
		t.Errorf("flag-only gateway update without existing gateway succeeded with (%+v, %t), want error", gwBad, remBad)
	}
}

func TestApplyDomainUpdateOpts(t *testing.T) {
	upd := directory.DomainUpdate{Status: 0, MaxUser: 10, PlusAddressing: true, MTASTSEnabled: false}
	st := 1
	mu := int64(20)
	pa := false
	ms := true
	wkd := true
	applyDomainUpdateOpts(&upd, domainUpdateOpts{
		status:         &st,
		maxUser:        &mu,
		plusAddressing: &pa,
		mtaSTS:         &ms,
		wkd:            &wkd,
	})
	if upd.Status != 1 || upd.MaxUser != 20 || upd.PlusAddressing != false || upd.MTASTSEnabled != true || upd.WKDEnabled != true {
		t.Errorf("applyDomainUpdateOpts result: %+v", upd)
	}
}

func TestParseGatewayFlags(t *testing.T) {
	var gw directory.SMTPGateway
	args := []string{"--user=postmaster", "--password=secret", "--encryption=tls"}
	remove, err := parseGatewayOptions(args, &gw)
	if err != nil || remove {
		t.Fatalf("parseGatewayOptions = (%t, %v), want (false, nil)", remove, err)
	}
	if gw.Username != "postmaster" || gw.Password != "secret" || gw.Encryption != "tls" {
		t.Errorf("gw = %+v", gw)
	}

	delArgs := []string{"--delete"}
	if rem, dErr := parseGatewayOptions(delArgs, &gw); dErr != nil || !rem {
		t.Errorf("parseGatewayOptions delete = (%t, %v), want (true, nil)", rem, dErr)
	}
	if remBad, uErr := parseGatewayOptions([]string{"--bogus=1"}, &gw); uErr == nil {
		t.Errorf("parseGatewayOptions should fail on unknown option, got remove=%t", remBad)
	}
}

func TestApplyCannedOptions(t *testing.T) {
	cr := directory.CannedResponse{DomainID: 1}
	err := applyCannedOptions(&cr, []string{
		"--name=Greeting", "--category=Support", "--shortcut=/hi",
		"--subject=Hello {first_name}", "--body=<p>Hi</p>", "--html",
		"--scope=team", "--owner=alice@one.test", "--workspaces=ws_1,ws_2",
		"--to=a@one.test,b@one.test", "--cc=c@one.test", "--bcc=d@one.test",
	})
	if err != nil {
		t.Fatalf("applyCannedOptions: %v", err)
	}
	if cr.Name != "Greeting" || cr.Shortcut != "hi" || !cr.IsHTML {
		t.Errorf("core fields = %+v", cr)
	}
	if cr.Scope != "team" || len(cr.WorkspaceIDs) != 2 || len(cr.DefaultTo) != 2 {
		t.Errorf("extended fields = %+v", cr)
	}
	if err := applyCannedOptions(&cr, []string{"--unknown=1"}); err == nil {
		t.Error("expected unknown flag error")
	}
}

func TestParseCannedAttachFlagsAndFind(t *testing.T) {
	if _, ok := findCannedByID([]directory.CannedResponse{{ID: 5}}, 5); !ok {
		t.Error("findCannedByID missed id 5")
	}
	fp, nm, ferr := parseCannedAttachFlags([]string{"--file=/tmp/guide.pdf"})
	if ferr != nil || fp != "/tmp/guide.pdf" || nm != "guide.pdf" {
		t.Errorf("parseCannedAttachFlags = (%q, %q, %v)", fp, nm, ferr)
	}
	if _, _, merr := parseCannedAttachFlags([]string{"--name=x.txt"}); merr == nil {
		t.Error("expected error when --file is missing")
	}
}
