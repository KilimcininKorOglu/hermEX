package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestSecurityTxtCLIFlags(t *testing.T) {
	base := directory.DefaultSecurityTxtPolicy(0)
	fs := newCLIFlagSet("set-security-txt")
	f := bindSecTxtCLISetFlags(fs)
	if err := fs.Parse([]string{
		"--enabled=on", "--sign-mode=unsigned", "--contacts=mailto:sec@hermex.test,https://hermex.test/sec",
		"--expires=2027-06-30T00:00:00Z", "--languages=en, tr", "--ext=Hiring-Team:AppSec",
	}); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	got, err := applySecTxtCLIFlags(base, f)
	if err != nil {
		t.Fatalf("applySecTxtCLIFlags: %v", err)
	}
	assertParsedSecTxtFlags(t, got)
}

func assertParsedSecTxtFlags(t *testing.T, got directory.SecurityTxtPolicy) {
	t.Helper()
	if !got.Enabled || len(got.Contacts) != 2 || got.PreferredLanguages != "en, tr" || len(got.ExtFields) != 1 {
		t.Fatalf("unexpected parsed policy: %+v", got)
	}
	badFS := newCLIFlagSet("set-security-txt")
	badF := bindSecTxtCLISetFlags(badFS)
	if err := badFS.Parse([]string{"--expires=not-a-timestamp"}); err != nil {
		t.Fatalf("parse bad flags: %v", err)
	}
	if _, err := applySecTxtCLIFlags(directory.DefaultSecurityTxtPolicy(0), badF); err == nil {
		t.Fatal("expected invalid --expires error")
	}
}
