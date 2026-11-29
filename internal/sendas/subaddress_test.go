package sendas

import (
	"path/filepath"
	"testing"

	"hermex/internal/directory"
)

func TestSubaddressResolve(t *testing.T) {
	accs := testAccounts(t)

	tests := []struct {
		name       string
		caller     string
		want       string
		wantRepr   string
		wantSender string
		wantGrant  Grant
	}{
		{
			name:       "own base with tag",
			caller:     caller,
			want:       "alice+shopping@hermex.test",
			wantRepr:   "alice+shopping@hermex.test",
			wantSender: "alice+shopping@hermex.test",
			wantGrant:  GrantOwn,
		},
		{
			name:       "delegated send-as with tag",
			caller:     caller,
			want:       "team+support@hermex.test",
			wantRepr:   "team+support@hermex.test",
			wantSender: "team+support@hermex.test",
			wantGrant:  GrantSendAs,
		},
		{
			name:       "delegated on-behalf with tag",
			caller:     caller,
			want:       "desk+urgent@hermex.test",
			wantRepr:   "desk+urgent@hermex.test",
			wantSender: caller,
			wantGrant:  GrantOnBehalf,
		},
		{
			name:       "unauthorized target with tag",
			caller:     caller,
			want:       "cold+tag@hermex.test",
			wantRepr:   "",
			wantSender: "",
			wantGrant:  GrantNone,
		},
		{
			name:       "unknown target with tag",
			caller:     caller,
			want:       "nobody+tag@hermex.test",
			wantRepr:   "",
			wantSender: "",
			wantGrant:  GrantNone,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotRepr, gotSender, gotGrant := Resolve(accs, tt.caller, tt.want)
			if gotRepr != tt.wantRepr || gotSender != tt.wantSender || gotGrant != tt.wantGrant {
				t.Errorf("Resolve(%q, %q) = (%q, %q, %v), want (%q, %q, %v)",
					tt.caller, tt.want, gotRepr, gotSender, gotGrant, tt.wantRepr, tt.wantSender, tt.wantGrant)
			}
		})
	}
}

func TestSubaddressAllows(t *testing.T) {
	accs := testAccounts(t)

	if !Allows(accs, caller, "alice+tag@hermex.test") {
		t.Error("Allows own address with tag = false, want true")
	}
	if !Allows(accs, caller, "team+tag@hermex.test") {
		t.Error("Allows delegated send-as with tag = false, want true")
	}
	if !Allows(accs, caller, "desk+tag@hermex.test") {
		t.Error("Allows delegated on-behalf with tag = false, want true")
	}
	if Allows(accs, caller, "cold+tag@hermex.test") {
		t.Error("Allows unauthorized target with tag = true, want false")
	}
	if Allows(accs, caller, "nobody+tag@hermex.test") {
		t.Error("Allows unknown target with tag = true, want false")
	}
}

func TestSubaddressOwnAlias(t *testing.T) {
	aliasMbox := filepath.Join(t.TempDir(), "alice-mbox")
	base := directory.StaticAccounts{
		"alice@hermex.test":       {MailboxPath: aliasMbox},
		"alice-alias@hermex.test": {MailboxPath: aliasMbox},
	}
	accs := aliasAccounts{
		StaticAccounts: base,
		ids:            []string{"alice@hermex.test", "alice-alias@hermex.test"},
	}

	gotRepr, gotSender, gotGrant := Resolve(accs, "alice@hermex.test", "alice-alias+finance@hermex.test")
	if gotGrant != GrantOwn || gotRepr != "alice-alias+finance@hermex.test" || gotSender != "alice-alias+finance@hermex.test" {
		t.Errorf("Resolve alias+tag = (%q, %q, %v), want (%q, %q, GrantOwn)",
			gotRepr, gotSender, gotGrant, "alice-alias+finance@hermex.test", "alice-alias+finance@hermex.test")
	}

	if !Allows(accs, "alice@hermex.test", "alice-alias+finance@hermex.test") {
		t.Error("Allows(alice-alias+finance@hermex.test) = false, want true")
	}
}
