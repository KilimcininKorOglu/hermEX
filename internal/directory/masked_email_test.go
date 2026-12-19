package directory

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMaskedEmailSettingsValidationAndPersistence(t *testing.T) {
	d, _ := freshDirectory(t)
	def, found, err := d.GetMaskedEmailSettings()
	if err != nil || found {
		t.Fatalf("unexpected default settings: found=%v err=%v %+v", found, err, def)
	}
	assertMaskedSettingsBounds(t, d, def)
	want := MaskedEmailSettings{
		Enabled:            true,
		MaxPerUser:         5,
		DefaultFormat:      MaskedEmailFormatAlnum,
		AllowCustomPrefix:  true,
		AllowDomainAliases: true,
	}
	if err := d.SetMaskedEmailSettings(want); err != nil {
		t.Fatalf("SetMaskedEmailSettings: %v", err)
	}
	got, found, err := d.GetMaskedEmailSettings()
	if err != nil || !found {
		t.Fatalf("GetMaskedEmailSettings saved: found=%v err=%v", found, err)
	}
	if got.MaxPerUser != 5 || got.DefaultFormat != MaskedEmailFormatAlnum || got.UpdatedAt <= 0 {
		t.Fatalf("saved settings mismatch: %+v", got)
	}
}

func assertMaskedSettingsBounds(t *testing.T, d *SQLDirectory, def MaskedEmailSettings) {
	t.Helper()
	if !def.Enabled || def.MaxPerUser != DefaultMaskedEmailMaxPerUser {
		t.Fatalf("unexpected default values: %+v", def)
	}
	bad := def
	bad.MaxPerUser = 0
	if err := d.SetMaskedEmailSettings(bad); err == nil {
		t.Fatal("expected rejection for max_per_user=0")
	}
	bad = def
	bad.DefaultFormat = "emoji"
	if err := d.SetMaskedEmailSettings(bad); err == nil {
		t.Fatal("expected rejection for unsupported default_format")
	}
}

func TestMaskedEmailLifecycleRoutingLoginAndTombstone(t *testing.T) {
	d, _ := freshDirectory(t)
	root := t.TempDir()
	domID, _, _ := seedDomainOnDisk(t, d, root, "mask.test")
	seedUser(t, d, root, "alice@mask.test", "CorrectHorseBattery1!")
	seedUser(t, d, root, "bob@mask.test", "CorrectHorseBattery2!")
	if _, err := d.CreateDomainAlias("m-alias.test", domID, true, false, false, false); err != nil {
		t.Fatalf("CreateDomainAlias: %v", err)
	}
	assertMaskedDomains(t, d)
	if err := d.SetMaskedEmailSettings(MaskedEmailSettings{
		Enabled:            true,
		MaxPerUser:         2,
		DefaultFormat:      MaskedEmailFormatWords,
		AllowCustomPrefix:  true,
		AllowDomainAliases: true,
	}); err != nil {
		t.Fatalf("SetMaskedEmailSettings: %v", err)
	}
	me := assertMaskedCreateAndRoute(t, d)
	assertMaskedMuteDeleteAndCollision(t, d, me)
}

func assertMaskedDomains(t *testing.T, d *SQLDirectory) {
	t.Helper()
	domains, err := d.ListAllowedMaskedEmailDomains("alice@mask.test")
	if err != nil {
		t.Fatalf("ListAllowedMaskedEmailDomains: %v", err)
	}
	if len(domains) != 2 || domains[0] != "mask.test" || domains[1] != "m-alias.test" {
		t.Fatalf("allowed domains = %v, want [mask.test m-alias.test]", domains)
	}
}

func assertMaskedCreateAndRoute(t *testing.T, d *SQLDirectory) MaskedEmail {
	t.Helper()
	me, err := d.CreateMaskedEmail("alice@mask.test", MaskedEmailCreateRequest{
		Domain:      "m-alias.test",
		Prefix:      "shop",
		ForDomain:   "shop.example",
		Description: "Shopping",
		URL:         "https://shop.example/signup",
		CreatedBy:   "webmail",
	})
	if err != nil {
		t.Fatalf("CreateMaskedEmail: %v", err)
	}
	assertMaskedInitialRouting(t, d, me)
	return assertMaskedFirstDelivery(t, d, me)
}

func assertMaskedInitialRouting(t *testing.T, d *SQLDirectory, me MaskedEmail) {
	t.Helper()
	if !strings.HasPrefix(me.Email, "shop.") || !strings.HasSuffix(me.Email, "@m-alias.test") {
		t.Fatalf("unexpected generated email: %q", me.Email)
	}
	if me.State != MaskedEmailStatePending {
		t.Fatalf("initial state = %q, want pending", me.State)
	}
	if _, ok := d.Resolve(me.Email); !ok {
		t.Fatalf("expected active pending masked email %q to resolve", me.Email)
	}
	if _, _, ok := d.ResolveRoute(me.Email); !ok {
		t.Fatalf("expected active pending masked email %q to ResolveRoute", me.Email)
	}
	if _, ok := d.Authenticate(me.Email, "CorrectHorseBattery1!"); ok {
		t.Fatalf("masked email %q must never authenticate", me.Email)
	}
	assertIdentityContains(t, d, "alice@mask.test", me.Email, true)
}

func assertMaskedFirstDelivery(t *testing.T, d *SQLDirectory, me MaskedEmail) MaskedEmail {
	t.Helper()
	if err := d.RecordMaskedEmailMessage(me.Email, time.Now().Unix()); err != nil {
		t.Fatalf("RecordMaskedEmailMessage: %v", err)
	}
	got, found, err := d.GetMaskedEmail("alice@mask.test", me.ID)
	if err != nil || !found {
		t.Fatalf("GetMaskedEmail after delivery: found=%v err=%v", found, err)
	}
	if got.State != MaskedEmailStateEnabled || got.MessageCount != 1 {
		t.Fatalf("after first delivery: %+v", got)
	}
	if _, err := d.CreateMaskedEmail("alice@mask.test", MaskedEmailCreateRequest{
		URL: "javascript:alert(1)",
	}); !errors.Is(err, ErrMaskedEmailInvalidInput) {
		t.Fatalf("javascript URL err = %v, want ErrMaskedEmailInvalidInput", err)
	}
	return got
}

func assertMaskedMuteDeleteAndCollision(t *testing.T, d *SQLDirectory, me MaskedEmail) {
	t.Helper()
	if _, err := d.UpdateMaskedEmail("bob@mask.test", me.ID, MaskedEmailPatch{
		Description: strPtr("hijack"),
	}); !errors.Is(err, ErrMaskedEmailNotFound) {
		t.Fatalf("cross-user update err = %v, want ErrMaskedEmailNotFound", err)
	}
	muted := MaskedEmailStateDisabled
	if _, err := d.UpdateMaskedEmail("alice@mask.test", me.ID, MaskedEmailPatch{State: &muted}); err != nil {
		t.Fatalf("mute masked email: %v", err)
	}
	if _, ok := d.Resolve(me.Email); ok {
		t.Fatalf("muted masked email %q must not resolve", me.Email)
	}
	assertIdentityContains(t, d, "alice@mask.test", me.Email, false)
	assertMaskedCollisions(t, d, me.Email)
	assertMaskedQuotaAndTombstone(t, d, me)
}

func assertMaskedCollisions(t *testing.T, d *SQLDirectory, email string) {
	t.Helper()
	if err := d.CreateAlias(email, "bob@mask.test"); err == nil {
		t.Fatalf("expected alias collision rejection for masked email %q", email)
	}
	if _, err := d.CreateUser(email, "CorrectHorseBattery3!", t.TempDir()); err == nil {
		t.Fatalf("expected user collision rejection for masked email %q", email)
	}
}

func assertMaskedQuotaAndTombstone(t *testing.T, d *SQLDirectory, me MaskedEmail) {
	t.Helper()
	second, err := d.CreateMaskedEmail("alice@mask.test", MaskedEmailCreateRequest{Format: MaskedEmailFormatAlnum})
	if err != nil {
		t.Fatalf("CreateMaskedEmail second: %v", err)
	}
	if _, err := d.CreateMaskedEmail("alice@mask.test", MaskedEmailCreateRequest{}); !errors.Is(err, ErrMaskedEmailQuotaExceeded) {
		t.Fatalf("quota exceeded err = %v, want ErrMaskedEmailQuotaExceeded", err)
	}
	if _, err := d.DeleteMaskedEmail("alice@mask.test", me.ID); err != nil {
		t.Fatalf("DeleteMaskedEmail: %v", err)
	}
	enabled := MaskedEmailStateEnabled
	if _, err := d.UpdateMaskedEmail("alice@mask.test", me.ID, MaskedEmailPatch{State: &enabled}); !errors.Is(err, ErrMaskedEmailDeleted) {
		t.Fatalf("revive tombstone err = %v, want ErrMaskedEmailDeleted", err)
	}
	st, found, err := d.MaskedEmailState(me.Email)
	if err != nil || !found || st != MaskedEmailStateDeleted {
		t.Fatalf("MaskedEmailState after delete: st=%q found=%v err=%v", st, found, err)
	}
	if _, err := d.CreateMaskedEmail("alice@mask.test", MaskedEmailCreateRequest{}); err != nil {
		t.Fatalf("expected tombstone not to consume quota (second=%s): %v", second.ID, err)
	}
}

func assertIdentityContains(t *testing.T, d *SQLDirectory, login, addr string, want bool) {
	t.Helper()
	ids, err := d.Identities(login)
	if err != nil {
		t.Fatalf("Identities(%s): %v", login, err)
	}
	found := false
	for i := range ids {
		if strings.EqualFold(ids[i], addr) {
			found = true
			break
		}
	}
	if found != want {
		t.Fatalf("Identities(%s) contains %q = %v, want %v (all=%v)", login, addr, found, want, ids)
	}
}

func strPtr(s string) *string { return &s }
