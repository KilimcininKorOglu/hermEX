package directory

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	"hermex/internal/holidays"
)

func TestHolidayPacksSeedCRUDAndOverrides(t *testing.T) {
	db := openTestDB(t)
	dir := NewSQL(db)
	mustNoErr(t, "EnsureSchema", dir.EnsureSchema())

	packs, err := dir.ListHolidayPacks(false)
	mustNoErr(t, "ListHolidayPacks", err)
	if len(packs) < 20 {
		t.Fatalf("seeded packs = %d, want >= 20", len(packs))
	}

	domName := "hol-test.example"
	userEmail := "hol-user@" + domName
	t.Cleanup(func() { cleanupHolidayFixtures(t, db, dir, userEmail, domName) })

	domID, err := dir.CreateDomain(domName, t.TempDir())
	mustNoErr(t, "CreateDomain", err)
	_, err = dir.CreateUser(userEmail, "SecretPass!1", t.TempDir())
	mustNoErr(t, "CreateUser", err)

	assertBuiltinDisablePersists(t, dir)
	assertCustomPackAndUserResolution(t, dir, domID, userEmail)
}

func cleanupHolidayFixtures(t *testing.T, db *sql.DB, dir *SQLDirectory, userEmail, domName string) {
	t.Helper()
	for _, q := range []struct {
		sql string
		arg string
	}{
		{`DELETE FROM holiday_packs WHERE code = ?`, "ZZ-TST"},
		{`DELETE FROM users WHERE username = ?`, userEmail},
		{`DELETE FROM domains WHERE domainname = ?`, domName},
	} {
		if _, err := db.Exec(q.sql, q.arg); err != nil {
			t.Logf("cleanup %s: %v", q.sql, err)
		}
	}
	enable := true
	if _, _, err := dir.UpdateHolidayPack("DE", HolidayPackUpdate{Enabled: &enable}); err != nil {
		t.Logf("restore DE: %v", err)
	}
}

func assertBuiltinDisablePersists(t *testing.T, dir *SQLDirectory) {
	t.Helper()
	disable := false
	de, found, err := dir.UpdateHolidayPack("DE", HolidayPackUpdate{Enabled: &disable})
	mustNoErr(t, "disable DE", err)
	if !found || de.Enabled {
		t.Fatalf("expected DE disabled, got (%+v, %v)", de, found)
	}
	mustNoErr(t, "EnsureSchema rerun", dir.EnsureSchema())
	deAfter, found, err := dir.GetHolidayPack("DE")
	mustNoErr(t, "GetHolidayPack DE", err)
	if !found || deAfter.Enabled {
		t.Fatalf("EnsureSchema overwrote disabled DE: %+v", deAfter)
	}
	if _, err := dir.DeleteHolidayPack("TR"); !errors.Is(err, ErrHolidayPackBuiltin) {
		t.Fatalf("DeleteHolidayPack(TR) err = %v, want ErrHolidayPackBuiltin", err)
	}
}

func assertCustomPackAndUserResolution(t *testing.T, dir *SQLDirectory, domID int64, userEmail string) {
	t.Helper()
	rawICS := []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:zz1@test\r\nDTSTART;VALUE=DATE:20260701\r\nDTEND;VALUE=DATE:20260702\r\nSUMMARY:ZZ Day\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
	evs, err := holidays.ParseICS("ZZ-TST", rawICS)
	mustNoErr(t, "ParseICS", err)
	p1, err := dir.ImportHolidayPack(holidays.Pack{Code: "ZZ-TST", Name: "ZZ Holidays"}, evs)
	mustNoErr(t, "ImportHolidayPack v1", err)
	p2, err := dir.ImportHolidayPack(holidays.Pack{Code: "ZZ-TST", Name: "ZZ Holidays v2"}, evs)
	mustNoErr(t, "ImportHolidayPack v2", err)
	if p2.Version <= p1.Version {
		t.Fatalf("expected version bump on re-import: v1=%d v2=%d", p1.Version, p2.Version)
	}

	mustNoErr(t, "SetDomainHolidayPacks", dir.SetDomainHolidayPacks(domID, []DomainHolidayPack{{PackCode: "TR", Color: "#112233"}}))
	mustNoErr(t, "hide TR for user", dir.SetUserHolidaySubscription(userEmail, "TR", false, ""))
	mustNoErr(t, "enable ZZ-TST for user", dir.SetUserHolidaySubscription(userEmail, "ZZ-TST", true, "#445566"))

	eff, err := dir.EffectiveHolidayPacksForUser(userEmail)
	mustNoErr(t, "EffectiveHolidayPacksForUser", err)
	assertUserHolidayOverride(t, eff)

	deleted, err := dir.DeleteHolidayPack("ZZ-TST")
	mustNoErr(t, "DeleteHolidayPack custom", err)
	if !deleted {
		t.Fatalf("expected custom pack deleted")
	}
}

func assertUserHolidayOverride(t *testing.T, eff []UserHolidayPack) {
	t.Helper()
	trPack := findUserHolidayPack(eff, "TR")
	zzPack := findUserHolidayPack(eff, "ZZ-TST")
	if !trPack.IsDefault || trPack.Subscribed || !trPack.HasUserSet {
		t.Fatalf("unexpected TR override state: %+v", trPack)
	}
	if !zzPack.Subscribed || !strings.EqualFold(zzPack.Color, "#445566") {
		t.Fatalf("unexpected ZZ-TST state: %+v", zzPack)
	}
}

func findUserHolidayPack(eff []UserHolidayPack, code string) UserHolidayPack {
	for i := range eff {
		if eff[i].Code == code {
			return eff[i]
		}
	}
	return UserHolidayPack{}
}
