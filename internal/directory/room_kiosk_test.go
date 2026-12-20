package directory

import (
	"testing"
	"time"
)

// TestRoomKioskSettingsAndValidation checks defaults, persistence, and invalid bounds rejection.
func TestRoomKioskSettingsAndValidation(t *testing.T) {
	d, db := freshDirectory(t)
	if _, err := db.Exec(`DELETE FROM room_kiosk_settings`); err != nil {
		t.Fatalf("clean room_kiosk_settings: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(`DELETE FROM room_kiosk_settings`); err != nil {
			t.Errorf("cleanup room_kiosk_settings: %v", err)
		}
	})
	def, found, err := d.GetRoomKioskSettings()
	mustNoErr(t, "GetRoomKioskSettings default", err)
	wantEq(t, "default found", found, false)
	wantEq(t, "default checkin open", def.DefaultCheckinOpenMin, DefaultRoomCheckinOpenMin)

	bad := def
	bad.DefaultCheckinOpenMin = 0
	wantErr(t, "zero checkin open rejected", d.SetRoomKioskSettings(bad))

	bad = def
	bad.CateringNotifyEmail = "not-an-email"
	wantErr(t, "invalid notify email rejected", d.SetRoomKioskSettings(bad))

	good := def
	good.DefaultAutoReleaseMin = 20
	good.CateringNotifyEmail = "catering@hermex.test"
	mustNoErr(t, "SetRoomKioskSettings", d.SetRoomKioskSettings(good))

	loaded, found, err := d.GetRoomKioskSettings()
	mustNoErr(t, "GetRoomKioskSettings saved", err)
	wantEq(t, "saved found", found, true)
	wantEq(t, "saved auto release", loaded.DefaultAutoReleaseMin, 20)
	wantEq(t, "saved notify email", loaded.CateringNotifyEmail, "catering@hermex.test")
}

// TestRoomKioskConfigSlugTokenAndPIN verifies slug uniqueness, token rotation, and PIN hashing.
func TestRoomKioskConfigSlugTokenAndPIN(t *testing.T) {
	d, db := freshDirectory(t)
	t.Cleanup(func() {
		if _, err := db.Exec(`DELETE FROM room_kiosk_configs WHERE room_email IN ('boardroom@hermex.test', 'other@hermex.test')`); err != nil {
			t.Errorf("cleanup room_kiosk_configs: %v", err)
		}
	})
	pinHash, err := HashRoomKioskPIN("4321")
	mustNoErr(t, "HashRoomKioskPIN", err)
	wantEq(t, "verify right PIN", VerifyRoomKioskPIN(pinHash, "4321"), true)
	wantEq(t, "reject wrong PIN", VerifyRoomKioskPIN(pinHash, "9999"), false)
	_, badPinErr := HashRoomKioskPIN("12a")
	wantErr(t, "non-digit PIN rejected", badPinErr)

	cfg, err := d.UpsertRoomKioskConfig(RoomKioskConfig{
		RoomEmail:                "boardroom@hermex.test",
		Slug:                     "boardroom-a",
		KioskEnabled:             true,
		PINHash:                  pinHash,
		LocationLabel:            "Main Wing",
		Floor:                    "3",
		Building:                 "HQ",
		BuiltInAmenities:         []string{"tv", "whiteboard"},
		LinkedEquipment:          []string{"PROJECTOR-1@hermex.test"},
		CheckinRequired:          true,
		HidePrivateSubjects:      true,
		NotifyOrganizerOnRelease: true,
	})
	mustNoErr(t, "UpsertRoomKioskConfig", err)
	wantEq(t, "has pin", cfg.HasPIN, true)
	wantEq(t, "token length", len(cfg.KioskToken), 64)
	wantEq(t, "linked equipment lower", cfg.LinkedEquipment[0], "projector-1@hermex.test")

	bySlug, found, err := d.GetRoomKioskConfigBySlug("boardroom-a")
	mustNoErr(t, "GetRoomKioskConfigBySlug", err)
	wantEq(t, "found by slug", found, true)
	wantEq(t, "slug email", bySlug.RoomEmail, "boardroom@hermex.test")

	_, dupErr := d.UpsertRoomKioskConfig(RoomKioskConfig{RoomEmail: "other@hermex.test", Slug: "boardroom-a"})
	wantErr(t, "duplicate slug rejected", dupErr)

	rotated, ok, err := d.RotateRoomKioskToken("boardroom@hermex.test")
	mustNoErr(t, "RotateRoomKioskToken", err)
	wantEq(t, "rotated ok", ok, true)
	wantEq(t, "rotated differs", rotated != cfg.KioskToken, true)
}

// TestRoomKioskCheckinAndAutoReleaseClaim proves atomic single-winner auto-release claiming.
func TestRoomKioskCheckinAndAutoReleaseClaim(t *testing.T) {
	d, db := freshDirectory(t)
	t.Cleanup(func() {
		if _, err := db.Exec(`DELETE FROM room_meeting_checkins WHERE ical_uid = 'uid-claim-1'`); err != nil {
			t.Errorf("cleanup room_meeting_checkins: %v", err)
		}
	})
	occStart := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC).Unix()
	rec := RoomMeetingCheckin{
		RoomEmail:       "boardroom@hermex.test",
		ICalUID:         "uid-claim-1",
		OccurrenceStart: occStart,
		OccurrenceEnd:   occStart + 1800,
		OrganizerEmail:  "alice@hermex.test",
		Subject:         "Standup",
	}
	won1, err := d.TryClaimRoomAutoRelease(rec)
	mustNoErr(t, "first claim", err)
	wantEq(t, "first claim wins", won1, true)

	won2, err := d.TryClaimRoomAutoRelease(rec)
	mustNoErr(t, "second claim", err)
	wantEq(t, "second claim loses", won2, false)

	got, found, err := d.GetRoomMeetingCheckin("boardroom@hermex.test", "uid-claim-1", occStart)
	mustNoErr(t, "GetRoomMeetingCheckin", err)
	wantEq(t, "checkin found", found, true)
	wantEq(t, "checkin status", got.Status, RoomCheckinStatusReleased)
}

// TestRoomKioskCatalogAndServiceRequests covers catalog CRUD, request creation, and auto-cancel.
func TestRoomKioskCatalogAndServiceRequests(t *testing.T) {
	d, db := freshDirectory(t)
	t.Cleanup(func() {
		if _, err := db.Exec(`DELETE FROM room_service_requests WHERE ical_uid = 'uid-svc-1'`); err != nil {
			t.Errorf("cleanup room_service_requests: %v", err)
		}
	})
	itemID, err := d.CreateCateringCatalogItem(CateringCatalogItem{
		Name:     "Coffee Carafe",
		Category: "beverage",
		Unit:     "pot",
		Active:   true,
	})
	mustNoErr(t, "CreateCateringCatalogItem", err)
	items, err := d.ListCateringCatalogItems(0, true)
	mustNoErr(t, "ListCateringCatalogItems", err)
	wantEq(t, "catalog len", len(items), 1)
	wantEq(t, "catalog id", items[0].ID, itemID)

	occStart := int64(1766224800)
	reqID, err := d.CreateRoomServiceRequest(RoomServiceRequest{
		RoomEmail:       "boardroom@hermex.test",
		ICalUID:         "uid-svc-1",
		OccurrenceStart: occStart,
		RequesterEmail:  "alice@hermex.test",
		RequestType:     RoomServiceTypeCatering,
		CateringItemID:  itemID,
		ItemName:        "Coffee Carafe",
		Quantity:        2,
		NotifyEmail:     "kitchen@hermex.test",
	})
	mustNoErr(t, "CreateRoomServiceRequest", err)
	wantEq(t, "reqID > 0", reqID > 0, true)

	_, badQtyErr := d.CreateRoomServiceRequest(RoomServiceRequest{
		RoomEmail:   "boardroom@hermex.test",
		RequestType: RoomServiceTypeCatering,
		Quantity:    0,
	})
	wantErr(t, "zero quantity rejected", badQtyErr)

	cancelled, err := d.AutoCancelRoomServiceRequestsForOccurrence("boardroom@hermex.test", "uid-svc-1", occStart)
	mustNoErr(t, "AutoCancelRoomServiceRequestsForOccurrence", err)
	wantEq(t, "cancelled count", len(cancelled), 1)
	wantEq(t, "cancelled status", cancelled[0].Status, RoomServiceStatusAutoCancelled)

	again, err := d.AutoCancelRoomServiceRequestsForOccurrence("boardroom@hermex.test", "uid-svc-1", occStart)
	mustNoErr(t, "second auto-cancel", err)
	wantEq(t, "second auto-cancel empty", len(again), 0)

	deleted, err := d.DeleteCateringCatalogItem(itemID)
	mustNoErr(t, "DeleteCateringCatalogItem", err)
	wantEq(t, "deleted ok", deleted, true)
}
