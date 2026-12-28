package directory

import (
	"errors"
	"testing"
)

func TestTeamOOOSettingsValidationAndRoundTrip(t *testing.T) {
	assertTeamOOOBounds(t)
	assertTeamOOORoundTrip(t)
}

func assertTeamOOOBounds(t *testing.T) {
	t.Helper()
	def := DefaultTeamOOOSettings()
	if err := ValidateTeamOOOSettings(def); err != nil {
		t.Fatalf("DefaultTeamOOOSettings invalid: %v", err)
	}
	badWin := def
	badWin.MaxWindowDays = 2
	if err := ValidateTeamOOOSettings(badWin); err == nil {
		t.Fatal("expected error for max_window_days=2")
	}
	badMembers := def
	badMembers.MaxMembers = 0
	if err := ValidateTeamOOOSettings(badMembers); err == nil {
		t.Fatal("expected error for max_members=0")
	}
	badLeave := def
	badLeave.MaxLeaveDays = 400
	if err := ValidateTeamOOOSettings(badLeave); err == nil {
		t.Fatal("expected error for max_leave_days=400")
	}
}

func assertTeamOOORoundTrip(t *testing.T) {
	t.Helper()
	dir := NewSQL(openTestDB(t))
	cleanTeamOOOTables(t, dir)
	t.Cleanup(func() { cleanTeamOOOTables(t, dir) })

	want := TeamOOOSettings{
		Enabled:                 false,
		RequireManagerApproval:  false,
		AutoCreateCalendarEvent: true,
		AutoEnableOOF:           true,
		ShowWorkingElsewhere:    false,
		MaxWindowDays:           30,
		MaxMembers:              25,
		MaxLeaveDays:            14,
	}
	if err := dir.SetTeamOOOSettings(want); err != nil {
		t.Fatalf("SetTeamOOOSettings: %v", err)
	}
	got, found, err := dir.GetTeamOOOSettings()
	if err != nil || !found || got.MaxWindowDays != 30 || !got.AutoEnableOOF || got.ShowWorkingElsewhere {
		t.Fatalf("GetTeamOOOSettings = (%+v, %v, %v)", got, found, err)
	}
}

func TestLeaveRequestLifecycleAndValidation(t *testing.T) {
	dir := NewSQL(openTestDB(t))
	cleanTeamOOOTables(t, dir)
	t.Cleanup(func() { cleanTeamOOOTables(t, dir) })

	if _, err := dir.CreateLeaveRequest(LeaveRequest{
		DomainID: 1, UserEmail: "alice@acme.test", LeaveType: "vacation",
		StartDate: "2026-08-10", EndDate: "2026-08-05",
	}, 30); err == nil {
		t.Fatal("expected error when end_date precedes start_date")
	}
	if _, err := dir.CreateLeaveRequest(LeaveRequest{
		DomainID: 1, UserEmail: "alice@acme.test", LeaveType: "bogus",
		StartDate: "2026-08-01", EndDate: "2026-08-02",
	}, 30); err == nil {
		t.Fatal("expected error for invalid leave_type")
	}
	created, err := dir.CreateLeaveRequest(LeaveRequest{
		DomainID: 1, UserEmail: "alice@acme.test", ApproverEmail: "boss@acme.test",
		LeaveType: "vacation", StartDate: "2026-08-01", EndDate: "2026-08-05", Reason: "Holiday",
	}, 30)
	if err != nil || created.Status != LeaveStatusPending {
		t.Fatalf("CreateLeaveRequest = (%+v, %v)", created, err)
	}
	assertLeaveTransitions(t, dir, created.ID)
}

func assertLeaveTransitions(t *testing.T, dir *SQLDirectory, id int64) {
	t.Helper()
	if err := dir.SetLeaveCalendarEventID(id, 42); err != nil {
		t.Fatalf("SetLeaveCalendarEventID: %v", err)
	}
	approved, found, err := dir.DecideLeaveRequest(id, LeaveStatusApproved, "boss@acme.test", "OK")
	if err != nil || !found || approved.Status != LeaveStatusApproved || approved.CalendarEventID != 42 {
		t.Fatalf("approve = (%+v, %v, %v)", approved, found, err)
	}
	if _, found, err := dir.DecideLeaveRequest(id, LeaveStatusRejected, "boss@acme.test", "No"); !found || !errors.Is(err, ErrLeaveInvalidState) {
		t.Fatalf("re-decide approved = (found=%v, err=%v), want ErrLeaveInvalidState", found, err)
	}
	assertLeaveCancelAndList(t, dir, id)
}

func assertLeaveCancelAndList(t *testing.T, dir *SQLDirectory, id int64) {
	t.Helper()
	cancelled, found, err := dir.DecideLeaveRequest(id, LeaveStatusCancelled, "alice@acme.test", "Plans changed")
	if err != nil || !found || cancelled.Status != LeaveStatusCancelled {
		t.Fatalf("cancel = (%+v, %v, %v)", cancelled, found, err)
	}
	list, err := dir.ListLeaveRequests(LeaveRequestFilter{DomainID: 1, StartDate: "2026-08-03", EndDate: "2026-08-04"})
	if err != nil || len(list) != 1 {
		t.Fatalf("ListLeaveRequests = (%d, %v), want 1", len(list), err)
	}
}

func cleanTeamOOOTables(t *testing.T, dir *SQLDirectory) {
	t.Helper()
	for _, stmt := range []string{`DELETE FROM leave_requests`, `DELETE FROM team_ooo_settings`} {
		if _, err := dir.db.Exec(stmt); err != nil {
			t.Fatalf("clean %s: %v", stmt, err)
		}
	}
}
