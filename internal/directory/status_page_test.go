package directory

import (
	"testing"
	"time"
)

func TestStatusPageSettingsAndComponents(t *testing.T) {
	d := freshSQL(t)
	st, found, err := d.GetStatusPageSettings()
	mustNoErr(t, "default settings", err)
	wantEq(t, "default found", found, false)
	wantEq(t, "default enabled", st.Enabled, true)
	wantEq(t, "default auto off", st.AutoIncidentEnabled, false)

	bad := st
	bad.RefreshSeconds = 5
	wantErr(t, "refresh below min", d.SetStatusPageSettings(bad))

	st.Title = "HermesDNS Status"
	st.RefreshSeconds = 30
	st.AutoIncidentEnabled = true
	st.AutoIncidentThreshold = 2
	mustNoErr(t, "save settings", d.SetStatusPageSettings(st))

	got, found, err := d.GetStatusPageSettings()
	mustNoErr(t, "reload settings", err)
	wantEq(t, "settings saved", found, true)
	wantEq(t, "title saved", got.Title, "HermesDNS Status")
	wantEq(t, "auto saved", got.AutoIncidentEnabled, true)

	comps, err := d.ListStatusComponents()
	mustNoErr(t, "list seeded components", err)
	if len(comps) < 6 {
		t.Fatalf("expected >= 6 seeded components, got %d", len(comps))
	}
	mustNoErr(t, "update smtp snapshot", d.UpdateStatusComponentSnapshot("smtp", StatusCompOperational, 0, time.Now().UnixMilli()))
}

func TestStatusIncidentsLifecycleAndSnapshot(t *testing.T) {
	d := freshSQL(t)
	now := time.Now().UnixMilli()
	mustNoErr(t, "smtp up", d.UpdateStatusComponentSnapshot("smtp", StatusCompOperational, 0, now))
	mustNoErr(t, "imap up", d.UpdateStatusComponentSnapshot("imap", StatusCompOperational, 0, now))

	_, err := d.CreateStatusIncident(StatusIncidentInput{
		Kind: StatusKindMaintenance, Title: "Bad Window",
		ScheduledStart: now + 60_000, ScheduledEnd: now,
	})
	wantErr(t, "end before start rejected", err)

	inc, err := d.CreateStatusIncident(StatusIncidentInput{
		Kind: StatusKindIncident, Title: "SMTP queue delay", Status: StatusIncInvestigating,
		Impact: StatusImpactMajor, Components: []string{"smtp"}, Message: "Investigating spike",
		CreatedBy: "ops@example.test",
	})
	mustNoErr(t, "create incident", err)

	maint, err := d.CreateStatusIncident(StatusIncidentInput{
		Kind: StatusKindMaintenance, Title: "Planned upgrade", Status: StatusMaintInProgress,
		Components: []string{"imap"}, Message: "Rolling restart",
		ScheduledStart: now, ScheduledEnd: now + 3600_000, CreatedBy: "ops@example.test",
	})
	mustNoErr(t, "create maintenance", err)

	snap, err := d.BuildPublicStatusSnapshot(now)
	mustNoErr(t, "build snapshot", err)
	wantEq(t, "overall partial_outage", snap.OverallStatus, StatusCompPartialOutage)
	wantEq(t, "active incidents", len(snap.ActiveIncidents), 1)
	wantEq(t, "created_by redacted", snap.ActiveIncidents[0].CreatedBy, "")
	wantEq(t, "update created_by redacted", snap.ActiveIncidents[0].Updates[0].CreatedBy, "")
	wantEq(t, "maintenances", len(snap.Maintenances), 1)
	assertSnapshotCompStatus(t, snap, "smtp", StatusCompPartialOutage)
	assertSnapshotCompStatus(t, snap, "imap", StatusCompMaintenance)

	resolved, found, err := d.AddStatusIncidentUpdate(inc.ID, StatusIncResolved, "Cleared queue", "ops@example.test")
	mustNoErr(t, "resolve incident", err)
	wantEq(t, "resolved found", found, true)
	wantEq(t, "resolved status", resolved.Status, StatusIncResolved)
	wantEq(t, "update count", len(resolved.Updates), 2)

	deleted, err := d.DeleteStatusIncident(maint.ID)
	mustNoErr(t, "delete maintenance", err)
	wantEq(t, "maintenance deleted", deleted, true)

	snap2, err := d.BuildPublicStatusSnapshot(time.Now().UnixMilli())
	mustNoErr(t, "rebuild snapshot", err)
	wantEq(t, "history has resolved incident", len(snap2.RecentHistory), 1)
	wantEq(t, "no active incidents", len(snap2.ActiveIncidents), 0)
}

func assertSnapshotCompStatus(t *testing.T, snap StatusPublicSnapshot, slug, want string) {
	t.Helper()
	for i := range snap.Components {
		if snap.Components[i].Slug == slug {
			wantEq(t, "component "+slug, snap.Components[i].Status, want)
			return
		}
	}
	t.Fatalf("component %s missing from snapshot", slug)
}
