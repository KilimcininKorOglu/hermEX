package directory

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestTeamWorkspaceLifecycleAndCopyRecipients(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	root := t.TempDir()
	if _, err := d.CreateDomain("ws.test", filepath.Join(root, "dom")); err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	assertWorkspaceValidationErrors(t, d)
	ws := createSampleWorkspace(t, d)
	assertWorkspaceUpdateAndMembers(t, d, ws)
	assertWorkspaceArchiveAndDelete(t, d, ws.ID)
}

func assertWorkspaceValidationErrors(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if _, err := d.CreateTeamWorkspaceRecord(TeamWorkspace{
		Name: "Bad Slug", Slug: "BAD SLUG!", DomainName: "ws.test",
	}); err == nil {
		t.Fatal("expected invalid slug rejected")
	}
	if _, err := d.CreateTeamWorkspaceRecord(TeamWorkspace{
		Name: "Bad Cat", Slug: "ok-slug", DomainName: "ws.test", Category: "unknown",
	}); err == nil {
		t.Fatal("expected invalid category rejected")
	}
	if _, err := d.CreateTeamWorkspaceRecord(TeamWorkspace{
		Name: "Bad Role", Slug: "ok-role", DomainName: "ws.test",
		Members: []TeamWorkspaceMember{{Email: "a@ws.test", Role: "superadmin"}},
	}); err == nil {
		t.Fatal("expected invalid role rejected")
	}
}

func createSampleWorkspace(t *testing.T, d *SQLDirectory) TeamWorkspace {
	t.Helper()
	ws, err := d.CreateTeamWorkspaceRecord(TeamWorkspace{
		DomainName:    "ws.test",
		Slug:          "acme",
		Name:          "Acme Project",
		Category:      WorkspaceCategoryClient,
		ClientName:    "Acme Corp",
		Description:   "Client delivery bundle",
		CopyToMembers: true,
		MemberSendAs:  true,
		AutoSentCopy:  true,
		CreatedBy:     "admin@ws.test",
		Members: []TeamWorkspaceMember{
			{Email: "alice@ws.test", Role: WorkspaceRoleOwner, CopyInbox: true},
			{Email: "bob@ws.test", Role: WorkspaceRoleMember, CopyInbox: true},
			{Email: "charlie@ws.test", Role: WorkspaceRoleViewer, CopyInbox: false},
		},
	})
	mustNoErr(t, "CreateTeamWorkspaceRecord", err)
	wantEq(t, "workspace address", ws.Address, "acme@ws.test")
	wantEq(t, "workspace status", ws.Status, WorkspaceStatusActive)
	wantEq(t, "member count", len(ws.Members), 3)

	copies, err := d.WorkspaceCopyRecipients("acme@ws.test")
	mustNoErr(t, "WorkspaceCopyRecipients", err)
	wantCopies := []string{"alice@ws.test", "bob@ws.test"}
	if !reflect.DeepEqual(copies, wantCopies) {
		t.Fatalf("copies = %v, want %v", copies, wantCopies)
	}
	return ws
}

func assertWorkspaceUpdateAndMembers(t *testing.T, d *SQLDirectory, ws TeamWorkspace) {
	t.Helper()
	byAddr, found, err := d.GetTeamWorkspace("acme@ws.test")
	mustNoErr(t, "GetTeamWorkspace", err)
	wantEq(t, "found by address", found, true)
	wantEq(t, "matched id", byAddr.ID, ws.ID)

	forMember, err := d.ListTeamWorkspacesForMember("bob@ws.test")
	mustNoErr(t, "ListTeamWorkspacesForMember", err)
	wantEq(t, "member workspaces len", len(forMember), 1)
	wantEq(t, "caller role", forMember[0].CallerRole, WorkspaceRoleMember)

	copyOff := false
	newName := "Acme v2"
	upd, ok, err := d.UpdateTeamWorkspace(ws.ID, TeamWorkspaceUpdate{Name: &newName, CopyToMembers: &copyOff})
	mustNoErr(t, "UpdateTeamWorkspace", err)
	wantEq(t, "update found", ok, true)
	wantEq(t, "updated name", upd.Name, "Acme v2")
	wantEq(t, "copy disabled", upd.CopyToMembers, false)

	copies, err := d.WorkspaceCopyRecipients(ws.Address)
	mustNoErr(t, "WorkspaceCopyRecipients disabled", err)
	wantEq(t, "copies when disabled", len(copies), 0)

	_, removed, ok, err := d.SetTeamWorkspaceMembers(ws.ID, []TeamWorkspaceMember{
		{Email: "alice@ws.test", Role: WorkspaceRoleOwner, CopyInbox: true},
		{Email: "bob@ws.test", Role: WorkspaceRoleViewer, CopyInbox: true},
	}, "alice@ws.test")
	mustNoErr(t, "SetTeamWorkspaceMembers", err)
	wantEq(t, "set members found", ok, true)
	if !reflect.DeepEqual(removed, []string{"charlie@ws.test"}) {
		t.Fatalf("removed = %v, want [charlie@ws.test]", removed)
	}
	listed, err := d.ListTeamWorkspaces(TeamWorkspaceFilter{DomainIDs: []int64{ws.DomainID}, Query: "acme"})
	mustNoErr(t, "ListTeamWorkspaces", err)
	wantEq(t, "listed len", len(listed), 1)
}

func assertWorkspaceArchiveAndDelete(t *testing.T, d *SQLDirectory, wsID string) {
	t.Helper()
	copyOn := true
	_, _, err := d.UpdateTeamWorkspace(wsID, TeamWorkspaceUpdate{CopyToMembers: &copyOn})
	mustNoErr(t, "re-enable copy", err)

	arch, ok, err := d.SetTeamWorkspaceStatus(wsID, WorkspaceStatusArchived)
	mustNoErr(t, "archive workspace", err)
	wantEq(t, "archive ok", ok, true)
	wantEq(t, "archived status", arch.Status, WorkspaceStatusArchived)
	if arch.ArchivedAt == 0 {
		t.Fatal("expected archived_at > 0")
	}

	copies, err := d.WorkspaceCopyRecipients(arch.Address)
	mustNoErr(t, "WorkspaceCopyRecipients archived", err)
	wantEq(t, "copies when archived", len(copies), 0)

	act, ok, err := d.SetTeamWorkspaceStatus(wsID, WorkspaceStatusActive)
	mustNoErr(t, "unarchive workspace", err)
	wantEq(t, "unarchive ok", ok, true)
	wantEq(t, "active archived_at reset", act.ArchivedAt, int64(0))

	del, ok, err := d.DeleteTeamWorkspaceRecord(wsID)
	mustNoErr(t, "DeleteTeamWorkspaceRecord", err)
	wantEq(t, "delete ok", ok, true)
	wantEq(t, "deleted id", del.ID, wsID)

	_, found, err := d.GetTeamWorkspace(wsID)
	mustNoErr(t, "GetTeamWorkspace after delete", err)
	wantEq(t, "not found after delete", found, false)
}
