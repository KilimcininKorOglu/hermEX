package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestWorkspaceMemberSpecsAndFlags(t *testing.T) {
	assertMemberSpecs(t)
	assertCreateFlags(t)
}

func assertMemberSpecs(t *testing.T) {
	t.Helper()
	members, err := parseWorkspaceMemberSpecs([]string{"alice@ws.test:owner,bob@ws.test", "charlie@ws.test:viewer"})
	if err != nil {
		t.Fatalf("parseWorkspaceMemberSpecs: %v", err)
	}
	if len(members) != 3 {
		t.Fatalf("len = %d, want 3", len(members))
	}
	if members[0].Role != directory.WorkspaceRoleOwner || members[1].Role != directory.WorkspaceRoleMember || members[2].Role != directory.WorkspaceRoleViewer {
		t.Fatalf("unexpected roles: %+v", members)
	}
	if _, err = parseWorkspaceMemberSpecs([]string{"not-an-email"}); err == nil {
		t.Fatal("expected invalid email rejected")
	}
}

func assertCreateFlags(t *testing.T) {
	t.Helper()
	ws, err := parseCreateWorkspaceFlags("acme@ws.test", "Acme", []string{
		"--category=client", "--client=Acme Corp", "--copy-to-members=on", "--member-send-as=off",
	})
	if err != nil {
		t.Fatalf("parseCreateWorkspaceFlags: %v", err)
	}
	if ws.Category != directory.WorkspaceCategoryClient || !ws.CopyToMembers || ws.MemberSendAs {
		t.Fatalf("unexpected ws: %+v", ws)
	}
	if _, err = parseCreateWorkspaceFlags("acme@ws.test", "Acme", []string{"--unknown=1"}); err == nil {
		t.Fatal("expected unknown flag rejected")
	}
}
