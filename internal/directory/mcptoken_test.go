package directory

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func seedMCPTestUsers(t *testing.T) (*SQLDirectory, int64, int64) {
	t.Helper()
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("freshDirectory returned nil db")
	}
	mustCreateDomain(t, d, t.TempDir(), "mcp.test")
	aliceID, err := d.CreateUser("alice@mcp.test", "secret123", t.TempDir())
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	bobID, err := d.CreateUser("bob@mcp.test", "secret123", t.TempDir())
	if err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}
	return d, aliceID, bobID
}

func requireMCPTokenAuth(t *testing.T, d *SQLDirectory, raw string, wantUser int64, wantScope, wantName string) {
	t.Helper()
	auth, ok, err := d.AuthenticateMCPToken(raw)
	if err != nil || !ok {
		t.Fatalf("AuthenticateMCPToken failed: ok=%v err=%v", ok, err)
	}
	if auth.UserID != wantUser || auth.Scope != wantScope || auth.TokenName != wantName {
		t.Fatalf("unexpected auth payload: %+v", auth)
	}
}

func requireMCPTokenRejected(t *testing.T, d *SQLDirectory, raw string) {
	t.Helper()
	auth, ok, err := d.AuthenticateMCPToken(raw)
	if err != nil || ok {
		t.Fatalf("expected rejection for %q, ok=%v err=%v auth=%+v", raw, ok, err, auth)
	}
}

func TestMCPTokenCreateAndAuth(t *testing.T) {
	d, aliceID, bobID := seedMCPTestUsers(t)
	if bobID <= 0 {
		t.Fatalf("expected positive bobID, got %d", bobID)
	}
	raw, info, err := d.CreateMCPToken(aliceID, "bad", "write_only", 0)
	if !errors.Is(err, ErrInvalidMCPScope) || raw != "" || info.ID != 0 {
		t.Fatalf("expected ErrInvalidMCPScope, got err=%v", err)
	}
	raw, info, err = d.CreateMCPToken(aliceID, "Claude Desktop", MCPScopeRead, 0)
	if err != nil {
		t.Fatalf("CreateMCPToken: %v", err)
	}
	if !strings.HasPrefix(raw, MCPTokenPrefix) || info.Scope != MCPScopeRead || info.Username != "alice@mcp.test" {
		t.Fatalf("unexpected token/info: %q %+v", raw, info)
	}
	requireMCPTokenAuth(t, d, raw, aliceID, MCPScopeRead, "Claude Desktop")
}

func TestMCPTokenInvalidRejected(t *testing.T) {
	d, aliceID, bobID := seedMCPTestUsers(t)
	if aliceID <= 0 || bobID <= 0 {
		t.Fatalf("expected positive user IDs, got %d, %d", aliceID, bobID)
	}
	if _, ok, err := d.AuthenticateMCPToken("hxmcp_invalid"); err != nil || ok {
		t.Fatalf("expected invalid token rejection, ok=%v err=%v", ok, err)
	}
	if _, ok, err := d.AuthenticateMCPToken("notprefix"); err != nil || ok {
		t.Fatalf("expected non-prefix rejection, ok=%v err=%v", ok, err)
	}
}

func TestMCPTokenExpiryAndSuspend(t *testing.T) {
	d, aliceID, bobID := seedMCPTestUsers(t)
	if bobID <= 0 {
		t.Fatalf("expected positive bobID, got %d", bobID)
	}
	raw, info, err := d.CreateMCPToken(aliceID, "Active", MCPScopeRead, 0)
	if err != nil || info.ID <= 0 {
		t.Fatalf("CreateMCPToken active: %v", err)
	}
	expRaw, expInfo, err := d.CreateMCPToken(aliceID, "Expired", MCPScopeReadWrite, time.Now().Unix()-10)
	if err != nil || expInfo.ID <= 0 {
		t.Fatalf("CreateMCPToken expired: %v", err)
	}
	requireMCPTokenRejected(t, d, expRaw)
	updated, err := d.UpdateUser("alice@mcp.test", UserUpdate{Status: 1})
	if err != nil || !updated {
		t.Fatalf("UpdateUser suspend: updated=%v err=%v", updated, err)
	}
	requireMCPTokenRejected(t, d, raw)
}

func TestMCPTokenListScope(t *testing.T) {
	d, aliceID, bobID := seedMCPTestUsers(t)
	if _, _, err := d.CreateMCPToken(aliceID, "AliceCLI", MCPScopeRead, 0); err != nil {
		t.Fatalf("CreateMCPToken alice: %v", err)
	}
	if _, _, err := d.CreateMCPToken(bobID, "BobCLI", MCPScopeReadWrite, 0); err != nil {
		t.Fatalf("CreateMCPToken bob: %v", err)
	}
	aliceList, err := d.ListMCPTokens(aliceID, false)
	if err != nil || len(aliceList) != 1 {
		t.Fatalf("ListMCPTokens alice: len=%d err=%v", len(aliceList), err)
	}
	allList, err := d.ListMCPTokens(aliceID, true)
	if err != nil || len(allList) != 2 {
		t.Fatalf("ListMCPTokens all: len=%d err=%v", len(allList), err)
	}
}

func TestMCPTokenDeleteScope(t *testing.T) {
	d, aliceID, bobID := seedMCPTestUsers(t)
	_, info, err := d.CreateMCPToken(aliceID, "AliceCLI", MCPScopeRead, 0)
	if err != nil {
		t.Fatalf("CreateMCPToken alice: %v", err)
	}
	if deleted, err := d.DeleteMCPToken(info.ID, bobID, false); err != nil || deleted {
		t.Fatalf("expected cross-user delete false, deleted=%v err=%v", deleted, err)
	}
	if deleted, err := d.DeleteMCPToken(info.ID, bobID, true); err != nil || !deleted {
		t.Fatalf("expected allowAny delete true, deleted=%v err=%v", deleted, err)
	}
}
