package directory

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestUserMCPSettingsLifecycleAndBounds(t *testing.T) {
	d, db := freshDirectory(t)
	if _, err := db.Exec(`DELETE FROM user_mcp_settings`); err != nil {
		t.Fatalf("reset user_mcp_settings: %v", err)
	}
	res, err := db.Exec(`DELETE FROM schema_migrations WHERE version >= 152`)
	mustNoErr(t, "unmark migration 152", err)
	rows, err := res.RowsAffected()
	mustNoErr(t, "count unmarked migration 152", err)
	wantEq(t, "migration 152 unmarked", rows >= 1, true)
	mustNoErr(t, "apply migration 152", d.EnsureSchema())

	cfg, found, err := d.GetUserMCPSettings()
	mustNoErr(t, "GetUserMCPSettings seeded", err)
	wantEq(t, "seeded found", found, true)
	wantEq(t, "seeded enabled", cfg.Enabled, true)
	wantEq(t, "seeded allow_send default off", cfg.AllowSend, false)
	wantEq(t, "seeded allow_shared", cfg.AllowShared, true)
	wantEq(t, "seeded allow_public_folders", cfg.AllowPublicFolders, true)
	wantEq(t, "seeded rate limit", cfg.RateLimitPerMin, DefUserMCPRatePerMin)
	wantEq(t, "seeded max ttl", cfg.MaxTokenTTLDays, DefUserMCPMaxTTLDays)
	wantEq(t, "seeded max body", cfg.MaxBodyBytes, DefUserMCPMaxBodyBytes)

	mustNoErr(t, "SetUserMCPSettings valid", d.SetUserMCPSettings(UserMCPSettings{
		Enabled:            true,
		AllowSend:          true,
		AllowShared:        false,
		AllowPublicFolders: false,
		RateLimitPerMin:    120,
		MaxTokenTTLDays:    30,
		MaxBodyBytes:       16384,
	}))
	saved, found, err := d.GetUserMCPSettings()
	mustNoErr(t, "GetUserMCPSettings after save", err)
	wantEq(t, "saved found", found, true)
	wantEq(t, "saved allow_send", saved.AllowSend, true)
	wantEq(t, "saved rate", saved.RateLimitPerMin, 120)
	wantEq(t, "saved ttl", saved.MaxTokenTTLDays, 30)
	wantEq(t, "saved body", saved.MaxBodyBytes, 16384)

	assertInvalidUserMCPSettings(t, d)
}

func assertInvalidUserMCPSettings(t *testing.T, d *SQLDirectory) {
	t.Helper()
	bad := []UserMCPSettings{
		{RateLimitPerMin: -1},
		{RateLimitPerMin: MaxUserMCPRatePerMin + 1},
		{MaxTokenTTLDays: -1},
		{MaxTokenTTLDays: MaxUserMCPMaxTTLDays + 1},
		{MaxBodyBytes: MinUserMCPMaxBodyBytes - 1},
		{MaxBodyBytes: MaxUserMCPMaxBodyBytes + 1},
	}
	for i, cfg := range bad {
		if err := d.SetUserMCPSettings(cfg); !errors.Is(err, ErrInvalidUserMCPSettings) {
			t.Fatalf("case %d: expected ErrInvalidUserMCPSettings, got %v", i, err)
		}
	}
}

func TestUserMCPTokenSecurityAndIsolation(t *testing.T) {
	d, db := freshDirectory(t)
	domID, err := d.CreateDomain("umcp.test", t.TempDir())
	mustNoErr(t, "create domain", err)
	wantEq(t, "domain id positive", domID > 0, true)
	aliceID, err := d.CreateUser("alice@umcp.test", "StrongPass!1", t.TempDir())
	mustNoErr(t, "create alice", err)
	bobID, err := d.CreateUser("bob@umcp.test", "StrongPass!2", t.TempDir())
	mustNoErr(t, "create bob", err)

	if _, _, err = d.CreateUserMCPToken(aliceID, "bad", []string{"admin:all"}, 0); !errors.Is(err, ErrInvalidUserMCPScope) {
		t.Fatalf("expected invalid scope error, got %v", err)
	}
	raw, info, err := d.CreateUserMCPToken(aliceID, "Claude Desktop", []string{"mcp:mail.read", "MCP:MAIL.READ", "mcp:calendar.read"}, time.Now().Add(3650*24*time.Hour).Unix())
	mustNoErr(t, "create valid token", err)
	if !strings.HasPrefix(raw, UserMCPTokenPrefix) {
		t.Fatalf("unexpected token prefix: %q", raw)
	}
	wantEq(t, "scopes deduplicated", strings.Join(info.Scopes, ","), "mcp:calendar.read,mcp:mail.read")
	wantEq(t, "ttl capped by policy", info.ExpiresAt <= time.Now().Unix()+int64(DefUserMCPMaxTTLDays)*86400+5, true)

	if _, validAdmin, aErr := d.AuthenticateMCPToken(raw); aErr != nil || validAdmin {
		t.Fatalf("admin AuthenticateMCPToken accepted user token: valid=%v err=%v", validAdmin, aErr)
	}
	adminRaw, _, err := d.CreateMCPToken(aliceID, "Admin", MCPScopeRead, 0)
	mustNoErr(t, "create admin token", err)
	if _, validUser, uErr := d.AuthenticateUserMCPToken(adminRaw); uErr != nil || validUser {
		t.Fatalf("user AuthenticateUserMCPToken accepted admin token: valid=%v err=%v", validUser, uErr)
	}

	assertUserMCPAuthAndRevoke(t, d, db, aliceID, bobID, info.ID, raw)
}

func assertUserMCPAuthAndRevoke(t *testing.T, d *SQLDirectory, db *sql.DB, aliceID, bobID, tokenID int64, raw string) {
	t.Helper()
	auth, ok, err := d.AuthenticateUserMCPToken(raw)
	mustNoErr(t, "auth valid user mcp token", err)
	wantEq(t, "auth ok", ok, true)
	wantEq(t, "auth username", auth.Username, "alice@umcp.test")

	revokedByBob, err := d.DeleteUserMCPToken(tokenID, bobID, false)
	mustNoErr(t, "bob revoke attempt", err)
	wantEq(t, "bob cannot revoke alice token", revokedByBob, false)

	assertMustChangeBlocksUserMCP(t, d, db, aliceID, raw)

	revokedByAlice, err := d.DeleteUserMCPToken(tokenID, aliceID, false)
	mustNoErr(t, "alice revoke", err)
	wantEq(t, "alice revoked own token", revokedByAlice, true)
	if _, stillOK, err := d.AuthenticateUserMCPToken(raw); err != nil || stillOK {
		t.Fatalf("revoked token still accepted: ok=%v err=%v", stillOK, err)
	}
}

func assertMustChangeBlocksUserMCP(t *testing.T, d *SQLDirectory, db *sql.DB, aliceID int64, raw string) {
	t.Helper()
	if _, err := db.Exec(`UPDATE users SET must_change_password = 1 WHERE id = ?`, aliceID); err != nil {
		t.Fatalf("set must_change_password: %v", err)
	}
	if _, ok, err := d.AuthenticateUserMCPToken(raw); err != nil || ok {
		t.Fatalf("token accepted while must_change_password=1: ok=%v err=%v", ok, err)
	}
	if _, _, ok, err := d.LookupActiveUserMailboxForMCP("alice@umcp.test"); err != nil || ok {
		t.Fatalf("OAuth mailbox lookup succeeded while must_change_password=1: ok=%v err=%v", ok, err)
	}
	if _, err := db.Exec(`UPDATE users SET must_change_password = 0 WHERE id = ?`, aliceID); err != nil {
		t.Fatalf("clear must_change_password: %v", err)
	}
}
