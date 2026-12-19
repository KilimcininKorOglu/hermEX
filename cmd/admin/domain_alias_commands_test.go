package main

import (
	"slices"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/dkimsign"
)

func seedCLIAliasEnv(t *testing.T) (*cliTestEnv, int64) {
	t.Helper()
	env := newCLITestEnv(t)
	domID, err := env.dir.CreateDomain("clitest.test", t.TempDir())
	assertCLIOK(t, "CreateDomain", domID > 0, err)
	uid, err := env.dir.CreateUser("dev1@clitest.test", "StrongPass123!", t.TempDir())
	assertCLIOK(t, "CreateUser", uid > 0, err)
	existed, err := env.dir.SetUserProperties("dev1@clitest.test", map[uint32]string{0x3A18001F: "Platform"})
	assertCLIOK(t, "SetUserProperties", existed, err)
	aliasID, err := env.dir.CreateDomainAlias("climirror.test", domID, true, true, false, false)
	assertCLIOK(t, "CreateDomainAlias", aliasID > 0, err)
	return env, aliasID
}

func assertCLIOK(t *testing.T, op string, ok bool, err error) {
	t.Helper()
	if err != nil || !ok {
		t.Fatalf("%s failed: ok=%v err=%v", op, ok, err)
	}
}

func TestCLIDynamicGroupsAndDomainAliases(t *testing.T) {
	env, aliasID := seedCLIAliasEnv(t)
	msg, err := generateDKIM(env.dir, "climirror.test", "hermex", func(keyType string) ([]byte, string, error) {
		return dkimsign.GenerateKey(keyType)
	})
	if err != nil || !strings.Contains(msg, "climirror.test") {
		t.Fatalf("generateDKIM on alias domain = (%q, %v)", msg, err)
	}
	if err := enableDKIM(env.dir, "climirror.test", "hermex"); err != nil {
		t.Fatalf("enableDKIM on alias domain: %v", err)
	}
	assertCLIAliasFlags(t, env, aliasID)
	assertCLIDynamicGroup(t, env)
}

func assertCLIAliasFlags(t *testing.T, env *cliTestEnv, aliasID int64) {
	t.Helper()
	alias, err := resolveDomainAlias(env.dir, "climirror.test")
	if err != nil || alias.ID != aliasID {
		t.Fatalf("resolveDomainAlias = (%+v, %v)", alias, err)
	}
	opts, err := parseDomainAliasOpts([]string{"--status=suspended", "--allow-send-as=off", "--mta-sts=on"})
	if err != nil || opts.status == nil || *opts.status != 1 || opts.allowSendAs == nil || *opts.allowSendAs {
		t.Fatalf("parseDomainAliasOpts = (%+v, %v)", opts, err)
	}
}

func assertCLIDynamicGroup(t *testing.T, env *cliTestEnv) {
	t.Helper()
	filter := directory.DynamicGroupFilter{
		MatchMode: "all",
		Rules:     []directory.DynamicFilterRule{{Field: "department", Operator: "equals", Value: "Platform"}},
	}
	listID, err := env.dir.CreateDynamicMList("platform@clitest.test", 2, filter)
	if err != nil || listID <= 0 {
		t.Fatalf("CreateDynamicMList: id=%d err=%v", listID, err)
	}
	members, ok, err := env.dir.BrowseMListMembers("platform@clitest.test")
	if err != nil || !ok || !slices.Equal(members, []string{"dev1@clitest.test"}) {
		t.Fatalf("BrowseMListMembers = (%v, %v, %v)", members, ok, err)
	}
}
