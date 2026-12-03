package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestCLIOABCommandsLifecycle(t *testing.T) {
	env := newCLITestEnv(t)
	env.capture(runCreateDomain, "create-domain", "clioab.test")
	domID, ok, err := env.dir.DomainID("clioab.test")
	if err != nil || !ok || domID == 0 {
		t.Fatalf("DomainID: ok=%v err=%v", ok, err)
	}
	env.capture(runCreateUser, "create-user", "alice@clioab.test", "SuperSecret123!", "--name=Alice")

	setOut := env.capture(runSetOABSettings, "set-oab-settings", "true", "20", "3")
	assertContainsAll(t, "set-oab-settings", setOut, `"enabled": true`, `"refresh_minutes": 20`, `"diff_retention": 3`)

	rebOut := env.capture(runRebuildOAB, "rebuild-oab", "domain", strconv.FormatInt(domID, 10), "force")
	assertContainsAll(t, "rebuild-oab", rebOut, "clioab.test", `"oab_url"`)

	statOut := env.capture(runOABStatus, "oab-status", "domain", strconv.FormatInt(domID, 10))
	assertContainsAll(t, "oab-status", statOut, "clioab.test", `"seq": 1`, `"refresh_minutes": 20`)

	st, found, err := env.dir.GetOABTenantByScope("domain", domID)
	if err != nil || !found {
		t.Fatalf("GetOABTenantByScope: found=%v err=%v", found, err)
	}
	if _, statErr := os.Stat(filepath.Join(env.cfg.OABDir(), st.OABGUID, "oab.xml")); statErr != nil {
		t.Fatalf("missing oab.xml: %v", statErr)
	}
}
