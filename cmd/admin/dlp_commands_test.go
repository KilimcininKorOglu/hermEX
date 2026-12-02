package main

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

func TestCLIDLPCommandsLifecycleAndIncidents(t *testing.T) {
	env := newCLITestEnv(t)
	env.capture(runCreateDomain, "create-domain", "clidlp.test")

	domID, ok, err := env.dir.DomainID("clidlp.test")
	if err != nil || !ok || domID == 0 {
		t.Fatalf("DomainID: ok=%v err=%v", ok, err)
	}

	ruleJSON := `{"name":"CLI IBAN Guard","scope_type":"domain","scope_id":` + strconv.FormatInt(domID, 10) + `,"priority":10,"enabled":true,"direction":"outbound","action":"warn","policy_tip":"Verify IBAN","allow_override":true,"detectors":{"builtin":["iban"]}}`
	createOut := env.capture(runCreateDLPRule, "create-dlp-rule", ruleJSON)
	assertContainsAll(t, "create-dlp-rule", createOut, "created")

	listOut := env.capture(runListDLPRules, "list-dlp-rules", "domain", strconv.FormatInt(domID, 10))
	assertContainsAll(t, "list-dlp-rules", listOut, "CLI IBAN Guard", "outbound", "warn")

	rules, err := env.dir.ListDLPRules()
	if err != nil || len(rules) != 1 {
		t.Fatalf("ListDLPRules len=%d err=%v", len(rules), err)
	}
	idStr := strconv.FormatInt(rules[0].ID, 10)

	showOut := env.capture(runShowDLPRule, "show-dlp-rule", idStr)
	assertContainsAll(t, "show-dlp-rule", showOut, "CLI IBAN Guard")

	testOut := env.capture(runTestDLPRules, "test-dlp", "alice@clidlp.test", "partner@ext.test", "Bank", "IBAN TR330006100519786457841326")
	assertContainsAll(t, "test-dlp", testOut, `"decision": "warn"`, "TR33 **** **** 1326")
	if strings.Contains(testOut, "TR330006100519786457841326") {
		t.Fatalf("test-dlp leaked raw IBAN: %s", testOut)
	}

	updOut := env.capture(runUpdateDLPRule, "update-dlp-rule", idStr, `{"enabled":false}`)
	assertContainsAll(t, "update-dlp-rule", updOut, "updated")

	incID, err := env.dir.RecordDLPIncident(directory.DLPIncident{
		RuleID:    rules[0].ID,
		RuleName:  rules[0].Name,
		ScopeType: directory.RuleScopeDomain,
		ScopeID:   domID,
		DomainID:  domID,
		Direction: directory.RuleDirOutbound,
		Action:    directory.DLPActionWarn,
		Sender:    "alice@clidlp.test",
		Recipients: []string{
			"partner@ext.test",
		},
		Subject: "Bank",
		Matches: []directory.DLPIncidentMatch{
			{Type: directory.DLPDetectorIBAN, Source: "body", MaskedPreview: "TR33 **** **** 1326", Count: 1},
		},
		TotalMatches: 1,
		CreatedAt:    time.Now().Add(-72 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("RecordDLPIncident: %v", err)
	}
	incIDStr := strconv.FormatInt(incID, 10)

	incListOut := env.capture(runListDLPIncidents, "list-dlp-incidents", "warn", "10")
	assertContainsAll(t, "list-dlp-incidents", incListOut, "alice@clidlp.test", "CLI IBAN Guard")

	incShowOut := env.capture(runShowDLPIncident, "show-dlp-incident", incIDStr)
	assertContainsAll(t, "show-dlp-incident", incShowOut, "TR33 **** **** 1326")

	purgeOut := env.capture(runPurgeDLPIncidents, "purge-dlp-incidents", "1")
	assertContainsAll(t, "purge-dlp-incidents", purgeOut, "purged 1")

	delOut := env.capture(runDeleteDLPRule, "delete-dlp-rule", idStr)
	assertContainsAll(t, "delete-dlp-rule", delOut, "deleted")
}
