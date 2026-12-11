package ews

import (
	"testing"

	"hermex/internal/objectstore"
	"hermex/internal/ruleconv"
	"hermex/internal/sieve"
)

func mustOpenStoreDir(t *testing.T, dir string) *objectstore.Store {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	return st
}

func TestEWSUpdateInboxRulesToSieveParity(t *testing.T) {
	ts, dir := seededEWS(t)
	soapBody := `<UpdateInboxRules xmlns="` + nsMessages + `">
		<MailboxSmtpAddress>` + testUser + `</MailboxSmtpAddress>
		<Operations>
			<CreateRuleOperation>
				<Rule>
					<DisplayName>VIP News</DisplayName>
					<Priority>1</Priority>
					<IsEnabled>true</IsEnabled>
					<Conditions>
						<ContainsSubjectStrings><String>urgent</String></ContainsSubjectStrings>
						<Importance>High</Importance>
					</Conditions>
					<Actions>
						<MarkAsRead>true</MarkAsRead>
						<MoveToFolder><DistinguishedFolderId Id="archive"/></MoveToFolder>
						<StopProcessingRules>true</StopProcessingRules>
					</Actions>
				</Rule>
			</CreateRuleOperation>
		</Operations>
	</UpdateInboxRules>`
	resp, out := soapPost(t, ts, wrapRequest(soapBody), true)
	wantEq(t, "UpdateInboxRules HTTP status", resp.StatusCode, 200)
	wantContains(t, "UpdateInboxRules NoError", out, "NoError")

	st := mustOpenStoreDir(t, dir)
	defer mustCloseStore(t, st)
	convResp, err := ruleconv.ConvertMailboxRulesToSieve(st, ruleconv.MailboxRulesToSieveReq{DryRun: true})
	if err != nil {
		t.Fatalf("ConvertMailboxRulesToSieve: %v", err)
	}
	sc, err := sieve.Parse(convResp.Script)
	if err != nil {
		t.Fatalf("sieve.Parse: %v\n%s", err, convResp.Script)
	}
	evalOut := sieve.Evaluate(sc, sieve.Input{
		Raw: []byte("Subject: Urgent ticket\r\nImportance: high\r\n\r\nhello\r\n"),
	})
	if len(evalOut.FileInto) != 1 || evalOut.FileInto[0].Mailbox != "Archive" {
		t.Fatalf("expected FileInto Archive, got %+v", evalOut.FileInto)
	}
}

func TestSieveToRulesExposedInEWSGetInboxRules(t *testing.T) {
	ts, dir := seededEWS(t)
	script := `
require ["fileinto", "reject"];
if header :contains "Subject" "receipt" {
  fileinto "Archive";
  stop;
} elsif header :contains "Subject" "spam-drop" {
  reject "Refused by policy";
}
`
	st := mustOpenStoreDir(t, dir)
	resp, err := ruleconv.ConvertMailboxSieveToRules(st, ruleconv.MailboxSieveToRulesReq{
		Script: script,
		Mode:   ruleconv.ApplyModeReplace,
	})
	mustCloseStore(t, st)
	if err != nil {
		t.Fatalf("ConvertMailboxSieveToRules: %v", err)
	}
	wantEq(t, "RuleCount", resp.RuleCount, 2)

	hasBlob, rules := getInboxRules(t, ts)
	wantEq(t, "OutlookRuleBlobExists", hasBlob, false)
	wantEq(t, "EWS GetInboxRules count", len(rules), 2)
	if rules[0].IsNotSupported {
		t.Errorf("first standard rule should be EWS-supported, got %+v", rules[0])
	}
	if len(rules[0].Conditions.ContainsSubjectStrings) != 1 || rules[0].Conditions.ContainsSubjectStrings[0] != "receipt" {
		t.Errorf("expected ContainsSubjectStrings=[receipt], got %+v", rules[0].Conditions)
	}
	if !rules[1].IsNotSupported {
		t.Errorf("second reject rule must surface IsNotSupported=true in EWS GetInboxRules")
	}
}
