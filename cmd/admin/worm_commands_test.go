package main

import "testing"

func TestWORMFlagParsing(t *testing.T) {
	tgt, jsonOut, err := parseWORMTargetFlags([]string{
		"--name=Vault", "--kind=local_worm", "--local-path=/var/lib/hermex/worm",
		"--lock-mode=COMPLIANCE", "--retention-days=365", "--tsa-mode=self_signed", "--json",
	})
	if err != nil || !jsonOut || tgt.DefaultRetentionDays != 365 || tgt.TSAMode != "self_signed" {
		t.Fatalf("parseWORMTargetFlags failed: tgt=%+v json=%v err=%v", tgt, jsonOut, err)
	}
	if _, _, badErr := parseWORMTargetFlags([]string{
		"--name=Bad", "--kind=s3", "--s3-endpoint=ftp://bad", "--s3-bucket=b",
	}); badErr == nil {
		t.Fatalf("expected invalid S3 endpoint scheme to fail")
	}
	pol, polJSON, pErr := parseWORMPolicyFlags([]string{
		"--name=Journal WORM", "--target-id=2", "--scope=domain", "--scope-id=1",
		"--source=journaling", "--lock-mode=GOVERNANCE", "--retention-days=90", "--auto-legal-hold", "--json",
	})
	if pErr != nil || !polJSON || !pol.AutoLegalHold || pol.RetentionDays != 90 {
		t.Fatalf("parseWORMPolicyFlags failed: pol=%+v json=%v err=%v", pol, polJSON, pErr)
	}
}
