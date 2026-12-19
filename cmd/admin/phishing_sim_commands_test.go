package main

import "testing"

func TestPhishSimFlagParsing(t *testing.T) {
	tpl, jsonOut, err := parsePhishSimTemplateFlags([]string{
		"--name=CLI Tpl", "--mode=credential_harvest", "--lang=tr",
		"--sender-email=cli@sim.example", "--subject=Test",
		"--training-title=Baslik", "--training-body=Aciklama",
		"--red-flags=flag1,flag2", "--scope=domain", "--scope-id=5", "--json",
	})
	if err == nil {
		t.Fatalf("expected missing html/text body to fail")
	}
	if !jsonOut {
		// ok when error returned before setting jsonOut? parsePhishSimTemplateFlags sets jsonOut before validation
		t.Fatalf("expected jsonOut=true, tpl=%+v", tpl)
	}
	camp, campJSON, cErr := parsePhishSimCampaignFlags([]string{
		"--name=CLI Camp", "--template-id=2", "--scope=domain", "--scope-id=3",
		"--target-type=users", "--targets=alice@a.test,bob@a.test",
		"--base-url=https://mail.a.test", "--lang=tr", "--json",
	})
	if cErr != nil || !campJSON || len(camp.TargetUsers) != 2 || camp.TargetUsers[0] != "alice@a.test" {
		t.Fatalf("parsePhishSimCampaignFlags failed: camp=%+v json=%v err=%v", camp, campJSON, cErr)
	}
	if _, _, badErr := parsePhishSimCampaignFlags([]string{
		"--name=Bad", "--template-id=1", "--scope=global", "--scope-id=0",
	}); badErr == nil {
		t.Fatalf("expected global scope campaign to fail")
	}
}
