package main

import (
	"slices"
	"testing"
)

func TestMobileConfigCommandsRegisteredAndParsed(t *testing.T) {
	wantNames := []string{
		"mobileconfig-settings",
		"set-mobileconfig-settings",
		"generate-mobileconfig",
	}
	for _, want := range wantNames {
		found := slices.ContainsFunc(mobileConfigCommands, func(c command) bool { return c.name == want })
		if !found {
			t.Errorf("command %q not registered", want)
		}
	}
	opts, err := parseGenerateMobileConfigOpts([]string{
		"--mode=eas",
		"--components=eas",
		"--auth=oauth2",
		"--platform=ios",
		"--out=/tmp/test.mobileconfig",
	})
	if err != nil {
		t.Fatalf("parseGenerateMobileConfigOpts: %v", err)
	}
	if opts.mode != "eas" || opts.authMode != "oauth2" || opts.platform != "ios" || opts.outPath != "/tmp/test.mobileconfig" {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}
	if _, err := parseGenerateMobileConfigOpts([]string{"--unknown=1"}); err == nil {
		t.Fatalf("expected error on unknown flag")
	}
}
