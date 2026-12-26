package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestParseSieveExtListCLIOpts(t *testing.T) {
	opts, err := parseSieveExtListCLIOpts([]string{
		"--name=vip", "--domain=one.test", "--description=VIP", "--enabled=off", "--members=a@one.test, b@one.test",
	})
	if err != nil {
		t.Fatalf("parseSieveExtListCLIOpts: %v", err)
	}
	if opts.name != "vip" || opts.domain != "one.test" || opts.desc != "VIP" || opts.enabled || len(opts.members) != 2 {
		t.Fatalf("opts = %+v", opts)
	}
	bad, berr := parseSieveExtListCLIOpts([]string{"--domain=one.test"})
	if berr == nil || bad.name != "" {
		t.Fatalf("missing name = (%+v, %v), want error", bad, berr)
	}
}

func TestParseSieveENotifyFlagCLI(t *testing.T) {
	var st directory.SieveSettings
	handled, err := parseSieveENotifyFlagCLI("--enotify-max-per-message=9", &st)
	if !handled || err != nil || st.ENotifyMaxPerMessage != 9 {
		t.Fatalf("max flag = (%t, %v, %d)", handled, err, st.ENotifyMaxPerMessage)
	}
	handled, err = parseSieveENotifyFlagCLI("--enotify-max-per-message=99", &st)
	if !handled || err == nil || st.ENotifyMaxPerMessage != 9 {
		t.Fatalf("invalid max flag = (%t, %v, %d)", handled, err, st.ENotifyMaxPerMessage)
	}
	handled, err = parseSieveENotifyFlagCLI("--enotify-webhook-enabled=on", &st)
	if !handled || err != nil || !st.ENotifyWebhookEnabled {
		t.Fatalf("webhook flag = (%t, %v, %t)", handled, err, st.ENotifyWebhookEnabled)
	}
}
