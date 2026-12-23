package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestPublicFolderMailCLIFlags(t *testing.T) {
	// Source: CLI parity spec for set-public-folder-mail flags and hostile flag rejection.
	cfg := directory.PublicFolderMailConfig{RequireAuth: true, Enabled: true}
	for _, arg := range []string{"--display-name=Support", "--aliases=a@x.test,b@x.test", "--send-as=u@x.test", "--require-auth=false", "--copy-sent=true"} {
		if err := applyPFMailCLIFlag(arg, &cfg); err != nil {
			t.Fatalf("applyPFMailCLIFlag(%q): %v", arg, err)
		}
	}
	if cfg.DisplayName != "Support" || len(cfg.Aliases) != 2 || len(cfg.SendAsUsers) != 1 || cfg.RequireAuth || !cfg.CopySentToFolder {
		t.Fatalf("unexpected parsed cfg: %+v", cfg)
	}
	if err := applyPFMailCLIFlag("--bogus=true", &cfg); err == nil {
		t.Fatal("expected unknown flag rejected")
	}
	if err := applyPFMailCLIFlag("--copy-sent=maybe", &cfg); err == nil {
		t.Fatal("expected invalid bool rejected")
	}
}
