package main

import (
	"strings"
	"testing"

	"hermex/internal/config"
)

// TestValidateConfig proves that a configuration missing notify_secret is refused,
// and that a configured secret is accepted.
func TestValidateConfig(t *testing.T) {
	emptyCfg := &config.Config{NotifySecret: ""}
	err := validateConfig(emptyCfg)
	if err == nil || !strings.Contains(err.Error(), "notify_secret is required") {
		t.Fatalf("validateConfig(empty) = %v, want notify_secret is required error", err)
	}

	validCfg := &config.Config{NotifySecret: "secret-token"}
	if err := validateConfig(validCfg); err != nil {
		t.Fatalf("validateConfig(valid) = %v, want nil", err)
	}
}

// TestNotifyAddr proves notifyAddr returns the configured listening address or defaults to :8080.
func TestNotifyAddr(t *testing.T) {
	if got := notifyAddr(&config.Config{NotifyAddr: ""}); got != ":8080" {
		t.Errorf("notifyAddr(empty) = %q, want :8080", got)
	}
	if got := notifyAddr(&config.Config{NotifyAddr: "127.0.0.1:8709"}); got != "127.0.0.1:8709" {
		t.Errorf("notifyAddr(configured) = %q, want 127.0.0.1:8709", got)
	}
}
