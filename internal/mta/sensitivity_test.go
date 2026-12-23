package mta

import (
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

type stubSensProvider struct {
	cfg    directory.SensitivityLabelSettings
	labels map[string]directory.SensitivityLabel
}

func (s stubSensProvider) GetSensitivityLabelSettings() (directory.SensitivityLabelSettings, bool, error) {
	return s.cfg, true, nil
}

func (s stubSensProvider) ListEnabledSensitivityLabels() ([]directory.SensitivityLabel, error) {
	out := make([]directory.SensitivityLabel, 0, len(s.labels))
	for _, l := range s.labels {
		out = append(out, l)
	}
	return out, nil
}

func (s stubSensProvider) GetSensitivityLabelByUUID(uuid string) (directory.SensitivityLabel, bool, error) {
	l, ok := s.labels[strings.ToLower(strings.TrimSpace(uuid))]
	return l, ok, nil
}

type stubLocalAccounts struct {
	directory.Accounts
	local map[string]bool
}

func (a stubLocalAccounts) IsLocalDomain(domain string) (bool, error) {
	return a.local[strings.ToLower(strings.TrimSpace(domain))], nil
}

func TestMTASensitivityPoliciesAndSpoofStrip(t *testing.T) {
	// Source: MTA sensitivity enforcement spec requiring spoofed header strip, require_label refusal, external warning, external block, and required-encryption fail-closed.
	prev := sensitivityCtx.Load()
	t.Cleanup(func() { sensitivityCtx.Store(prev) })

	warnLbl := directory.SensitivityLabel{
		LabelUUID:      directory.BuiltinLabelConfidentialUUID,
		Name:           "Confidential",
		Level:          2,
		ExternalPolicy: directory.SensitivityExternalWarn,
		Enabled:        true,
	}
	blockLbl := directory.SensitivityLabel{
		LabelUUID:       directory.BuiltinLabelStrictlyConfidentialUUID,
		Name:            "Strictly Confidential",
		Level:           3,
		ExternalPolicy:  directory.SensitivityExternalBlock,
		AutoEncryptMode: directory.SensitivityEncryptRequired,
		Enabled:         true,
	}
	EnableSensitivity(stubSensProvider{
		cfg:    directory.SensitivityLabelSettings{Enabled: true, RequireLabel: true, AutoEncryptEnabled: true},
		labels: map[string]directory.SensitivityLabel{warnLbl.LabelUUID: warnLbl, blockLbl.LabelUUID: blockLbl},
	}, nil)

	unlabeled := []byte("From: a@corp.test\r\nTo: b@ext.test\r\nSubject: Hi\r\n\r\nBody\r\n")
	if err := checkSubmissionRequireLabel(unlabeled); err == nil {
		t.Fatal("expected require_label to reject unlabeled submission")
	}
	stripped := stripUntrustedSensitivityHeaders([]byte("X-Hermex-Sensitivity-Label: fake\r\nMSIP_Label_fake_Enabled: true\r\nSubject: Hi\r\n\r\nBody\r\n"))
	if strings.Contains(string(stripped), "fake") {
		t.Fatalf("spoofed header not stripped:\n%s", stripped)
	}
	acc := stubLocalAccounts{local: map[string]bool{"corp.test": true}}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	warned, err := applySensitivityForRuleItem(acc, "a@corp.test", "b@ext.test", warnLbl.LabelUUID, false, unlabeled, now)
	if err != nil {
		t.Fatalf("warn policy failed: %v", err)
	}
	if !strings.Contains(string(warned), "X-Hermex-Sensitivity-Warning: external-delivery:Confidential") {
		t.Fatalf("missing warning header:\n%s", warned)
	}
	if _, blockErr := applySensitivityForRuleItem(acc, "a@corp.test", "b@ext.test", blockLbl.LabelUUID, false, unlabeled, now); blockErr == nil {
		t.Fatal("expected external block policy to reject external recipient")
	} else if sbErr, ok := asSensitivityBlocked(blockErr); !ok || !sbErr.TerminalDelivery() {
		t.Fatalf("unexpected error type: %T (%v)", blockErr, sbErr)
	}
	// Internal recipient with forceEncrypt=true and no gateway encryption configured must fail closed.
	if _, encErr := applySensitivityForRuleItem(acc, "a@corp.test", "b@corp.test", warnLbl.LabelUUID, true, unlabeled, now); encErr == nil {
		t.Fatal("expected forceEncrypt without gateway context to fail closed")
	}
}
