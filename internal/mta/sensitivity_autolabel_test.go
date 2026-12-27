package mta

import (
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/sensitivity"
)

type stubAutoSensProvider struct {
	stubSensProvider
	rules []directory.SensitivityAutoLabelRule
}

func (s stubAutoSensProvider) ListActiveSensitivityAutoLabelRules() ([]directory.SensitivityAutoLabelRule, error) {
	return s.rules, nil
}

func TestMTAAutoLabelInboundAndSubmission(t *testing.T) {
	// Source: MTA auto-label spec requiring inbound fail-open header stamping (never 550 reject)
	// and submission auto-label stamping that satisfies require_label before send.
	prev := sensitivityCtx.Load()
	t.Cleanup(func() { sensitivityCtx.Store(prev) })

	strict := directory.SensitivityLabel{
		LabelUUID:      directory.BuiltinLabelStrictlyConfidentialUUID,
		Name:           "Strictly Confidential",
		Level:          3,
		ExternalPolicy: directory.SensitivityExternalBlock,
		Enabled:        true,
	}
	prov := stubAutoSensProvider{
		stubSensProvider: stubSensProvider{
			cfg:    directory.SensitivityLabelSettings{Enabled: true, RequireLabel: true},
			labels: map[string]directory.SensitivityLabel{strict.LabelUUID: strict},
		},
		rules: []directory.SensitivityAutoLabelRule{
			{ID: 1, Name: "Auto Secret", ScopeType: "global", Enabled: true, Direction: "any", Mode: "apply",
				LabelUUID: strict.LabelUUID, Detectors: directory.AutoLabelDetectors{Keywords: []string{"top-secret-token"}}},
		},
	}
	EnableSensitivity(prov, nil)
	acc := stubLocalAccounts{local: map[string]bool{"corp.test": true}}
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

	inRaw := []byte("From: ext@other.test\r\nTo: alice@corp.test\r\nSubject: Hi\r\n\r\nContains top-secret-token\r\n")
	stampedIn := applyInboundAutoLabel(acc, "ext@other.test", []string{"alice@corp.test"}, inRaw, now)
	if !strings.Contains(string(stampedIn), sensitivity.HeaderLabelID+": "+strict.LabelUUID) {
		t.Fatalf("expected inbound message stamped with label, got:\n%s", stampedIn)
	}
	if !strings.Contains(string(stampedIn), sensitivity.HeaderAutoLabel+": rule=Auto Secret;mode=apply") {
		t.Fatalf("expected inbound auto header, got:\n%s", stampedIn)
	}

	outRaw := []byte("From: alice@corp.test\r\nTo: bob@corp.test\r\nSubject: Internal\r\n\r\nContains top-secret-token\r\n")
	stampedOut := applySubmissionAutoLabel(acc, "alice@corp.test", []string{"bob@corp.test"}, outRaw, now)
	if err := checkSubmissionRequireLabel(stampedOut); err != nil {
		t.Fatalf("expected auto-labeled submission to satisfy require_label, got %v", err)
	}
}
