package dlp

import (
	"testing"

	"hermex/internal/directory"
)

type stubDomResolver struct{}

func (stubDomResolver) ResolveDomain(domain string) (int64, int64, bool, error) {
	if domain == "corp.test" {
		return 1, 1, true, nil
	}
	return 0, 0, false, nil
}

func TestDLPSensitivityPredicateAndActions(t *testing.T) {
	// Source: DLP sensitivity integration spec requiring label-level predicates and apply_sensitivity_label / require_encryption actions.
	minLvl := 2
	rules := []directory.DLPRule{
		{
			ID:        1,
			Name:      "Require Encrypt on Confidential",
			Enabled:   true,
			ScopeType: directory.RuleScopeGlobal,
			Direction: directory.RuleDirOutbound,
			Action:    directory.DLPActionAudit,
			Detectors: directory.DLPDetectors{
				MinSensitivityLevel: &minLvl,
				SensitivityLabels:   []string{directory.BuiltinLabelConfidentialUUID},
			},
			ApplySensitivityLabel: directory.BuiltinLabelStrictlyConfidentialUUID,
			RequireEncryption:     true,
		},
	}
	rawMatch := []byte("From: a@corp.test\r\nTo: b@ext.test\r\n" +
		"X-Hermex-Sensitivity-Label: " + directory.BuiltinLabelConfidentialUUID + "\r\n" +
		"X-Hermex-Sensitivity-Level: 2\r\n\r\nHello\r\n")
	res, err := Evaluate(rules, EvalInput{Sender: "a@corp.test", Recipients: []string{"b@ext.test"}, Raw: rawMatch, Resolver: stubDomResolver{}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Matched) != 1 || res.ApplySensitivityLabel != directory.BuiltinLabelStrictlyConfidentialUUID || !res.RequireEncryption {
		t.Fatalf("unexpected DLP sensitivity match: %+v", res)
	}
	rawLow := []byte("From: a@corp.test\r\nTo: b@ext.test\r\nX-Hermex-Sensitivity-Level: 1\r\n\r\nHello\r\n")
	lowRes, err := Evaluate(rules, EvalInput{Sender: "a@corp.test", Recipients: []string{"b@ext.test"}, Raw: rawLow, Resolver: stubDomResolver{}})
	if err != nil {
		t.Fatal(err)
	}
	if len(lowRes.Matched) != 0 {
		t.Fatalf("expected level 1 not to match min_sensitivity_level=2: %+v", lowRes)
	}
}
