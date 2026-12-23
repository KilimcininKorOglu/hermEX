package transportrule

import (
	"net/textproto"
	"testing"

	"hermex/internal/directory"
)

func TestTransportRuleSensitivityPredicates(t *testing.T) {
	// Source: transport rule sensitivity integration spec requiring min_sensitivity_level and sensitivity_labels predicates.
	minLvl := 2
	cond := directory.TransportRuleConditions{
		MinSensitivityLevel: &minLvl,
		SensitivityLabels:   []string{directory.BuiltinLabelConfidentialUUID},
	}
	if !HasConditions(cond) {
		t.Fatal("expected sensitivity conditions to count as HasConditions")
	}
	hitHdr := textproto.MIMEHeader{}
	hitHdr.Set("X-Hermex-Sensitivity-Label", directory.BuiltinLabelConfidentialUUID)
	hitHdr.Set("X-Hermex-Sensitivity-Level", "2")
	if !MatchesConditions(cond, ExtractedMessage{Headers: hitHdr}, "a@corp.test", "b@ext.test") {
		t.Fatal("expected matching sensitivity headers to pass")
	}
	missHdr := textproto.MIMEHeader{}
	missHdr.Set("X-Hermex-Sensitivity-Label", directory.BuiltinLabelInternalUUID)
	missHdr.Set("X-Hermex-Sensitivity-Level", "1")
	if MatchesConditions(cond, ExtractedMessage{Headers: missHdr}, "a@corp.test", "b@ext.test") {
		t.Fatal("expected lower-level header to fail")
	}
}
