package sensitivity

import (
	"fmt"
	"strings"
	"testing"

	"hermex/internal/directory"
)

type stubAutoProvider struct {
	cfg    directory.SensitivityLabelSettings
	labels []directory.SensitivityLabel
	rules  []directory.SensitivityAutoLabelRule
}

func (s stubAutoProvider) GetSensitivityLabelSettings() (directory.SensitivityLabelSettings, bool, error) {
	return s.cfg, true, nil
}
func (s stubAutoProvider) ListEnabledSensitivityLabels() ([]directory.SensitivityLabel, error) {
	return s.labels, nil
}
func (s stubAutoProvider) GetSensitivityLabelByUUID(uuid string) (directory.SensitivityLabel, bool, error) {
	for i := range s.labels {
		if strings.EqualFold(s.labels[i].LabelUUID, uuid) {
			return s.labels[i], true, nil
		}
	}
	return directory.SensitivityLabel{}, false, nil
}
func (s stubAutoProvider) ListActiveSensitivityAutoLabelRules() ([]directory.SensitivityAutoLabelRule, error) {
	return s.rules, nil
}

type stubDomainRes struct{ local map[string]bool }

func (r stubDomainRes) ResolveDomain(domain string) (int64, int64, bool, error) {
	return 1, 1, r.local[strings.ToLower(domain)], nil
}

func testAutoLabels() []directory.SensitivityLabel {
	return []directory.SensitivityLabel{
		{LabelUUID: directory.BuiltinLabelPublicUUID, Name: "Public", Level: 0, Enabled: true},
		{LabelUUID: directory.BuiltinLabelInternalUUID, Name: "Internal", Level: 1, Enabled: true},
		{LabelUUID: directory.BuiltinLabelConfidentialUUID, Name: "Confidential", Level: 2, Enabled: true},
		{LabelUUID: directory.BuiltinLabelStrictlyConfidentialUUID, Name: "Strictly Confidential", Level: 3, Enabled: true},
	}
}

func buildMinimalPDF(text string) []byte {
	stream := fmt.Sprintf("BT /F1 12 Tf (%s) Tj ET", text)
	return []byte(fmt.Sprintf("%%PDF-1.4\n1 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n", len(stream), stream))
}

func TestEvaluateAutoLabelPrecedenceAndDirections(t *testing.T) {
	// Source: Auto-labeling spec requiring monotonic upgrade (no downgrade unless override_manual+allow_downgrade),
	// DLP IBAN + regex + PDF attachment extraction, inbound/draft/outbound scoping, and header stamping.
	prov := stubAutoProvider{
		cfg:    directory.SensitivityLabelSettings{Enabled: true},
		labels: testAutoLabels(),
		rules: []directory.SensitivityAutoLabelRule{
			{ID: 1, Name: "IBAN Conf", ScopeType: "global", Enabled: true, Direction: "outbound", Mode: "apply",
				LabelUUID: directory.BuiltinLabelConfidentialUUID, Detectors: directory.AutoLabelDetectors{Builtin: []string{"iban"}}},
			{ID: 2, Name: "Draft Strict", ScopeType: "global", Enabled: true, Direction: "draft", Mode: "recommend",
				LabelUUID: directory.BuiltinLabelStrictlyConfidentialUUID, Detectors: directory.AutoLabelDetectors{Regexes: []string{`BOARD-\d{4}`}}, PolicyTip: "Board code"},
			{ID: 3, Name: "PDF Inbound", ScopeType: "global", Enabled: true, Direction: "inbound", Mode: "apply",
				LabelUUID: directory.BuiltinLabelConfidentialUUID, Detectors: directory.AutoLabelDetectors{Keywords: []string{"salary-sheet"}, ScanAttachments: true}},
			{ID: 4, Name: "Low Public", ScopeType: "global", Enabled: true, Direction: "any", Mode: "apply",
				LabelUUID: directory.BuiltinLabelPublicUUID, Detectors: directory.AutoLabelDetectors{Keywords: []string{"newsletter"}}},
		},
	}
	res := stubDomainRes{local: map[string]bool{"corp.test": true}}
	assertAutoLabelOutboundAndGuard(t, prov, res)
	assertAutoLabelDraftAndInboundPDF(t, prov, res)
}

func assertAutoLabelOutboundAndGuard(t *testing.T, prov stubAutoProvider, res stubDomainRes) {
	t.Helper()
	outRaw := []byte("From: a@corp.test\r\nTo: b@ext.test\r\nSubject: Pay\r\n\r\nTR330006100519786457841326\r\n")
	outRes, err := EvaluateAutoLabel(prov, AutoLabelInput{Sender: "a@corp.test", Recipients: []string{"b@ext.test"}, Raw: outRaw, ManualLabelUUID: directory.BuiltinLabelInternalUUID, Resolver: res})
	if err != nil || outRes.Action != "apply" || outRes.AppliedLabel == nil || outRes.AppliedLabel.LabelUUID != directory.BuiltinLabelConfidentialUUID {
		t.Fatalf("expected outbound upgrade to Confidential, got err=%v res=%+v", err, outRes)
	}
	newsRaw := []byte("From: a@corp.test\r\nTo: b@ext.test\r\nSubject: newsletter\r\n\r\nhello\r\n")
	noDown, err := EvaluateAutoLabel(prov, AutoLabelInput{Sender: "a@corp.test", Recipients: []string{"b@ext.test"}, Raw: newsRaw, ManualLabelUUID: directory.BuiltinLabelStrictlyConfidentialUUID, Resolver: res})
	if err != nil || noDown.AppliedLabel != nil {
		t.Fatalf("expected monotonic guard to prevent downgrade, got err=%v res=%+v", err, noDown)
	}
}

func assertAutoLabelDraftAndInboundPDF(t *testing.T, prov stubAutoProvider, res stubDomainRes) {
	t.Helper()
	draftRaw := []byte("From: a@corp.test\r\nSubject: BOARD-2026\r\n\r\nAgenda\r\n")
	draftRes, err := EvaluateAutoLabel(prov, AutoLabelInput{Sender: "a@corp.test", Raw: draftRaw, Direction: "draft", IncludeDraft: true, Resolver: res})
	if err != nil || draftRes.Action != "recommend" || draftRes.RecommendedLabel == nil || draftRes.RecommendedLabel.Level != 3 {
		t.Fatalf("expected draft recommendation level 3, got err=%v res=%+v", err, draftRes)
	}
	pdf := buildMinimalPDF("internal salary-sheet 2026")
	inRaw := append([]byte("From: ext@other.test\r\nTo: a@corp.test\r\nSubject: Doc\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=BND\r\n\r\n--BND\r\nContent-Type: text/plain\r\n\r\nSee PDF\r\n--BND\r\nContent-Type: application/pdf; name=\"sheet.pdf\"\r\nContent-Disposition: attachment; filename=\"sheet.pdf\"\r\n\r\n"), pdf...)
	inRaw = append(inRaw, []byte("\r\n--BND--\r\n")...)
	inRes, err := EvaluateAutoLabel(prov, AutoLabelInput{Sender: "ext@other.test", Recipients: []string{"a@corp.test"}, Raw: inRaw, Resolver: res})
	if err != nil || inRes.Action != "apply" || inRes.AppliedLabel == nil || inRes.AppliedLabel.LabelUUID != directory.BuiltinLabelConfidentialUUID {
		t.Fatalf("expected inbound PDF keyword auto-label, got err=%v res=%+v", err, inRes)
	}
	stamped := StampAutoHeader(inRaw, "PDF Inbound", "apply")
	if !strings.Contains(string(stamped), HeaderAutoLabel+": rule=PDF Inbound;mode=apply") {
		t.Fatalf("missing auto-label header:\n%s", stamped[:min(len(stamped), 200)])
	}
}
