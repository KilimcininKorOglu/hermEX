package sensitivity

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

type fakeLabelProvider struct {
	settings directory.SensitivityLabelSettings
	labels   map[string]directory.SensitivityLabel
}

func (f fakeLabelProvider) GetSensitivityLabelSettings() (directory.SensitivityLabelSettings, bool, error) {
	return f.settings, true, nil
}

func (f fakeLabelProvider) ListEnabledSensitivityLabels() ([]directory.SensitivityLabel, error) {
	out := make([]directory.SensitivityLabel, 0, len(f.labels))
	for _, l := range f.labels {
		if l.Enabled {
			out = append(out, l)
		}
	}
	return out, nil
}

func (f fakeLabelProvider) GetSensitivityLabelByUUID(uuid string) (directory.SensitivityLabel, bool, error) {
	l, ok := f.labels[strings.ToLower(strings.TrimSpace(uuid))]
	return l, ok, nil
}

func TestHeadersStampStripExtractAndMSIP(t *testing.T) {
	// Source: sensitivity header sync spec requiring canonical X-Hermex-Sensitivity-*, MS-OXCMAIL Sensitivity, MSIP_Label_* sync, and spoof header stripping.
	raw := []byte("From: a@example.com\r\n" +
		"X-Hermex-Sensitivity-Label: spoofed-id\r\n" +
		"X-Hermex-Sensitivity-Level: 99\r\n" +
		"MSIP_Label_spoof_Enabled: true\r\n" +
		"Sensitivity: Private\r\n" +
		"Subject: Test\r\n\r\nHello\r\n")

	stripped := StripClientHeaders(raw, false)
	if strings.Contains(string(stripped), "spoofed-id") || strings.Contains(string(stripped), "MSIP_Label_spoof") {
		t.Fatalf("spoofed headers survived strip:\n%s", stripped)
	}
	if !strings.Contains(string(stripped), "Sensitivity: Private") {
		t.Fatalf("expected existing Sensitivity preserved when replaceSens=false:\n%s", stripped)
	}

	assertStampedHeaders(t, raw)
	assertMSIPOnlyExtraction(t)
}

func assertStampedHeaders(t *testing.T, raw []byte) {
	t.Helper()
	lbl := directory.SensitivityLabel{
		LabelUUID:       directory.BuiltinLabelConfidentialUUID,
		Name:            "Confidential",
		Level:           2,
		MAPISensitivity: 3,
		Enabled:         true,
	}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	stamped := StampMIMEHeaders(raw, lbl, now)
	s := string(stamped)
	for _, want := range []string{
		"X-Hermex-Sensitivity-Label: " + directory.BuiltinLabelConfidentialUUID,
		"X-Hermex-Sensitivity-Name: Confidential",
		"X-Hermex-Sensitivity-Level: 2",
		"Sensitivity: Company-Confidential",
		"MSIP_Label_" + directory.BuiltinLabelConfidentialUUID + "_Enabled: true",
		"MSIP_Label_" + directory.BuiltinLabelConfidentialUUID + "_Name: Confidential",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in stamped message:\n%s", want, s)
		}
	}
	if strings.Contains(s, "spoofed-id") || strings.Contains(s, "MSIP_Label_spoof") {
		t.Fatalf("spoofed header remained after stamp:\n%s", s)
	}
	meta := ExtractFromHeaders(stamped)
	if meta.LabelUUID != directory.BuiltinLabelConfidentialUUID || meta.Name != "Confidential" || !meta.HasLevel || meta.Level != 2 {
		t.Fatalf("unexpected extracted meta: %+v", meta)
	}
}

func assertMSIPOnlyExtraction(t *testing.T) {
	t.Helper()
	msipOnly := []byte("MSIP_Label_" + directory.BuiltinLabelInternalUUID + "_Enabled: true\r\nMSIP_Label_" + directory.BuiltinLabelInternalUUID + "_Name: Internal\r\n\r\nBody")
	mm := ExtractFromHeaders(msipOnly)
	if mm.LabelUUID != directory.BuiltinLabelInternalUUID || mm.Name != "Internal" {
		t.Fatalf("MSIP extraction failed: %+v", mm)
	}
}

func TestPickHighestAndWatermark(t *testing.T) {
	// Source: sensitivity policy spec requiring highest-level merge across email + attachments and safe watermark token rendering.
	pub := directory.SensitivityLabel{LabelUUID: directory.BuiltinLabelPublicUUID, Name: "Public", Level: 0, Enabled: true}
	strict := directory.SensitivityLabel{
		LabelUUID:        directory.BuiltinLabelStrictlyConfidentialUUID,
		Name:             "Strictly Confidential",
		Level:            3,
		WatermarkEnabled: true,
		WatermarkText:    "{email}\n{label} | {date}",
		Enabled:          true,
	}
	prov := fakeLabelProvider{
		settings: directory.DefaultSensitivityLabelSettings(),
		labels: map[string]directory.SensitivityLabel{
			pub.LabelUUID:    pub,
			strict.LabelUUID: strict,
		},
	}
	best, ok, err := PickHighestLabel(prov, pub.LabelUUID, "", strict.LabelUUID)
	if err != nil || !ok || best.LabelUUID != strict.LabelUUID {
		t.Fatalf("PickHighestLabel = (%v, %+v, %v), want Strictly Confidential", ok, best, err)
	}
	eff, ok := ResolveEffective(prov, strict.LabelUUID, "alice@hermesdns.com\r\nEvil", time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC))
	if !ok || !eff.WatermarkEnabled || strings.ContainsAny(eff.WatermarkText, "\r\n") || !strings.Contains(eff.WatermarkText, "Strictly Confidential") {
		t.Fatalf("unexpected effective watermark: ok=%v eff=%+v", ok, eff)
	}
}

func TestStoreSetReadClearItemLabelAndDowngrade(t *testing.T) {
	// Source: mail & calendar named-property sync spec requiring downgrading Confidential (3) to Public (0) to reset PrSensitivity.
	st, err := objectstore.Open(filepath.Join(t.TempDir(), "mb"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	})
	id, err := st.CreateMessage(mapi.PrivateFIDInbox, &oxcmail.Message{Props: mapi.PropertyValues{{Tag: mapi.PrSubject, Value: "Label me"}}})
	if err != nil {
		t.Fatal(err)
	}
	conf := directory.SensitivityLabel{LabelUUID: directory.BuiltinLabelConfidentialUUID, Name: "Confidential", Level: 2, MAPISensitivity: 3}
	mustSetReadLabel(t, st, id, conf)
	assertDowngradeAndClear(t, st, id)
}

func mustSetReadLabel(t *testing.T, st *objectstore.Store, id int64, lbl directory.SensitivityLabel) {
	t.Helper()
	if err := SetItemLabel(st, id, lbl); err != nil {
		t.Fatal(err)
	}
	got := ReadItemLabel(st, id)
	if got.LabelUUID != lbl.LabelUUID || got.Name != lbl.Name || got.Level != lbl.Level {
		t.Fatalf("ReadItemLabel mismatch: %+v", got)
	}
}

func assertDowngradeAndClear(t *testing.T, st *objectstore.Store, id int64) {
	t.Helper()
	pub := directory.SensitivityLabel{LabelUUID: directory.BuiltinLabelPublicUUID, Name: "Public", Level: 0, MAPISensitivity: 0}
	if err := SetItemLabel(st, id, pub); err != nil {
		t.Fatal(err)
	}
	pv, err := st.GetMessageProperties(id, mapi.PrSensitivity)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := pv.Get(mapi.PrSensitivity)
	if !ok || v != int32(0) {
		t.Fatalf("PrSensitivity after downgrade = (%v, %v), want 0", v, ok)
	}
	if err := ClearItemLabel(st, id); err != nil {
		t.Fatal(err)
	}
	if cleared := ReadItemLabel(st, id); cleared.LabelUUID != "" {
		t.Fatalf("expected cleared label, got %+v", cleared)
	}
}
