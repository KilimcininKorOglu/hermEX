package oxcmail

import (
	"strings"
	"testing"

	"hermex/internal/mapi"
)

func TestSensitivityHeaderRoundTrip(t *testing.T) {
	// Source: sensitivity header/named-property sync spec requiring X-Hermex-Sensitivity-* and MSIP_Label_* round-trip via PS_PUBLIC_STRINGS.
	resolver, names := namedResolver()
	raw := []byte("From: alice@corp.test\r\n" +
		"To: bob@corp.test\r\n" +
		"Subject: Classified\r\n" +
		"X-Hermex-Sensitivity-Label: 11111111-1111-4111-8111-000000000003\r\n" +
		"X-Hermex-Sensitivity-Name: Confidential\r\n" +
		"X-Hermex-Sensitivity-Level: 2\r\n" +
		"Sensitivity: Company-Confidential\r\n\r\nSecret body\r\n")
	msg, err := Import(raw, Options{Resolver: resolver})
	mustImport(t, err)

	idKey := mapi.PropertyName{Kind: mapi.MnidString, GUID: mapi.PsPublicStrings, Name: "HermexSensitivityLabelID"}
	if _, ok := names[idKey]; !ok {
		t.Fatal("expected HermexSensitivityLabelID named property to be promoted")
	}
	if _, ok := internetHeader(msg.Props, names, "X-Hermex-Sensitivity-Label"); ok {
		t.Fatal("canonical X-Hermex-Sensitivity-Label must not be duplicated in PS_INTERNET_HEADERS")
	}
	exported, err := Export(msg, Options{Resolver: resolver, PropName: nameOf(names)})
	if err != nil {
		t.Fatal(err)
	}
	s := string(exported)
	for _, want := range []string{
		"X-Hermex-Sensitivity-Label: 11111111-1111-4111-8111-000000000003",
		"X-Hermex-Sensitivity-Name: Confidential",
		"X-Hermex-Sensitivity-Level: 2",
		"MSIP_Label_11111111-1111-4111-8111-000000000003_Enabled: true",
		"MSIP_Label_11111111-1111-4111-8111-000000000003_Name: Confidential",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in exported MIME:\n%s", want, s)
		}
	}
}
