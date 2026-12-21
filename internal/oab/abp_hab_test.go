package oab

import (
	"testing"

	"hermex/internal/directory"
)

func TestOABv4RoundTripHABAttributes(t *testing.T) {
	rec := directoryRecordToOAB(directory.OABRecord{
		Address:             "alice@acme.test",
		DisplayName:         "Alice Kaya",
		DisplayType:         0,
		Props:               map[uint32]string{},
		ManagerEmail:        "boss@acme.test",
		SeniorityIndex:      85,
		IsHierarchicalGroup: true,
	})
	raw, err := BuildFullDetails(HeaderMeta{
		Name:          `\Global Address List`,
		DN:            "/",
		Seq:           1,
		ContainerGUID: "11111111-2222-4333-8444-555555555555",
	}, []Record{rec})
	if err != nil {
		t.Fatalf("BuildFullDetails: %v", err)
	}
	parsed, err := ParseFullDetails(raw)
	if err != nil {
		t.Fatalf("ParseFullDetails: %v", err)
	}
	if len(parsed.Records) != 1 {
		t.Fatalf("parsed record count = %d, want 1", len(parsed.Records))
	}
	props := parsed.Records[0]
	wantMgr := "/o=hermex/ou=hermex/cn=Recipients/cn=boss@acme.test"
	if got := props[tagManagerDN]; got != wantMgr {
		t.Errorf("tagManagerDN = %v, want %q", got, wantMgr)
	}
	if got := props[tagSeniorityIndex]; got != uint32(85) {
		t.Errorf("tagSeniorityIndex = %v, want 85", got)
	}
	if got := props[tagIsHierarchicalGroup]; got != true {
		t.Errorf("tagIsHierarchicalGroup = %v, want true", got)
	}
}
