package nspi

import (
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
)

type habFakeGAL struct {
	directory.StaticAccounts
	meta map[string]directory.UserHABMeta
}

func (h habFakeGAL) GetUserHABMeta(address string) (directory.UserHABMeta, bool, error) {
	m, ok := h.meta[address]
	return m, ok, nil
}

func TestGetPropsEmitsHABAttributes(t *testing.T) {
	gal := habFakeGAL{
		StaticAccounts: directory.StaticAccounts{
			"alice@hermex.test": {Password: "x", MailboxPath: "/mb/a"},
		},
		meta: map[string]directory.UserHABMeta{
			"alice@hermex.test": {
				SeniorityIndex:      75,
				IsHierarchicalGroup: true,
				ManagerEmail:        "boss@hermex.test",
			},
		},
	}
	s := NewServer(gal, testGUID)
	result, row := decodeGetProps(t, s.GetProps(buildGetProps(stat{curRec: midBase, codePage: 1252},
		[]mapi.PropTag{
			mapi.PrAddressBookSeniorityIndex,
			mapi.PrAddressBookHierarchicalIsHierarchicalGrp,
			mapi.PrAddressBookManagerDN,
		}), testCaller))
	if result != ecSuccess {
		t.Fatalf("result = %#x, want ecSuccess", result)
	}
	if v, ok := row.Get(mapi.PrAddressBookSeniorityIndex); !ok || v != int32(75) {
		t.Errorf("SeniorityIndex = %v (ok=%v), want 75", v, ok)
	}
	if v, ok := row.Get(mapi.PrAddressBookHierarchicalIsHierarchicalGrp); !ok || v != true {
		t.Errorf("IsHierarchicalGroup = %v (ok=%v), want true", v, ok)
	}
	wantDN := userDN("boss@hermex.test")
	if v, ok := row.Get(mapi.PrAddressBookManagerDN); !ok || v != wantDN {
		t.Errorf("ManagerDN = %v (ok=%v), want %q", v, ok, wantDN)
	}
}
