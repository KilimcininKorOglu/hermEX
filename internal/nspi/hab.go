package nspi

import (
	"slices"

	"hermex/internal/directory"
	"hermex/internal/mapi"
)

// habMetaReader is the optional directory capability providing HAB and org-chart
// metadata (SeniorityIndex, IsHierarchicalGroup, ManagerEmail) for NSPI entries.
type habMetaReader interface {
	GetUserHABMeta(address string) (directory.UserHABMeta, bool, error)
}

var _ habMetaReader = (*directory.SQLDirectory)(nil)

var habMetaProptags = []mapi.PropTag{
	mapi.PrAddressBookSeniorityIndex,
	mapi.PrAddressBookHierarchicalIsHierarchicalGrp,
	mapi.PrAddressBookManagerDN,
}

func (s *Server) habProps(u galUser, requested []mapi.PropTag) []mapi.TaggedPropVal {
	if !anyTagRequested(requested, habMetaProptags) {
		return nil
	}
	hr, ok := s.gal.(habMetaReader)
	if !ok {
		return nil
	}
	meta, found, err := hr.GetUserHABMeta(u.smtp)
	if err != nil || !found {
		return nil
	}
	return buildHABPropVals(meta, requested)
}

func buildHABPropVals(meta directory.UserHABMeta, requested []mapi.PropTag) []mapi.TaggedPropVal {
	var extra []mapi.TaggedPropVal
	if meta.SeniorityIndex != 0 && slices.Contains(requested, mapi.PrAddressBookSeniorityIndex) {
		// #nosec G115 -- SeniorityIndex is a signed 32-bit wire field ([MS-OXOABK] §2.2.3.24)
		extra = append(extra, mapi.TaggedPropVal{Tag: mapi.PrAddressBookSeniorityIndex, Value: int32(meta.SeniorityIndex)})
	}
	if meta.IsHierarchicalGroup && slices.Contains(requested, mapi.PrAddressBookHierarchicalIsHierarchicalGrp) {
		extra = append(extra, mapi.TaggedPropVal{Tag: mapi.PrAddressBookHierarchicalIsHierarchicalGrp, Value: true})
	}
	if meta.ManagerEmail != "" && slices.Contains(requested, mapi.PrAddressBookManagerDN) {
		extra = append(extra, mapi.TaggedPropVal{Tag: mapi.PrAddressBookManagerDN, Value: userDN(meta.ManagerEmail)})
	}
	return extra
}
