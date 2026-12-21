package objectstore

import (
	"hermex/internal/mapi"
	"hermex/internal/oxcfg"
)

// GetCategoryList reads and decodes the mailbox's master category list from the
// Calendar folder's IPM.Configuration.CategoryList FAI message ([MS-OXOCFG] 2.2.5.2.2).
func (s *Store) GetCategoryList() (oxcfg.List, bool, error) {
	cfg, found, err := s.GetFAIConfig(int64(mapi.PrivateFIDCalendar), oxcfg.CategoryListClass)
	if err != nil || !found {
		return oxcfg.List{}, false, err
	}
	l, err := oxcfg.Decode(cfg.XMLRaw)
	if err != nil {
		return oxcfg.List{}, false, err
	}
	return l, true, nil
}

// SetCategoryList encodes and saves the mailbox's master category list into the
// Calendar folder's IPM.Configuration.CategoryList FAI message.
func (s *Store) SetCategoryList(l oxcfg.List) error {
	body, err := oxcfg.Encode(l)
	if err != nil {
		return err
	}
	return s.PutFAIConfig(int64(mapi.PrivateFIDCalendar), oxcfg.CategoryListClass, FAIConfig{
		HasXML: true,
		XMLRaw: body,
	})
}
