package objectstore

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"hermex/internal/mapi"
)

// DeliverMeetingRequests values per [MS-OXWSDLGM] DeliverMeetingRequestsType.
const (
	DeliverDelegatesOnly        = "DelegatesOnly"
	DeliverDelegatesAndMe       = "DelegatesAndMe"
	DeliverDelegatesAndSendInfo = "DelegatesAndSendInformationToMe"
	DeliverNoForward            = "NoForward"
)

// DelegateFlags holds per-delegate routing, privacy, and Autodiscover auto-mapping flags ([MS-OXWSDLGM]).
type DelegateFlags struct {
	ReceiveCopiesOfMeetingMessages bool  `json:"receive_copies_of_meeting_messages"`
	ViewPrivateItems               bool  `json:"view_private_items"`
	AutoMap                        *bool `json:"auto_map,omitempty"`
}

// AutoMapEnabled reports whether Autodiscover auto-mapping is enabled for this grant.
// A nil pointer preserves the default-on behavior for existing records.
func (f DelegateFlags) AutoMapEnabled() bool {
	return f.AutoMap == nil || *f.AutoMap
}

// DelegateSettings holds mailbox-level DeliverMeetingRequests and per-delegate flags.
type DelegateSettings struct {
	DeliverMeetingRequests string                   `json:"deliver_meeting_requests"`
	Flags                  map[string]DelegateFlags `json:"flags"`
}

var delegateSettingsName = mapi.PropertyName{
	Kind: mapi.MnidString,
	GUID: hermexStoreNamespace,
	Name: "DelegateSettings",
}

// ValidDeliverMeetingRequests reports whether mode is a legal EWS DeliverMeetingRequestsType.
func ValidDeliverMeetingRequests(mode string) bool {
	switch mode {
	case DeliverDelegatesOnly, DeliverDelegatesAndMe, DeliverDelegatesAndSendInfo, DeliverNoForward:
		return true
	}
	return false
}

// GetDelegates returns the mailbox's public-delegate list, the SMTP addresses
// permitted to act for this mailbox, or nil when none have been set. The list
// lives as a single store-root property (PrAbDelegates), the same "everything is
// a property" shape the out-of-office and ActiveSync stores use, mirroring the
// reference's per-mailbox delegate storage.
func (s *Store) GetDelegates() ([]string, error) {
	props, err := s.GetStoreProperties(mapi.PrAbDelegates)
	if err != nil {
		return nil, err
	}
	v, ok := props.Get(mapi.PrAbDelegates)
	if !ok {
		return nil, nil
	}
	raw, ok := v.(string)
	if !ok || raw == "" {
		return nil, nil
	}
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, err
	}
	return list, nil
}

// UpdateDelegates applies update to the public-delegate list inside one write
// transaction, so an edit made through another protocol (EWS AddDelegate, the
// Outlook address book, webmail) between this read and this write is not erased.
// update must not touch the store; see updateStoreString.
func (s *Store) UpdateDelegates(update func(list []string) []string) error {
	return s.updateJSONList(mapi.PrAbDelegates, update)
}

// UpdatePublicDelegates applies update to both the public-delegate list
// (PrAbDelegates) and the send-on-behalf list (PrAbSendOnBehalf) inside one write
// transaction, keeping NSPI ModLinkAtt send-on-behalf and shared store-open grants
// consistent without erasing concurrent edits to either list.
func (s *Store) UpdatePublicDelegates(update func(list []string) []string) (err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if err := s.txUpdateJSONList(tx, mapi.PrAbDelegates, update); err != nil {
		return err
	}
	if err := s.txUpdateJSONList(tx, mapi.PrAbSendOnBehalf, update); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) txUpdateJSONList(tx *sql.Tx, tag mapi.PropTag, update func(list []string) []string) error {
	if isCIDProp(tag) {
		return fmt.Errorf("objectstore: %s is stored outside the property table", tag)
	}
	raw, err := s.txStoreString(tx, tag)
	if err != nil {
		return err
	}
	var list []string
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &list); err != nil {
			return err
		}
	}
	next, err := json.Marshal(update(list))
	if err != nil {
		return err
	}
	enc, err := s.storedPropval(tag, string(next))
	if err != nil {
		return fmt.Errorf("objectstore: encode %s: %w", tag, err)
	}
	res, err := tx.Exec(
		`INSERT INTO store_properties (proptag, propval) VALUES (?, ?)
		 ON CONFLICT(proptag) DO UPDATE SET propval = excluded.propval`,
		int64(uint32(tag)), enc)
	if err != nil {
		return err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rows < 1 {
		return fmt.Errorf("objectstore: updating %s affected %d rows", tag, rows)
	}
	return nil
}

// UpdateSendAs applies update to the send-as list inside one write transaction,
// like UpdateDelegates.
func (s *Store) UpdateSendAs(update func(list []string) []string) error {
	return s.updateJSONList(mapi.PrAbSendAs, update)
}

// UpdateSendOnBehalf applies update to the send-on-behalf list inside one write
// transaction, like UpdateDelegates.
func (s *Store) UpdateSendOnBehalf(update func(list []string) []string) error {
	return s.updateJSONList(mapi.PrAbSendOnBehalf, update)
}

// updateJSONList applies update to a store-root address list held as a JSON
// array string, reading and writing it in one transaction.
func (s *Store) updateJSONList(tag mapi.PropTag, update func(list []string) []string) error {
	return s.updateStoreString(tag, func(raw string) (string, bool, error) {
		var list []string
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &list); err != nil {
				return "", false, err
			}
		}
		next, err := json.Marshal(update(list))
		if err != nil {
			return "", false, err
		}
		return string(next), true, nil
	})
}

// SetDelegates replaces the mailbox's public-delegate list with the given SMTP
// addresses. An empty list clears it (a later read returns no delegates).
func (s *Store) SetDelegates(list []string) error {
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return s.SetStoreProperties(mapi.PropertyValues{
		{Tag: mapi.PrAbDelegates, Value: string(raw)},
	})
}

func defaultDelegateSettings() DelegateSettings {
	return DelegateSettings{
		DeliverMeetingRequests: DeliverDelegatesAndMe,
		Flags:                  map[string]DelegateFlags{},
	}
}

func normalizeDelegateSettings(ds DelegateSettings) DelegateSettings {
	if !ValidDeliverMeetingRequests(ds.DeliverMeetingRequests) {
		ds.DeliverMeetingRequests = DeliverDelegatesAndMe
	}
	out := DelegateSettings{
		DeliverMeetingRequests: ds.DeliverMeetingRequests,
		Flags:                  make(map[string]DelegateFlags, len(ds.Flags)),
	}
	for k, v := range ds.Flags {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk != "" {
			out.Flags[lk] = v
		}
	}
	return out
}

// GetDelegateSettings reads the mailbox's DeliverMeetingRequests mode and per-delegate flags.
func (s *Store) GetDelegateSettings() (DelegateSettings, error) {
	tag, ok, err := s.namedProptag(delegateSettingsName, mapi.PtUnicode, false)
	if err != nil || !ok {
		return defaultDelegateSettings(), err
	}
	props, err := s.GetStoreProperties(tag)
	if err != nil {
		return defaultDelegateSettings(), err
	}
	rawVal, has := props.Get(tag)
	if !has {
		return defaultDelegateSettings(), nil
	}
	rawStr, ok := rawVal.(string)
	if !ok || rawStr == "" {
		return defaultDelegateSettings(), nil
	}
	var ds DelegateSettings
	if err := json.Unmarshal([]byte(rawStr), &ds); err != nil {
		return defaultDelegateSettings(), err
	}
	return normalizeDelegateSettings(ds), nil
}

// SetDelegateSettings persists the mailbox's DeliverMeetingRequests and delegate flags.
func (s *Store) SetDelegateSettings(ds DelegateSettings) error {
	norm := normalizeDelegateSettings(ds)
	tag, ok, err := s.namedProptag(delegateSettingsName, mapi.PtUnicode, true)
	if err != nil || !ok {
		return err
	}
	raw, err := json.Marshal(norm)
	if err != nil {
		return err
	}
	return s.SetStoreProperties(mapi.PropertyValues{{Tag: tag, Value: string(raw)}})
}

// UpdateDelegateSettings atomically reads, transforms, and persists DelegateSettings.
func (s *Store) UpdateDelegateSettings(update func(*DelegateSettings)) error {
	tag, ok, err := s.namedProptag(delegateSettingsName, mapi.PtUnicode, true)
	if err != nil || !ok {
		return err
	}
	return s.updateStoreString(tag, func(raw string) (string, bool, error) {
		ds := defaultDelegateSettings()
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &ds); err != nil {
				return "", false, err
			}
		}
		ds = normalizeDelegateSettings(ds)
		update(&ds)
		ds = normalizeDelegateSettings(ds)
		next, err := json.Marshal(ds)
		if err != nil {
			return "", false, err
		}
		return string(next), true, nil
	})
}

// DelegateCanViewPrivate reports whether grantee holds ViewPrivateItems=true on this mailbox.
func (s *Store) DelegateCanViewPrivate(grantee string) (bool, error) {
	ds, err := s.GetDelegateSettings()
	if err != nil {
		return false, err
	}
	flags, ok := ds.Flags[strings.ToLower(strings.TrimSpace(grantee))]
	return ok && flags.ViewPrivateItems, nil
}

// AutoMapEligible reports whether grantee holds a full-access store-owner or
// delegate grant on this mailbox, and whether Autodiscover auto-mapping is
// enabled for that grant. Single-folder ACL grants alone are not eligible.
func (s *Store) AutoMapEligible(grantee string) (eligible, autoMap bool, err error) {
	owner, err := s.IsStoreOwner(grantee)
	if err != nil {
		return false, false, err
	}
	isDel := false
	if !owner {
		dels, dErr := s.GetDelegates()
		if dErr != nil {
			return false, false, dErr
		}
		isDel = containsAddrFold(dels, grantee)
	}
	if !owner && !isDel {
		return false, false, nil
	}
	ds, err := s.GetDelegateSettings()
	if err != nil {
		return false, false, err
	}
	fl := ds.Flags[strings.ToLower(strings.TrimSpace(grantee))]
	return true, fl.AutoMapEnabled(), nil
}

func containsAddrFold(list []string, target string) bool {
	want := strings.ToLower(strings.TrimSpace(target))
	if want == "" {
		return false
	}
	for i := range list {
		if strings.ToLower(strings.TrimSpace(list[i])) == want {
			return true
		}
	}
	return false
}
