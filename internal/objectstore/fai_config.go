package objectstore

import (
	"fmt"

	"hermex/internal/mapi"
	"hermex/internal/oxcfg"
	"hermex/internal/oxcmail"
)

// FAIConfig holds the three [MS-OXOCFG] streams of an associated configuration message.
type FAIConfig struct {
	DictRaw   []byte
	XMLRaw    []byte
	BinaryRaw []byte
	HasDict   bool
	HasXML    bool
	HasBinary bool
}

// GetFAIConfig reads the named IPM.Configuration.* FAI message in fid.
func (s *Store) GetFAIConfig(fid int64, class string) (FAIConfig, bool, error) {
	id, found, err := s.FindAssociatedByClass(fid, class)
	if err != nil || !found || id == 0 {
		return FAIConfig{}, false, err
	}
	msg, err := s.OpenMessage(id)
	if err != nil {
		return FAIConfig{}, false, err
	}
	return buildFAIConfigFromProps(msg.Props), true, nil
}

func buildFAIConfigFromProps(props mapi.PropertyValues) FAIConfig {
	dt := roamingDatatypes(props)
	cfg := FAIConfig{
		DictRaw:   faiStreamBytes(props, mapi.PrRoamingDictionary),
		XMLRaw:    faiStreamBytes(props, mapi.PrRoamingXmlStream),
		BinaryRaw: faiStreamBytes(props, mapi.PrRoamingBinary),
	}
	cfg.HasDict = len(cfg.DictRaw) > 0 || dt&mapi.RoamingDatatypeDict != 0
	cfg.HasXML = len(cfg.XMLRaw) > 0 || dt&mapi.RoamingDatatypeXML != 0
	cfg.HasBinary = len(cfg.BinaryRaw) > 0 || dt&mapi.RoamingDatatypeBinary != 0
	return cfg
}

func roamingDatatypes(props mapi.PropertyValues) uint32 {
	rawDT, ok := props.Get(mapi.PrRoamingDatatypes)
	if !ok {
		return 0
	}
	if iv, isInt := rawDT.(int32); isInt && iv >= 0 {
		return uint32(iv)
	}
	return 0
}

func faiStreamBytes(props mapi.PropertyValues, tag mapi.PropTag) []byte {
	v, ok := props.Get(tag)
	if !ok {
		return nil
	}
	if b, isBytes := v.([]byte); isBytes {
		return append([]byte(nil), b...)
	}
	if str, isStr := v.(string); isStr {
		return []byte(str)
	}
	return nil
}

// PutFAIConfig creates or updates the named IPM.Configuration.* FAI message in fid.
func (s *Store) PutFAIConfig(fid int64, class string, cfg FAIConfig) error {
	props, deletes := buildFAIConfigProps(cfg)
	id, found, err := s.FindAssociatedByClass(fid, class)
	if err != nil {
		return err
	}
	if found && id != 0 {
		return s.ModifyMessageProperties(id, props, deletes...)
	}
	props.Set(mapi.PrMessageClass, class)
	props.Set(mapi.PrSubject, class)
	props.Set(mapi.PrAssociated, true)
	createdID, err := s.CreateMessage(fid, &oxcmail.Message{Props: props})
	if err != nil {
		return err
	}
	if createdID <= 0 {
		return fmt.Errorf("objectstore: failed creating FAI config %s", class)
	}
	return nil
}

func buildFAIConfigProps(cfg FAIConfig) (mapi.PropertyValues, []mapi.PropTag) {
	var dt uint32
	var props mapi.PropertyValues
	var deletes []mapi.PropTag
	applyFAIStream := func(active bool, bit uint32, tag mapi.PropTag, raw []byte) {
		if active || len(raw) > 0 {
			dt |= bit
			props.Set(tag, ensureBytes(raw))
			return
		}
		deletes = append(deletes, tag)
	}
	applyFAIStream(cfg.HasBinary, mapi.RoamingDatatypeBinary, mapi.PrRoamingBinary, cfg.BinaryRaw)
	applyFAIStream(cfg.HasXML, mapi.RoamingDatatypeXML, mapi.PrRoamingXmlStream, cfg.XMLRaw)
	applyFAIStream(cfg.HasDict, mapi.RoamingDatatypeDict, mapi.PrRoamingDictionary, cfg.DictRaw)
	// #nosec G115 -- RoamingDatatypes uses only bits 0x1|0x2|0x4
	props.Set(mapi.PrRoamingDatatypes, int32(dt))
	return props, deletes
}

func ensureBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// DeleteFAIConfig deletes the named associated configuration message in fid.
func (s *Store) DeleteFAIConfig(fid int64, class string) (bool, error) {
	id, found, err := s.FindAssociatedByClass(fid, class)
	if err != nil || !found || id == 0 {
		return false, err
	}
	if err := s.DeleteObject(id); err != nil {
		return false, err
	}
	return true, nil
}

// GetAutocomplete reads and decodes the mailbox's IPM.Configuration.Autocomplete stream.
func (s *Store) GetAutocomplete() ([]oxcfg.AutocompleteEntry, error) {
	cfg, found, err := s.GetFAIConfig(int64(mapi.PrivateFIDInbox), oxcfg.AutocompleteClass)
	if err != nil || !found || len(cfg.BinaryRaw) == 0 {
		return nil, err
	}
	return oxcfg.ParseAutocomplete(cfg.BinaryRaw)
}

// RecordAutocompleteRecipients merges incoming recipients into IPM.Configuration.Autocomplete.
func (s *Store) RecordAutocompleteRecipients(incoming []oxcfg.AutocompleteEntry) error {
	if len(incoming) == 0 {
		return nil
	}
	cur, err := s.GetAutocomplete()
	if err != nil {
		return err
	}
	merged := oxcfg.UpsertAutocomplete(cur, incoming)
	bin, err := oxcfg.MarshalAutocomplete(merged)
	if err != nil {
		return err
	}
	return s.PutFAIConfig(int64(mapi.PrivateFIDInbox), oxcfg.AutocompleteClass, FAIConfig{
		HasBinary: true,
		BinaryRaw: bin,
	})
}

// GetOWASignature reads signature preferences from IPM.Configuration.OWA.UserOptions.
func (s *Store) GetOWASignature() (oxcfg.OWASignature, bool, error) {
	cfg, found, err := s.GetFAIConfig(int64(mapi.PrivateFIDRoot), oxcfg.OWAUserOptionsClass)
	if err != nil || !found || len(cfg.DictRaw) == 0 {
		return oxcfg.OWASignature{}, false, err
	}
	entries, err := oxcfg.DecodeRoamingDictionary(cfg.DictRaw)
	if err != nil {
		return oxcfg.OWASignature{}, false, err
	}
	return oxcfg.ParseOWASignature(entries), true, nil
}

// SetOWASignature updates signature preferences inside IPM.Configuration.OWA.UserOptions
// while preserving unrelated dictionary keys and XML/binary streams.
func (s *Store) SetOWASignature(sig oxcfg.OWASignature) error {
	cfg, found, err := s.GetFAIConfig(int64(mapi.PrivateFIDRoot), oxcfg.OWAUserOptionsClass)
	if err != nil {
		return err
	}
	var entries []oxcfg.RoamingDictEntry
	if found && len(cfg.DictRaw) > 0 {
		entries, err = oxcfg.DecodeRoamingDictionary(cfg.DictRaw)
		if err != nil {
			return err
		}
	}
	raw, err := oxcfg.EncodeRoamingDictionary(oxcfg.ApplyOWASignature(entries, sig))
	if err != nil {
		return err
	}
	cfg.HasDict = true
	cfg.DictRaw = raw
	return s.PutFAIConfig(int64(mapi.PrivateFIDRoot), oxcfg.OWAUserOptionsClass, cfg)
}
