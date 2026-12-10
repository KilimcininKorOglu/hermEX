package objectstore

import (
	"fmt"

	"hermex/internal/mapi"
	"hermex/internal/oxcfg"
	"hermex/internal/oxcmail"
)

// GetWorkHours reads the mailbox's IPM.Configuration.WorkHours FAI message in
// the Calendar folder ([MS-OXOCFG] 2.2.5.2). If none is stored yet, ok is false
// and default working hours are returned.
func (s *Store) GetWorkHours() (oxcfg.WorkHours, bool, error) {
	id, found, err := s.FindAssociatedByClass(int64(mapi.PrivateFIDCalendar), oxcfg.WorkHoursClass)
	if err != nil {
		return oxcfg.DefaultWorkHours(), false, err
	}
	if !found || id == 0 {
		return oxcfg.DefaultWorkHours(), false, nil
	}
	msg, err := s.OpenMessage(id)
	if err != nil {
		return oxcfg.DefaultWorkHours(), false, err
	}
	raw := extractWorkHoursXML(msg.Props)
	if len(raw) == 0 {
		return oxcfg.DefaultWorkHours(), false, nil
	}
	wh, err := oxcfg.DecodeWorkHours(raw)
	if err != nil {
		return oxcfg.DefaultWorkHours(), false, fmt.Errorf("objectstore: decode work hours: %w", err)
	}
	return wh, true, nil
}

func extractWorkHoursXML(props mapi.PropertyValues) []byte {
	if val, ok := props.Get(mapi.PrRoamingXmlStream); ok {
		if b, isBytes := val.([]byte); isBytes && len(b) > 0 {
			return b
		}
	}
	if val, ok := props.Get(mapi.PrBody); ok {
		if str, isStr := val.(string); isStr && str != "" {
			return []byte(str)
		}
	}
	return nil
}

// SetWorkHours writes the mailbox's IPM.Configuration.WorkHours FAI message in
// the Calendar folder, creating it if absent and updating it in place otherwise.
func (s *Store) SetWorkHours(wh oxcfg.WorkHours) error {
	raw, err := wh.Encode()
	if err != nil {
		return err
	}
	id, found, err := s.FindAssociatedByClass(int64(mapi.PrivateFIDCalendar), oxcfg.WorkHoursClass)
	if err != nil {
		return err
	}
	var props mapi.PropertyValues
	props.Set(mapi.PrRoamingDatatypes, int32(2))
	props.Set(mapi.PrRoamingXmlStream, raw)
	if found && id != 0 {
		if err := s.SetMessageProperties(id, props); err != nil {
			return err
		}
		return s.RemoveCalendarAvailability()
	}
	props.Set(mapi.PrMessageClass, oxcfg.WorkHoursClass)
	props.Set(mapi.PrAssociated, true)
	createdID, err := s.CreateMessage(int64(mapi.PrivateFIDCalendar), &oxcmail.Message{Props: props})
	if err != nil {
		return err
	}
	if createdID <= 0 {
		return fmt.Errorf("objectstore: failed creating work hours FAI message")
	}
	return s.RemoveCalendarAvailability()
}
