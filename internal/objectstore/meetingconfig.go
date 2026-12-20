package objectstore

import (
	"errors"

	"hermex/internal/mapi"
)

// hermexStoreNamespace is hermEX's private named-property GUID for store-level
// settings that have no MS-OXPROPS counterpart. A named property is used rather
// than a fixed proptag because the 0x8000 and up range those would have to live in
// is the named-property id space itself, so a hand-picked tag there would collide
// with whatever the store allocates next.
var hermexStoreNamespace = mapi.GUID{
	Data1: 0x4E2A7C61, Data2: 0x8B93, Data3: 0x4D05,
	Data4: [8]byte{0xA1, 0x77, 0x3C, 0x6E, 0x91, 0x0B, 0x25, 0x48},
}

// nameRemoveRequestOnResponse names the flag that decides whether responding to a
// meeting request also takes the request mail out of the Inbox.
var nameRemoveRequestOnResponse = mapi.PropertyName{
	Kind: mapi.MnidString, GUID: hermexStoreNamespace, Name: "RemoveMeetingRequestOnResponse",
}

// nameLeaveCancellationsUnprocessed names the flag that stops a delivered meeting
// cancellation from being applied to the calendar.
var nameLeaveCancellationsUnprocessed = mapi.PropertyName{
	Kind: mapi.MnidString, GUID: hermexStoreNamespace, Name: "LeaveMeetingCancellationsUnprocessed",
}

// nameAllowPartialSeriesAccept names the flag that enables partial acceptance of
// recurring meeting requests on room/equipment mailboxes when only some dates conflict.
var nameAllowPartialSeriesAccept = mapi.PropertyName{
	Kind: mapi.MnidString, GUID: hermexStoreNamespace, Name: "AllowPartialSeriesAccept",
}

// nameMaxConflictInstances names the maximum conflicting occurrences allowed before
// a partial-accept mailbox declines the entire recurring series (0 = unlimited).
var nameMaxConflictInstances = mapi.PropertyName{
	Kind: mapi.MnidString, GUID: hermexStoreNamespace, Name: "MaxConflictInstances",
}

// nameMaxConflictPercent names the maximum conflicting percentage (0..100) allowed
// before a partial-accept mailbox declines the entire recurring series (0 = unlimited).
var nameMaxConflictPercent = mapi.PropertyName{
	Kind: mapi.MnidString, GUID: hermexStoreNamespace, Name: "MaxConflictPercent",
}

// nameConflictHorizonDays names how many days ahead series conflict scanning expands
// recurring invitations (0 uses the default 180-day horizon; capped at 730 days).
var nameConflictHorizonDays = mapi.PropertyName{
	Kind: mapi.MnidString, GUID: hermexStoreNamespace, Name: "ConflictHorizonDays",
}

// DefaultConflictHorizonDays and MaxConflictHorizonDays bound recurring series
// conflict scanning when ConflictHorizonDays is unset or oversized.
const (
	DefaultConflictHorizonDays int32 = 180
	MaxConflictHorizonDays     int32 = 730
)

// MeetingConfig is a mailbox's meeting-request handling configuration. The first
// three fields are the automatic-processing settings (PR_SCHDINFO_*): AutoAccept is
// the master switch, and when it is false the mailbox does no automatic processing
// and meeting requests are delivered for manual handling; when it is true,
// conflict-free requests are accepted, and DeclineRecurring and DeclineConflict
// additionally decline recurring or conflicting requests.
//
// AllowPartialSeriesAccept, MaxConflictInstances, MaxConflictPercent and
// ConflictHorizonDays tune recurring series conflict handling when AutoAccept and
// DeclineConflict are enabled.
//
// RemoveRequestOnResponse and LeaveCancellationsUnprocessed are independent of
// those options.
type MeetingConfig struct {
	AutoAccept       bool
	DeclineRecurring bool
	DeclineConflict  bool
	// RemoveRequestOnResponse moves the request mail to Deleted Items once the
	// response is recorded, the way Outlook's "delete meeting requests and
	// notifications from Inbox after responding" option does. It applies to every
	// response, whether a person made it or automatic processing did. It defaults
	// to false, so a mailbox keeps the request until someone turns this on.
	RemoveRequestOnResponse bool
	// LeaveCancellationsUnprocessed stops a delivered meeting cancellation from
	// marking the meeting cancelled in the calendar, so the attendee handles it by
	// hand. It defaults to false, so cancellations are processed the way Outlook
	// processes them; the field is phrased as the exception so that a
	// configuration that never names it keeps that default.
	LeaveCancellationsUnprocessed bool
	// AllowPartialSeriesAccept accepts conflict-free occurrences of a recurring
	// invitation while excluding only conflicting dates via EXDATE when within
	// MaxConflictInstances and MaxConflictPercent thresholds.
	AllowPartialSeriesAccept bool
	// MaxConflictInstances declines the whole series when conflicting dates exceed
	// this count (0 means no instance-count cap).
	MaxConflictInstances int32
	// MaxConflictPercent declines the whole series when conflicting dates exceed
	// this percentage of total occurrences (0 means no percentage cap, max 100).
	MaxConflictPercent int32
	// ConflictHorizonDays sets the recurrence scan horizon in days (0 = 180, max 730).
	ConflictHorizonDays int32
}

// namedFlagTag resolves a private boolean flag's tag for this store. create
// allocates the named-property id, which a write needs and a read must not do.
func (s *Store) namedFlagTag(name mapi.PropertyName, create bool) (mapi.PropTag, error) {
	return s.namedTypedTag(name, mapi.PtBoolean, create)
}

// namedTypedTag resolves a private named property tag of typ for this store.
func (s *Store) namedTypedTag(name mapi.PropertyName, typ mapi.PropType, create bool) (mapi.PropTag, error) {
	ids, err := s.GetNamedPropIDs(create, []mapi.PropertyName{name})
	if err != nil || len(ids) == 0 || ids[0] == 0 {
		return 0, err
	}
	return mapi.MakeTag(ids[0], typ), nil
}

// namedFlag reads a private boolean flag, false when the store never set it.
func (s *Store) namedFlag(name mapi.PropertyName) (bool, error) {
	tag, err := s.namedFlagTag(name, false)
	if err != nil || tag == 0 {
		return false, err
	}
	props, err := s.GetStoreProperties(tag)
	if err != nil {
		return false, err
	}
	return boolProp(props, tag), nil
}

// namedLong reads a private int32 store property, 0 when unset.
func (s *Store) namedLong(name mapi.PropertyName) (int32, error) {
	tag, err := s.namedTypedTag(name, mapi.PtLong, false)
	if err != nil || tag == 0 {
		return 0, err
	}
	props, err := s.GetStoreProperties(tag)
	if err != nil {
		return 0, err
	}
	v, ok := props.Get(tag)
	if !ok {
		return 0, nil
	}
	n, isLong := v.(int32)
	if !isLong {
		return 0, nil
	}
	return n, nil
}

// GetMeetingConfig reads the mailbox's meeting-request handling settings; an unset
// property reads as false/0 (the default: no automatic processing of requests, the
// request mail is kept, cancellations are processed, and partial series accept is off).
func (s *Store) GetMeetingConfig() (MeetingConfig, error) {
	props, err := s.GetStoreProperties(
		mapi.PrScheduleInfoAutoAccept,
		mapi.PrScheduleInfoDisallowRecurring,
		mapi.PrScheduleInfoDisallowOverlap,
	)
	if err != nil {
		return MeetingConfig{}, err
	}
	remove, err1 := s.namedFlag(nameRemoveRequestOnResponse)
	leave, err2 := s.namedFlag(nameLeaveCancellationsUnprocessed)
	partial, err3 := s.namedFlag(nameAllowPartialSeriesAccept)
	maxInst, err4 := s.namedLong(nameMaxConflictInstances)
	maxPct, err5 := s.namedLong(nameMaxConflictPercent)
	horizon, err6 := s.namedLong(nameConflictHorizonDays)
	if err := errors.Join(err1, err2, err3, err4, err5, err6); err != nil {
		return MeetingConfig{}, err
	}
	return MeetingConfig{
		AutoAccept:                    boolProp(props, mapi.PrScheduleInfoAutoAccept),
		DeclineRecurring:              boolProp(props, mapi.PrScheduleInfoDisallowRecurring),
		DeclineConflict:               boolProp(props, mapi.PrScheduleInfoDisallowOverlap),
		RemoveRequestOnResponse:       remove,
		LeaveCancellationsUnprocessed: leave,
		AllowPartialSeriesAccept:      partial,
		MaxConflictInstances:          maxInst,
		MaxConflictPercent:            maxPct,
		ConflictHorizonDays:           horizon,
	}, nil
}

// SetMeetingResponseFlags writes only the user's two meeting-handling flags, each
// left unchanged when nil. Each setting is its own store property, so writing
// only these keeps a concurrent operator change to automatic acceptance, which a
// whole-config write from a stale read would erase.
func (s *Store) SetMeetingResponseFlags(removeRequest, leaveCancellations *bool) error {
	var props mapi.PropertyValues
	for name, value := range map[mapi.PropertyName]*bool{
		nameRemoveRequestOnResponse:       removeRequest,
		nameLeaveCancellationsUnprocessed: leaveCancellations,
	} {
		if value == nil {
			continue
		}
		tag, err := s.namedFlagTag(name, true)
		if err != nil {
			return err
		}
		if tag != 0 {
			props = append(props, mapi.TaggedPropVal{Tag: tag, Value: *value})
		}
	}
	if len(props) == 0 {
		return nil
	}
	return s.SetStoreProperties(props)
}

// SetMeetingConfig replaces the mailbox's meeting-request handling settings.
func (s *Store) SetMeetingConfig(cfg MeetingConfig) error {
	props := mapi.PropertyValues{
		{Tag: mapi.PrScheduleInfoAutoAccept, Value: cfg.AutoAccept},
		{Tag: mapi.PrScheduleInfoDisallowRecurring, Value: cfg.DeclineRecurring},
		{Tag: mapi.PrScheduleInfoDisallowOverlap, Value: cfg.DeclineConflict},
	}
	boolFields := []struct {
		name  mapi.PropertyName
		value bool
	}{
		{nameRemoveRequestOnResponse, cfg.RemoveRequestOnResponse},
		{nameLeaveCancellationsUnprocessed, cfg.LeaveCancellationsUnprocessed},
		{nameAllowPartialSeriesAccept, cfg.AllowPartialSeriesAccept},
	}
	for i := range boolFields {
		tag, err := s.namedFlagTag(boolFields[i].name, true)
		if err != nil {
			return err
		}
		if tag != 0 {
			props = append(props, mapi.TaggedPropVal{Tag: tag, Value: boolFields[i].value})
		}
	}
	longFields := []struct {
		name  mapi.PropertyName
		value int32
	}{
		{nameMaxConflictInstances, clampNonNeg(cfg.MaxConflictInstances)},
		{nameMaxConflictPercent, clampRange(cfg.MaxConflictPercent, 0, 100)},
		{nameConflictHorizonDays, clampRange(cfg.ConflictHorizonDays, 0, MaxConflictHorizonDays)},
	}
	for i := range longFields {
		tag, err := s.namedTypedTag(longFields[i].name, mapi.PtLong, true)
		if err != nil {
			return err
		}
		if tag != 0 {
			props = append(props, mapi.TaggedPropVal{Tag: tag, Value: longFields[i].value})
		}
	}
	return s.SetStoreProperties(props)
}

func clampNonNeg(v int32) int32 {
	if v < 0 {
		return 0
	}
	return v
}

func clampRange(v, minVal, maxVal int32) int32 {
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}
