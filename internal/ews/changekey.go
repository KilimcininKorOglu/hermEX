package ews

import (
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
)

// ConflictResolution constants ([MS-OXWSCORE] ConflictResolutionType).
const (
	conflictNeverOverwrite  = "NeverOverwrite"
	conflictAutoResolve     = "AutoResolve"
	conflictAlwaysOverwrite = "AlwaysOverwrite"
)

// changeKey is the EWS change key of a stored item: its change number, which
// every edit advances while the item id stays, so a client holding an older key
// can tell the item changed. A failed read is recorded and yields an empty key
// rather than a key that claims a version it does not name.
func changeKey(st *objectstore.Store, messageID int64) string {
	cn, err := st.MessageChangeNumber(messageID)
	if err != nil {
		st.LogSwallowedError("ews.change_key", err)
		return ""
	}
	return oxews.ChangeKey(cn)
}

func validConflictResolution(res string) (string, bool) {
	if res == "" {
		return conflictAutoResolve, true
	}
	switch res {
	case conflictNeverOverwrite, conflictAutoResolve, conflictAlwaysOverwrite:
		return res, true
	}
	return "", false
}

func checkChangeKey(st *objectstore.Store, messageID int64, reqKey, resolution string) string {
	if reqKey != "" && !oxews.ValidChangeKey(reqKey) {
		return "ErrorInvalidChangeKey"
	}
	if resolution != conflictNeverOverwrite {
		return ""
	}
	cur := changeKey(st, messageID)
	if cur == "" {
		return "ErrorItemNotFound"
	}
	if reqKey == "" || reqKey != cur {
		return "ErrorIrresolvableConflict"
	}
	return ""
}

// applyAutoResolveConflicts merges incoming SetItemField entries when
// ConflictResolution="AutoResolve" receives a stale ChangeKey, retaining a
// higher stored Sensitivity per [MS-OXWSCORE] section 2.2.4.12.
func applyAutoResolveConflicts(st *objectstore.Store, messageID int64, ch *itemChangeReq, resolution string) int {
	if resolution != conflictAutoResolve || ch.ItemID.ChangeKey == "" {
		return 0
	}
	cur := changeKey(st, messageID)
	if cur == "" || ch.ItemID.ChangeKey == cur {
		return 0
	}
	pv, err := st.GetMessageProperties(messageID, mapi.PrSensitivity)
	if err != nil {
		return 1
	}
	curSens := sensitivityRankFromProp(pv)
	kept := ch.Updates.SetFields[:0]
	for i := range ch.Updates.SetFields {
		sf := ch.Updates.SetFields[i]
		if sf.FieldURI.URI == "item:Sensitivity" {
			if sensitivityRankFromName(sensitivityFromSetField(sf)) < curSens {
				continue
			}
		}
		kept = append(kept, sf)
	}
	ch.Updates.SetFields = kept
	return 1
}

func sensitivityRankFromProp(pv mapi.PropertyValues) int32 {
	raw, ok := pv.Get(mapi.PrSensitivity)
	if !ok {
		return 0
	}
	n, ok := raw.(int32)
	if !ok {
		return 0
	}
	return n
}

func sensitivityFromSetField(sf setItemField) string {
	for _, s := range []string{
		sf.Message.Sensitivity,
		sf.CalendarItem.Sensitivity,
		sf.Contact.Sensitivity,
		sf.Task.Sensitivity,
		sf.Item.Sensitivity,
	} {
		if s != "" {
			return s
		}
	}
	return ""
}

func sensitivityRankFromName(name string) int32 {
	switch name {
	case "Personal":
		return 1
	case "Private":
		return 2
	case "Confidential":
		return 3
	default:
		return 0
	}
}
