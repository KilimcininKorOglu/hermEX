package ews

import (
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
