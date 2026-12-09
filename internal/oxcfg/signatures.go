package oxcfg

import "strings"

// OWAUserOptionsClass is the Root FAI message class holding OWA roaming options,
// including signature preferences in PidTagRoamingDictionary.
const OWAUserOptionsClass = "IPM.Configuration.OWA.UserOptions"

// OWASignature mirrors the signature keys stored in IPM.Configuration.OWA.UserOptions.
type OWASignature struct {
	Text           string
	HTML           string
	AutoAddOnNew   bool
	AutoAddOnReply bool
}

// ParseOWASignature extracts OWA signature settings from a RoamingDictionary.
func ParseOWASignature(entries []RoamingDictEntry) OWASignature {
	var sig OWASignature
	for i := range entries {
		e := entries[i]
		if len(e.KeyValues) == 0 || len(e.ValValues) == 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(e.KeyValues[0]))
		val := e.ValValues[0]
		switch key {
		case "signaturetext":
			sig.Text = val
		case "signaturehtml":
			sig.HTML = val
		case "autoaddsignature":
			sig.AutoAddOnNew = strings.EqualFold(val, "true")
		case "autoaddsignatureonmobile", "autoaddsignatureonreply":
			sig.AutoAddOnReply = strings.EqualFold(val, "true")
		}
	}
	return sig
}

// ApplyOWASignature updates signature keys in entries while preserving all
// unrelated OWA.UserOptions keys.
func ApplyOWASignature(entries []RoamingDictEntry, sig OWASignature) []RoamingDictEntry {
	managed := map[string]RoamingDictEntry{
		"autoaddsignature":         dictEntryBool("autoaddsignature", sig.AutoAddOnNew),
		"autoaddsignatureonmobile": dictEntryBool("autoaddsignatureonmobile", sig.AutoAddOnReply),
		"signaturehtml":            dictEntryStr("signaturehtml", sig.HTML),
		"signaturetext":            dictEntryStr("signaturetext", sig.Text),
	}
	out := make([]RoamingDictEntry, 0, len(entries)+len(managed))
	seen := make(map[string]bool, len(managed))
	for i := range entries {
		e := entries[i]
		if len(e.KeyValues) > 0 {
			k := strings.ToLower(strings.TrimSpace(e.KeyValues[0]))
			if upd, isManaged := managed[k]; isManaged {
				if !seen[k] {
					out = append(out, upd)
					seen[k] = true
				}
				continue
			}
		}
		out = append(out, e)
	}
	keys := []string{"autoaddsignature", "autoaddsignatureonmobile", "signaturehtml", "signaturetext"}
	for i := range keys {
		if !seen[keys[i]] {
			out = append(out, managed[keys[i]])
		}
	}
	return out
}

func dictEntryStr(key, val string) RoamingDictEntry {
	return RoamingDictEntry{KeyType: "String", KeyValues: []string{key}, ValType: "String", ValValues: []string{val}}
}

func dictEntryBool(key string, b bool) RoamingDictEntry {
	s := "False"
	if b {
		s = "True"
	}
	return RoamingDictEntry{KeyType: "String", KeyValues: []string{key}, ValType: "Boolean", ValValues: []string{s}}
}
