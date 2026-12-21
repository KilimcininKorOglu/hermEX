package webmailapi

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
)

// The master category list is stored as an IPM.Configuration.CategoryList FAI
// message in the Calendar folder, holding the [MS-OXOCFG] 2.2.5.2.2 XML stream
// in PidTagRoamingXmlStream so Outlook, EWS, and Webmail share one list.

func readCategoryList(st *objectstore.Store) (oxcfg.List, bool, error) {
	return st.GetCategoryList()
}

func writeCategoryList(st *objectstore.Store, l oxcfg.List) error {
	return st.SetCategoryList(l)
}

func categoriesFromList(l oxcfg.List) []categoryJSON {
	out := make([]categoryJSON, 0, len(l.Categories))
	for _, c := range l.Categories {
		idx := c.Color
		if idx < -1 || idx >= len(oxcfg.PaletteHex) {
			idx = -1
		}
		sc, err := strconv.Atoi(strings.TrimSpace(c.KeyboardShortcut))
		if err != nil || sc < 0 || sc > 11 {
			sc = 0
		}
		scVal := sc
		out = append(out, categoryJSON{
			Name:             c.Name,
			Color:            oxcfg.HexForPalette(idx),
			ColorIndex:       &idx,
			KeyboardShortcut: &scVal,
			GUID:             c.GUID,
		})
	}
	return out
}

func validateCategories(edited []categoryJSON) error {
	for i := range edited {
		if err := oxcfg.ValidateCategoryName(edited[i].Name); err != nil {
			return err
		}
	}
	return nil
}

// mergeCategories folds an edited list onto the stored one while preserving
// Outlook-owned GUIDs, usage counts, timestamps, and unmodelled attributes.
func mergeCategories(stored oxcfg.List, edited []categoryJSON) oxcfg.List {
	byName := make(map[string]oxcfg.Category, len(stored.Categories))
	for _, c := range stored.Categories {
		byName[strings.ToLower(c.Name)] = c
	}
	seen := make(map[string]bool, len(edited))
	out := oxcfg.List{
		Default:       stored.Default,
		LastSaved:     stored.LastSaved,
		LastSavedTime: stored.LastSavedTime,
		OtherAttrs:    stored.OtherAttrs,
	}
	for _, e := range edited {
		trimmed := strings.TrimSpace(e.Name)
		key := strings.ToLower(trimmed)
		if trimmed == "" || seen[key] {
			continue
		}
		seen[key] = true
		c, ok := byName[key]
		if !ok {
			c = oxcfg.Category{}
		}
		c.Name = trimmed
		c.Color = resolveCategoryColorIndex(e)
		if e.KeyboardShortcut != nil && *e.KeyboardShortcut >= 0 && *e.KeyboardShortcut <= 11 {
			c.KeyboardShortcut = strconv.Itoa(*e.KeyboardShortcut)
		}
		out.Categories = append(out.Categories, c)
	}
	oxcfg.EnsureCategoryDefaults(&out, time.Now().UTC())
	return out
}

func resolveCategoryColorIndex(e categoryJSON) int {
	if e.ColorIndex != nil {
		idx := *e.ColorIndex
		if idx >= -1 && idx < len(oxcfg.PaletteHex) {
			return idx
		}
	}
	return oxcfg.NearestPalette(e.Color)
}

func seedCategoryList(st *objectstore.Store, m map[string]json.RawMessage) (oxcfg.List, error) {
	cats := []categoryJSON{}
	if err := decodeSetting(m, "categories", &cats); err != nil {
		return oxcfg.List{}, err
	}
	l := mergeCategories(oxcfg.List{}, cats)
	if len(l.Categories) == 0 {
		return l, nil
	}
	return l, writeCategoryList(st, l)
}
