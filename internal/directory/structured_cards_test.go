package directory

import "testing"

func TestStructuredCardSettingsRoundTripAndValidation(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)

	def, found, err := d.GetStructuredCardSettings()
	mustNoErr(t, "default GetStructuredCardSettings", err)
	wantEq(t, "default found", found, false)
	wantEq(t, "default enabled", def.Enabled, true)
	wantEq(t, "default max cards", def.MaxCardsPerMessage, DefaultStructuredCardMaxCards)
	wantEq(t, "default max html bytes", def.MaxHTMLBytes, DefaultStructuredCardMaxHTMLBytes)

	assertInvalidStructuredCardSettings(t, def)

	save := StructuredCardSettings{
		Enabled:              true,
		AllowJSONLD:          true,
		AllowMicrodata:       false,
		RequireAuthPass:      true,
		AllowExternalActions: false,
		MaxCardsPerMessage:   6,
		MaxHTMLBytes:         128 << 10,
	}
	mustNoErr(t, "SetStructuredCardSettings", d.SetStructuredCardSettings(save))

	got, found, err := d.GetStructuredCardSettings()
	mustNoErr(t, "saved GetStructuredCardSettings", err)
	wantEq(t, "saved found", found, true)
	wantEq(t, "saved microdata", got.AllowMicrodata, false)
	wantEq(t, "saved require auth", got.RequireAuthPass, true)
	wantEq(t, "saved external actions", got.AllowExternalActions, false)
	wantEq(t, "saved max cards", got.MaxCardsPerMessage, 6)
	wantEq(t, "saved max html bytes", got.MaxHTMLBytes, 128<<10)
}

func assertInvalidStructuredCardSettings(t *testing.T, base StructuredCardSettings) {
	t.Helper()
	badCardsLow := base
	badCardsLow.MaxCardsPerMessage = 0
	if err := ValidateStructuredCardSettings(badCardsLow); err == nil {
		t.Fatal("expected max_cards_per_message=0 rejected")
	}
	badCardsHigh := base
	badCardsHigh.MaxCardsPerMessage = MaxStructuredCardMaxCards + 1
	if err := ValidateStructuredCardSettings(badCardsHigh); err == nil {
		t.Fatal("expected max_cards_per_message above cap rejected")
	}
	badBytesLow := base
	badBytesLow.MaxHTMLBytes = 1024
	if err := ValidateStructuredCardSettings(badBytesLow); err == nil {
		t.Fatal("expected max_html_bytes=1024 rejected")
	}
	badBytesHigh := base
	badBytesHigh.MaxHTMLBytes = MaxStructuredCardMaxHTMLBytes + 1
	if err := ValidateStructuredCardSettings(badBytesHigh); err == nil {
		t.Fatal("expected max_html_bytes above cap rejected")
	}
}
