package ews

import (
	"testing"

	"hermex/internal/directory"
	"hermex/internal/irm"
)

func TestEWSToLicenseDataAndReadOnlyGuard(t *testing.T) {
	lic := irm.License{
		Protected:       true,
		TemplateID:      directory.BuiltinDoNotForwardUUID,
		TemplateName:    "Do Not Forward",
		ContentOwner:    "alice@acme.test",
		ReplyAllowed:    true,
		ReplyAllAllowed: true,
		ForwardAllowed:  false,
	}
	wire := toEWSLicenseData(lic)
	if wire == nil || wire.RmsTemplateId != directory.BuiltinDoNotForwardUUID || wire.ForwardAllowed || !wire.ReplyAllowed {
		t.Fatalf("unexpected EWS license data: %+v", wire)
	}
	var fields []setItemField
	var sf setItemField
	sf.FieldURI.URI = "item:RightsManagementLicenseData"
	fields = append(fields, sf)
	if !hasReadOnlyIRMFieldSet(fields) {
		t.Fatal("expected read-only IRM field detection")
	}
}
