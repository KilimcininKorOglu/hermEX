package activesync

import (
	"errors"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/irm"
)

func TestActiveSyncIRMStatusMappingAndEnforcement(t *testing.T) {
	if got := statusForIRMError(irm.ErrIRMDisabled); got != statusIRMDisabled {
		t.Fatalf("disabled status = %d, want %d", got, statusIRMDisabled)
	}
	if got := statusForIRMError(irm.ErrIRMInvalidTemplate); got != statusInvalidIRMTemplate {
		t.Fatalf("invalid template status = %d, want %d", got, statusInvalidIRMTemplate)
	}
	if got := statusForIRMError(irm.ErrIRMProhibited); got != statusIRMProhibited {
		t.Fatalf("prohibited status = %d, want %d", got, statusIRMProhibited)
	}
	if got := statusForIRMError(irm.ErrIRMExternalBlocked); got != statusIRMProhibited {
		t.Fatalf("external blocked status = %d, want %d", got, statusIRMProhibited)
	}
	if got := statusForIRMError(errors.New("other")); got != statusMailSubmissionFailed {
		t.Fatalf("generic status = %d, want %d", got, statusMailSubmissionFailed)
	}
}

func TestActiveSyncBuildRMLicenseFromEffective(t *testing.T) {
	lic := irm.License{
		Protected:       true,
		TemplateID:      directory.BuiltinDoNotForwardUUID,
		TemplateName:    "Do Not Forward",
		ContentOwner:    "alice@acme.test",
		ReplyAllowed:    true,
		ReplyAllAllowed: true,
	}
	node := buildRMLicenseFromEffective(lic)
	if node == nil {
		t.Fatal("expected non-nil WBXML license node")
	}
}
