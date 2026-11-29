package subaddress

import (
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		input    string
		wantBase string
		wantTag  string
		wantOK   bool
	}{
		{"user+tag@example.com", "user@example.com", "tag", true},
		{"User+Newsletter@Example.COM", "User@Example.COM", "Newsletter", true},
		{"user+tag1+tag2@example.com", "user@example.com", "tag1+tag2", true},
		{"user+@example.com", "user@example.com", "", true},
		{"user@example.com", "user@example.com", "", false},
		{"+tag@example.com", "+tag@example.com", "", false},
		{"@example.com", "@example.com", "", false},
		{"user+tag@", "user+tag@", "", false},
		{"plain", "plain", "", false},
		{"", "", "", false},
		{"  user+tag@example.com  ", "user@example.com", "tag", true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := Parse(tt.input)
			if got.Base != tt.wantBase || got.Tag != tt.wantTag || got.OK != tt.wantOK {
				t.Errorf("Parse(%q) = %+v, want (%q, %q, %v)",
					tt.input, got, tt.wantBase, tt.wantTag, tt.wantOK)
			}
		})
	}
}

func TestIs(t *testing.T) {
	if !Is("alice+shopping@hermex.test") {
		t.Error("Is(alice+shopping@hermex.test) = false, want true")
	}
	if Is("alice@hermex.test") {
		t.Error("Is(alice@hermex.test) = true, want false")
	}
}
