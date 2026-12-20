package contactdedup

import (
	"testing"
)

func TestNormalizeEmailAndCanonical(t *testing.T) {
	if got := NormalizeEmail("  Ada Lovelace <ADA@Example.COM> "); got != "ada@example.com" {
		t.Fatalf("NormalizeEmail = %q, want ada@example.com", got)
	}
	if got := CanonicalEmail("ada+newsletter@example.com"); got != "ada@example.com" {
		t.Fatalf("CanonicalEmail = %q, want ada@example.com", got)
	}
	if got := NormalizeEmail("<>"); got != "" {
		t.Fatalf("NormalizeEmail(<>) = %q, want empty", got)
	}
	if got := CanonicalEmail("invalid"); got != "" {
		t.Fatalf("CanonicalEmail(invalid) = %q, want empty", got)
	}
}

func TestNormalizePhoneAndTurkishNameSimilarity(t *testing.T) {
	f1, t1 := NormalizePhone("+90 (532) 123 45 67")
	f2, t2 := NormalizePhone("0532-123-45-67")
	if f1 != "905321234567" || f2 != "05321234567" {
		t.Fatalf("unexpected digits: %q / %q", f1, f2)
	}
	if t1 != t2 || t1 != "5321234567" {
		t.Fatalf("expected matching tail10, got %q / %q", t1, t2)
	}
	if sim := NameSimilarity("İbrahim Çelik", "ibrahim celik"); sim != 1.0 {
		t.Fatalf("Turkish fold similarity = %v, want 1.0", sim)
	}
	if sim := NameSimilarity("Ada Lovelace", "Lovelace, Ada"); sim != 1.0 {
		t.Fatalf("token-order similarity = %v, want 1.0", sim)
	}
	if sim := NameSimilarity("Ada Lovelace", "Ada Lovelca"); sim < 0.85 {
		t.Fatalf("typo similarity = %v, want >= 0.85", sim)
	}
	if sim := NameSimilarity("Al", "Al"); sim != 0 {
		t.Fatalf("short name similarity = %v, want 0", sim)
	}
}
