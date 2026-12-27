package cfb

import (
	"bytes"
	"testing"
)

func TestCFBRoundTripAndHostileRejection(t *testing.T) {
	// Source: MS-CFB v3 spec requiring mini-stream (<4096) and regular sector (>=4096) storage,
	// nested storages, BST sibling ordering, and rejection of invalid signatures/truncated/cyclic inputs.
	root := &Entry{Name: "Root Entry", IsStorage: true}
	small := bytes.Repeat([]byte("A"), 250)
	large := bytes.Repeat([]byte("B"), 12000)
	empty := []byte{}
	root.AddChild(&Entry{Name: "__properties_version1.0", Data: small})
	root.AddChild(&Entry{Name: "__substg1.0_1000001F", Data: large})
	root.AddChild(&Entry{Name: "__substg1.0_0037001F", Data: empty})
	sub := root.AddChild(&Entry{Name: "__attach_version1.0_#00000000", IsStorage: true})
	sub.AddChild(&Entry{Name: "__substg1.0_37010102", Data: []byte("attach-bytes")})

	raw, err := Write(root)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if !HasSignature(raw) {
		t.Fatal("missing CFB signature")
	}
	parsed, err := Read(raw)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertCFBParsedTree(t, parsed, small, large)
	assertCFBHostileRejected(t)
}

func assertCFBParsedTree(t *testing.T, parsed *File, small, large []byte) {
	t.Helper()
	gotSmall := parsed.Root.Child("__properties_version1.0")
	if gotSmall == nil || !bytes.Equal(gotSmall.Data, small) {
		t.Fatalf("mini stream mismatch: got=%v", gotSmall != nil)
	}
	gotLarge := parsed.Root.Child("__substg1.0_1000001F")
	if gotLarge == nil || !bytes.Equal(gotLarge.Data, large) {
		t.Fatalf("regular stream mismatch: len=%d", len(gotLarge.Data))
	}
	gotEmpty := parsed.Root.Child("__substg1.0_0037001F")
	if gotEmpty == nil || len(gotEmpty.Data) != 0 {
		t.Fatalf("empty stream mismatch: got=%v", gotEmpty)
	}
	gotSub := parsed.Root.Child("__attach_version1.0_#00000000")
	if gotSub == nil || gotSub.Child("__substg1.0_37010102") == nil {
		t.Fatal("missing nested storage child")
	}
	if !bytes.Equal(gotSub.Child("__substg1.0_37010102").Data, []byte("attach-bytes")) {
		t.Fatal("nested attachment bytes mismatch")
	}
}

func assertCFBHostileRejected(t *testing.T) {
	t.Helper()
	if _, err := Read([]byte("not a cfb")); err == nil {
		t.Fatal("expected truncated header rejected")
	}
	bad := make([]byte, SectorSize)
	copy(bad, "BADMAGIC")
	if _, err := Read(bad); err == nil {
		t.Fatal("expected bad signature rejected")
	}
}
