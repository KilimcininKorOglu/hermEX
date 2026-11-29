package objectstore

import (
	"path/filepath"
	"testing"
)

func TestFixStoreOwnershipDoesNotPanic(t *testing.T) {
	tempDir := t.TempDir()
	storeDir := filepath.Join(tempDir, "user", "example.com", "user1")
	st, err := Open(storeDir)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() {
		closeErr := st.Close()
		if closeErr != nil {
			t.Errorf("Close failed: %v", closeErr)
		}
	}()

	FixStoreOwnership(storeDir)
	FixStoreOwnership(filepath.Join(tempDir, "nonexistent"))
}
