package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"hermex/internal/directory"
)

func TestLocalStoreCRUDAndTraversalProtection(t *testing.T) {
	st, err := NewObjectStore(directory.BackupTarget{Kind: "local", LocalPath: t.TempDir()})
	if err != nil {
		t.Fatalf("NewObjectStore(local): %v", err)
	}
	ctx := context.Background()
	if err := st.Test(ctx); err != nil {
		t.Fatalf("Test: %v", err)
	}
	srcFile := filepath.Join(t.TempDir(), "src.tar.zst")
	if err := os.WriteFile(srcFile, []byte("backup-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.PutFile(ctx, "nightly/run1.tar.zst", srcFile); err != nil {
		t.Fatalf("PutFile: %v", err)
	}
	verifyLocalStoreOps(t, ctx, st)
	if err := st.PutFile(ctx, "../escape.tar", srcFile); err == nil {
		t.Fatal("PutFile allowed ../ traversal")
	}
	if _, err := NewObjectStore(directory.BackupTarget{Kind: "local", LocalPath: "relative/dir"}); err == nil {
		t.Fatal("NewObjectStore allowed relative local_path")
	}
}

func verifyLocalStoreOps(t *testing.T, ctx context.Context, st ObjectStore) {
	t.Helper()
	obj, ok, err := st.Head(ctx, "nightly/run1.tar.zst")
	if err != nil || !ok || obj.SizeBytes != 14 {
		t.Fatalf("Head = %+v ok=%v err=%v", obj, ok, err)
	}
	items, err := st.List(ctx, "nightly/")
	if err != nil || len(items) != 1 {
		t.Fatalf("List = %+v err=%v", items, err)
	}
	dl := filepath.Join(t.TempDir(), "dl.tar.zst")
	if err := st.GetFile(ctx, "nightly/run1.tar.zst", dl); err != nil {
		t.Fatalf("GetFile: %v", err)
	}
	got, err := os.ReadFile(dl)
	if err != nil || string(got) != "backup-payload" {
		t.Fatalf("downloaded = %q err=%v", got, err)
	}
	if err := st.Delete(ctx, "nightly/run1.tar.zst"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}
