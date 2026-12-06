package backup

import (
	"context"
	"fmt"
	"path"
	"strings"
	"time"

	"hermex/internal/directory"
)

// RemoteObject describes one stored backup object or manifest returned by List or Head.
type RemoteObject struct {
	Key          string    `json:"key"`
	SizeBytes    int64     `json:"size_bytes"`
	LastModified time.Time `json:"last_modified"`
	ETag         string    `json:"etag,omitempty"`
}

// ObjectStore abstracts off-site or local backup storage operations.
type ObjectStore interface {
	Test(ctx context.Context) error
	PutFile(ctx context.Context, key, localPath string) error
	GetFile(ctx context.Context, key, localPath string) error
	Head(ctx context.Context, key string) (RemoteObject, bool, error)
	List(ctx context.Context, prefix string) ([]RemoteObject, error)
	Delete(ctx context.Context, key string) error
}

// NewObjectStore constructs an ObjectStore backend for the given target.
func NewObjectStore(t directory.BackupTarget) (ObjectStore, error) {
	switch strings.ToLower(strings.TrimSpace(t.Kind)) {
	case "s3":
		return newS3Store(t)
	case "sftp":
		return newSFTPStore(t)
	case "local":
		return newLocalStore(t)
	default:
		return nil, fmt.Errorf("backup: unsupported storage target kind %q", t.Kind)
	}
}

// SanitizeKey validates and normalizes a relative object key inside a backup target.
func SanitizeKey(raw string) (string, error) {
	trimmed := strings.TrimSpace(strings.ReplaceAll(raw, `\`, `/`))
	trimmed = strings.TrimLeft(trimmed, `/`)
	if trimmed == "" {
		return "", fmt.Errorf("backup: empty object key")
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.ContainsRune(cleaned, '\x00') {
		return "", fmt.Errorf("backup: invalid object key %q", raw)
	}
	return cleaned, nil
}
