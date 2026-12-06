package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
)

type localStore struct {
	root string
}

func newLocalStore(t directory.BackupTarget) (*localStore, error) {
	root := filepath.Clean(strings.TrimSpace(t.LocalPath))
	if root == "" || root == "." || !filepath.IsAbs(root) {
		return nil, fmt.Errorf("backup: local_path must be an absolute directory path")
	}
	return &localStore{root: root}, nil
}

func (l *localStore) resolvePath(key string) (string, error) {
	cleanKey, err := SanitizeKey(key)
	if err != nil {
		return "", err
	}
	target := filepath.Join(l.root, filepath.FromSlash(cleanKey))
	rel, err := filepath.Rel(l.root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("backup: local path escapes root: %q", key)
	}
	return target, nil
}

func (l *localStore) Test(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(l.root, 0o750); err != nil {
		return fmt.Errorf("backup: create local directory: %w", err)
	}
	probe := filepath.Join(l.root, ".hermex-write-probe")
	if err := atomicfile.WriteFile(probe, []byte("ok\n"), 0o600); err != nil {
		return fmt.Errorf("backup: probe local write: %w", err)
	}
	return os.Remove(probe)
}

func (l *localStore) PutFile(ctx context.Context, key, localPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dst, err := l.resolvePath(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	// #nosec G304 -- localPath is a backup artifact staged by the caller
	in, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer closeBodyQuiet(in)
	return atomicfile.WriteFunc(dst, 0o600, func(w io.Writer) error {
		_, err := io.Copy(w, in)
		return err
	})
}

func (l *localStore) GetFile(ctx context.Context, key, localPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	src, err := l.resolvePath(key)
	if err != nil {
		return err
	}
	// #nosec G304 -- src is validated inside l.root via resolvePath
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer closeBodyQuiet(in)
	if err := os.MkdirAll(filepath.Dir(localPath), 0o750); err != nil {
		return err
	}
	return atomicfile.WriteFunc(localPath, 0o600, func(w io.Writer) error {
		_, err := io.Copy(w, in)
		return err
	})
}

func (l *localStore) Head(ctx context.Context, key string) (RemoteObject, bool, error) {
	if err := ctx.Err(); err != nil {
		return RemoteObject{}, false, err
	}
	p, err := l.resolvePath(key)
	if err != nil {
		return RemoteObject{}, false, err
	}
	info, err := os.Stat(p)
	if errors.Is(err, os.ErrNotExist) {
		return RemoteObject{}, false, nil
	}
	if err != nil {
		return RemoteObject{}, false, err
	}
	cleanKey, err := SanitizeKey(key)
	if err != nil {
		return RemoteObject{}, false, err
	}
	return RemoteObject{Key: cleanKey, SizeBytes: info.Size(), LastModified: info.ModTime().UTC()}, true, nil
}

func (l *localStore) List(ctx context.Context, prefix string) ([]RemoteObject, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanPrefix := strings.Trim(strings.ReplaceAll(strings.TrimSpace(prefix), `\`, `/`), "/")
	var out []RemoteObject
	if _, err := os.Stat(l.root); errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	err := filepath.WalkDir(l.root, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil || !d.Type().IsRegular() || atomicfile.IsTemp(d.Name()) {
			return wErr
		}
		rel, rErr := filepath.Rel(l.root, p)
		if rErr != nil {
			return rErr
		}
		key := filepath.ToSlash(rel)
		if cleanPrefix != "" && !strings.HasPrefix(key, cleanPrefix) {
			return nil
		}
		info, sErr := d.Info()
		if sErr != nil {
			return sErr
		}
		out = append(out, RemoteObject{Key: key, SizeBytes: info.Size(), LastModified: info.ModTime().UTC()})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, err
}

func (l *localStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p, err := l.resolvePath(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
