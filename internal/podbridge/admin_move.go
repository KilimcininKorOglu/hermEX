package podbridge

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"hermex/internal/atomicfile"
	"hermex/internal/objectstore"
)

const (
	maxStageEntryBytes int64 = 512 << 20
	maxStageFiles      int   = 100000
)

// StreamDirTarGz writes srcRoot contents recursively into dst as gzip-compressed tar.
func StreamDirTarGz(srcRoot string, dst io.Writer) error {
	return writeTarGzTree(dst, srcRoot)
}

func isValidMoveToken(raw string) bool {
	tok := strings.TrimSpace(raw)
	if len(tok) < 16 || len(tok) > 64 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func moveStageDir(cleanMaildir, token string) string {
	return cleanMaildir + ".move-stage." + token
}

func movePrevDir(cleanMaildir, token string) string {
	return cleanMaildir + ".move-prev." + token
}

func (h *Handler) parseMoveStageParams(r *http.Request) (maildir, token string, status int, err error) {
	q := r.URL.Query()
	clean, ok := h.validStorePath(q.Get("maildir"))
	if !ok {
		return "", "", http.StatusForbidden, errors.New("invalid maildir path")
	}
	tok := strings.TrimSpace(q.Get("token"))
	if !isValidMoveToken(tok) {
		return "", "", http.StatusBadRequest, errors.New("invalid move token")
	}
	return clean, tok, http.StatusOK, nil
}

func (h *Handler) handleAdminMoveStage(w http.ResponseWriter, r *http.Request) {
	clean, tok, status, err := h.parseMoveStageParams(r)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	stageDir := moveStageDir(clean, tok)
	if err := prepareCleanStageDir(stageDir); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := extractMoveTarGz(r.Body, stageDir); err != nil {
		h.removeTempAll(stageDir)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSONResp(w, map[string]bool{"ok": true})
}

func prepareCleanStageDir(stageDir string) error {
	// #nosec G703 -- stageDir is derived from validStorePath (rooted) and validated hex move token
	if err := os.RemoveAll(stageDir); err != nil {
		return err
	}
	// #nosec G703 -- stageDir is derived from validStorePath (rooted) and validated hex move token
	return os.MkdirAll(stageDir, 0o700)
}

func extractMoveTarGz(src io.Reader, stageDir string) error {
	gr, err := gzip.NewReader(src)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gr)
	files := 0
	for {
		hdr, nErr := tr.Next()
		if errors.Is(nErr, io.EOF) {
			return gr.Close()
		}
		if nErr != nil {
			return errors.Join(nErr, gr.Close())
		}
		files++
		if files > maxStageFiles {
			return errors.Join(errors.New("stage archive exceeds file count limit"), gr.Close())
		}
		if eErr := applyTarStageEntry(tr, stageDir, hdr); eErr != nil {
			return errors.Join(eErr, gr.Close())
		}
	}
}

func applyTarStageEntry(tr *tar.Reader, stageDir string, hdr *tar.Header) error {
	dest, ok := safeStageTarget(stageDir, hdr.Name)
	if !ok {
		return fmt.Errorf("invalid archive path %q", hdr.Name)
	}
	switch hdr.Typeflag {
	case tar.TypeDir:
		return os.MkdirAll(dest, 0o700)
	case tar.TypeReg:
		return writeStageRegularFile(tr, dest, hdr.Size)
	default:
		return fmt.Errorf("unsupported archive entry type %d", hdr.Typeflag)
	}
}

func safeStageTarget(stageDir, entryName string) (string, bool) {
	cleaned := filepath.Clean(filepath.FromSlash(strings.TrimSpace(entryName)))
	if cleaned == "" || cleaned == "." || filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, "..") {
		return "", false
	}
	dest := filepath.Join(stageDir, cleaned)
	rel, err := filepath.Rel(stageDir, dest)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return "", false
	}
	return dest, true
}

func writeStageRegularFile(tr *tar.Reader, dest string, size int64) error {
	if size < 0 || size > maxStageEntryBytes {
		return fmt.Errorf("stage entry size %d out of range", size)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	return atomicfile.WriteFunc(dest, 0o600, func(w io.Writer) error {
		n, err := io.Copy(w, io.LimitReader(tr, size+1))
		if err != nil {
			return err
		}
		if n != size {
			return errors.New("stage entry size mismatch")
		}
		return nil
	})
}

func (h *Handler) handleAdminMoveCommit(w http.ResponseWriter, r *http.Request) {
	clean, tok, ok := h.decodeValidatedMoveReq(w, r)
	if !ok {
		return
	}
	stageDir := moveStageDir(clean, tok)
	if err := verifyStagedMailbox(stageDir); err != nil {
		code := http.StatusUnprocessableEntity
		if errors.Is(err, os.ErrNotExist) {
			code = http.StatusNotFound
		}
		http.Error(w, err.Error(), code)
		return
	}
	if err := swapStagedMailbox(stageDir, clean, movePrevDir(clean, tok), h.removeTempAll); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	objectstore.FixStoreOwnership(clean)
	resp, err := readMovedStoreSummary(clean, h.closeLogged)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResp(w, resp)
}

func (h *Handler) handleAdminMoveAbort(w http.ResponseWriter, r *http.Request) {
	clean, tok, ok := h.decodeValidatedMoveReq(w, r)
	if !ok {
		return
	}
	h.removeTempAll(moveStageDir(clean, tok))
	writeJSONResp(w, map[string]bool{"ok": true})
}

func (h *Handler) decodeValidatedMoveReq(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	var req MoveCommitReq
	if !decodeJSONReq(w, r, &req) {
		return "", "", false
	}
	clean, ok := h.validStorePath(req.Maildir)
	if !ok {
		http.Error(w, "invalid maildir path", http.StatusForbidden)
		return "", "", false
	}
	tok := strings.TrimSpace(req.Token)
	if !isValidMoveToken(tok) {
		http.Error(w, "invalid move token", http.StatusBadRequest)
		return "", "", false
	}
	return clean, tok, true
}

func verifyStagedMailbox(stageDir string) error {
	if _, err := os.Stat(filepath.Join(stageDir, "objects.sqlite3")); err != nil {
		return err
	}
	findings, err := objectstore.CheckMailbox(stageDir)
	if err != nil {
		return err
	}
	if len(findings) > 0 {
		return fmt.Errorf("mailbox verification failed: %s", findings[0].String())
	}
	return nil
}

func swapStagedMailbox(stageDir, clean, prevDir string, cleanupFn func(string)) error {
	if err := os.MkdirAll(filepath.Dir(clean), 0o700); err != nil {
		return err
	}
	cleanupFn(prevDir)
	hadExisting := false
	if _, err := os.Stat(clean); err == nil {
		hadExisting = true
		if rErr := atomicfile.SyncRenameDir(clean, prevDir); rErr != nil {
			return rErr
		}
	}
	if err := atomicfile.SyncRenameDir(stageDir, clean); err != nil {
		if hadExisting {
			if rbErr := atomicfile.SyncRenameDir(prevDir, clean); rbErr != nil {
				return errors.Join(err, rbErr)
			}
		}
		return err
	}
	if hadExisting {
		cleanupFn(prevDir)
	}
	return nil
}

func readMovedStoreSummary(clean string, closeFn func(io.Closer, string, string)) (MoveCommitResp, error) {
	st, err := objectstore.OpenExisting(clean)
	if err != nil {
		return MoveCommitResp{}, err
	}
	defer closeFn(st, "podbridge.move_commit.close", clean)
	folders, err := st.ListFolders()
	if err != nil {
		return MoveCommitResp{}, err
	}
	var total int64
	for _, f := range folders {
		msgs, mErr := st.ListMessages(f.ID)
		if mErr != nil {
			return MoveCommitResp{}, mErr
		}
		total += int64(len(msgs))
	}
	return MoveCommitResp{Folders: len(folders), Messages: total}, nil
}
