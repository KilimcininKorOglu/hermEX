package jmap

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/objectstore"
)

const blobTTL = 24 * time.Hour

func newBlobID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("b%d", time.Now().UnixNano())
	}
	return "b" + hex.EncodeToString(buf[:])
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	c, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	acctID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/jmap/upload/"), "/")
	st, serr := s.openStoreForAccount(c, acctID)
	if serr != nil {
		http.Error(w, serr.Description, http.StatusForbidden)
		return
	}
	defer closeStoreLogged(s, st)

	jcfg := s.liveJMAPSettings()
	data, ok := s.readLimitedBody(w, r, jcfg.MaxUploadBytes)
	if !ok {
		return
	}
	ctype := r.Header.Get("Content-Type")
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	bid := newBlobID()
	exp := time.Now().Add(blobTTL).Unix()
	rec, err := st.SaveJMAPBlob(bid, ctype, data, exp)
	if err != nil {
		s.writeProblem(w, http.StatusInternalServerError, "urn:ietf:params:jmap:error:serverFail", "blob store failed")
		return
	}
	s.writeJSONStatus(w, http.StatusCreated, map[string]any{
		"accountId": resolvedAccountID(c, acctID),
		"blobId":    rec.BlobID,
		"type":      rec.MediaType,
		"size":      rec.SizeBytes,
	})
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	c, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	acctID, blobID, name, ok := parseDownloadPath(r.URL.Path)
	if !ok {
		http.Error(w, "invalid download path", http.StatusBadRequest)
		return
	}
	st, serr := s.openStoreForAccount(c, acctID)
	if serr != nil {
		http.Error(w, serr.Description, http.StatusForbidden)
		return
	}
	defer closeStoreLogged(s, st)

	data, ctype, err := loadBlobContent(st, blobID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	if name != "" {
		w.Header().Set("Content-Disposition", `attachment; filename="`+sanitizeFilename(name)+`"`)
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		if _, werr := w.Write(data); werr != nil {
			s.logErr("download.write", werr)
		}
	}
}

func parseDownloadPath(p string) (acctID, blobID, name string, ok bool) {
	rest := strings.TrimPrefix(p, "/jmap/download/")
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", "", false
	}
	var fname string
	if len(parts) == 3 {
		fname = parts[2]
	}
	return parts[0], parts[1], fname, true
}

func sanitizeFilename(name string) string {
	return strings.Map(func(r rune) rune {
		if r == '"' || r == '\\' || r < 0x20 || r == '/' {
			return '_'
		}
		return r
	}, name)
}

func loadBlobContent(st *objectstore.Store, blobID string) ([]byte, string, error) {
	if strings.HasPrefix(blobID, "e:") {
		fid, uid, ok := parseFolderUIDBlob(blobID)
		if !ok {
			return nil, "", objectstore.ErrNotFound
		}
		raw, err := st.GetMessageRaw(fid, uid)
		return raw, "message/rfc822", err
	}
	if strings.HasPrefix(blobID, "p:") {
		return loadPartBlobContent(st, blobID)
	}
	rec, err := st.GetJMAPBlob(blobID, time.Now().Unix())
	if err != nil {
		return nil, "", err
	}
	return rec.Data, rec.MediaType, nil
}

func handleBlobCopy(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	fromAcct := asString(args["fromAccountId"])
	toAcct := asString(args["accountId"])
	if fromAcct != ctx.caller.accountID || toAcct != ctx.caller.accountID {
		return "", nil, &SetError{Type: "accountNotFound", Description: "cross-account copy not permitted"}
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, toAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids := stringSlice(args["blobIds"])
	copied := map[string]string{}
	notCopied := map[string]SetError{}
	exp := time.Now().Add(blobTTL).Unix()
	for i := range ids {
		newID := newBlobID()
		if _, err := st.CopyJMAPBlob(ids[i], newID, exp); err != nil {
			notCopied[ids[i]] = SetError{Type: "blobNotFound"}
			continue
		}
		copied[ids[i]] = newID
	}
	return "Blob/copy", map[string]any{
		"fromAccountId": fromAcct,
		"accountId":     toAcct,
		"copied":        copied,
		"notCopied":     notCopied,
	}, nil
}

func formatInt(n int64) string { return strconv.FormatInt(n, 10) }

func parseFolderUIDBlob(blobID string) (int64, uint32, bool) {
	parts := strings.Split(blobID, ":")
	if len(parts) != 3 || parts[0] != "e" {
		return 0, 0, false
	}
	fid, err1 := strconv.ParseInt(parts[1], 10, 64)
	uid, err2 := strconv.ParseUint(parts[2], 10, 32)
	return fid, uint32(uid), err1 == nil && err2 == nil
}
