package jmap

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/irm"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxvcard"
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

	if s.IRM != nil && isBlobIRMBlocked(s.IRM, st, blobID, c.email) {
		http.Error(w, "protected by IRM policy", http.StatusForbidden)
		return
	}
	data, ctype, err := loadBlobContent(st, blobID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	s.writeBlobDownload(w, r, data, ctype, name)
}

func (s *Server) writeBlobDownload(w http.ResponseWriter, r *http.Request, data []byte, ctype, name string) {
	if name != "" {
		w.Header().Set("Content-Disposition", `attachment; filename="`+sanitizeFilename(name)+`"`)
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		// #nosec G705 -- blob download served with attachment disposition and nosniff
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
	switch {
	case strings.HasPrefix(blobID, "e:"):
		return loadEmailBlobContent(st, blobID)
	case strings.HasPrefix(blobID, "p:"):
		return loadPartBlobContent(st, blobID)
	case strings.HasPrefix(blobID, "vc:"):
		return loadVCardBlobContent(st, blobID)
	case strings.HasPrefix(blobID, "ic:"):
		return loadICalBlobContent(st, blobID)
	default:
		rec, err := st.GetJMAPBlob(blobID, time.Now().Unix())
		if err != nil {
			return nil, "", err
		}
		return rec.Data, rec.MediaType, nil
	}
}

func loadEmailBlobContent(st *objectstore.Store, blobID string) ([]byte, string, error) {
	fid, uid, ok := parseFolderUIDBlob(blobID)
	if !ok {
		return nil, "", objectstore.ErrNotFound
	}
	raw, err := st.GetMessageRaw(fid, uid)
	return raw, "message/rfc822", err
}

func loadVCardBlobContent(st *objectstore.Store, blobID string) ([]byte, string, error) {
	_, msgID, ok := parseCollectionObjID("vc", strings.Replace(blobID, ":", "_", 2))
	if !ok {
		return nil, "", objectstore.ErrNotFound
	}
	msg, err := st.OpenMessage(msgID)
	if err != nil {
		return nil, "", err
	}
	raw, err := oxvcard.Export(msg, oxvcard.Options{Resolver: st.GetNamedPropIDs})
	return raw, "text/vcard; charset=utf-8", err
}

func isBlobIRMBlocked(prov irm.Provider, st *objectstore.Store, blobID, viewer string) bool {
	if !strings.HasPrefix(blobID, "p:") && !strings.HasPrefix(blobID, "e:") {
		return false
	}
	fid, uid, ok := parseFolderUIDBlob(blobID)
	if !ok {
		return false
	}
	info, err := st.MessageByUID(fid, uid)
	if err != nil {
		return false
	}
	raw, rerr := st.GetMessageRaw(fid, uid)
	if rerr != nil {
		raw = nil
	}
	_, protect := irm.ShouldProtectClassicProtocol(prov, st, info.ID, raw, viewer, time.Now())
	return protect
}

func loadICalBlobContent(st *objectstore.Store, blobID string) ([]byte, string, error) {
	_, msgID, ok := parseCollectionObjID("ic", strings.Replace(blobID, ":", "_", 2))
	if !ok {
		return nil, "", objectstore.ErrNotFound
	}
	msg, err := st.OpenMessage(msgID)
	if err != nil {
		return nil, "", err
	}
	raw, err := oxcical.Export(msg, oxcical.Options{Resolver: st.GetNamedPropIDs})
	return raw, "text/calendar; charset=utf-8", err
}

func handleBlobCopy(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	rawFrom := asString(args["fromAccountId"])
	rawTo := asString(args["accountId"])
	if _, ok := storePathForAccount(ctx.caller, rawFrom); !ok {
		return "", nil, &SetError{Type: "accountNotFound", Description: "unknown fromAccountId"}
	}
	if _, ok := storePathForAccount(ctx.caller, rawTo); !ok {
		return "", nil, &SetError{Type: "accountNotFound", Description: "unknown accountId"}
	}
	fromAcct := resolvedAccountID(ctx.caller, rawFrom)
	toAcct := resolvedAccountID(ctx.caller, rawTo)
	if serr := requireWritableAccount(ctx.caller, toAcct); serr != nil {
		return "", nil, serr
	}
	srcSt, serr := ctx.srv.openStoreForAccount(ctx.caller, fromAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, srcSt)

	dstSt := srcSt
	if toAcct != fromAcct {
		var derr *SetError
		dstSt, derr = ctx.srv.openStoreForAccount(ctx.caller, toAcct)
		if derr != nil {
			return "", nil, derr
		}
		defer closeStoreLogged(ctx.srv, dstSt)
	}
	ids := stringSlice(args["blobIds"])
	copied, notCopied := copyBlobIDs(srcSt, dstSt, ids)
	return "Blob/copy", map[string]any{
		"fromAccountId": fromAcct,
		"accountId":     toAcct,
		"copied":        copied,
		"notCopied":     notCopied,
	}, nil
}

func copyBlobIDs(srcSt, dstSt *objectstore.Store, ids []string) (map[string]string, map[string]SetError) {
	copied := map[string]string{}
	notCopied := map[string]SetError{}
	exp := time.Now().Add(blobTTL).Unix()
	for i := range ids {
		newID := newBlobID()
		data, ctype, err := loadBlobContent(srcSt, ids[i])
		if err != nil {
			notCopied[ids[i]] = SetError{Type: "blobNotFound"}
			continue
		}
		if _, err := dstSt.SaveJMAPBlob(newID, ctype, data, exp); err != nil {
			notCopied[ids[i]] = SetError{Type: "serverFail"}
			continue
		}
		copied[ids[i]] = newID
	}
	return copied, notCopied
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
