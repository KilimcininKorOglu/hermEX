package jmap

import (
	"crypto/sha1" // #nosec G505 -- RFC 9404 Blob/get digest:sha requires SHA-1
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func handleBlobUpload(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	if serr := requireWritableAccount(ctx.caller, reqAcct); serr != nil {
		return "", nil, serr
	}
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	jcfg := ctx.srv.liveJMAPSettings()
	created := map[string]any{}
	notCreated := map[string]SetError{}
	reqs, _ := args["create"].(map[string]any)
	exp := time.Now().Add(blobTTL).Unix()
	for cid, rawObj := range reqs {
		uploadOneBlob(ctx, st, cid, rawObj, jcfg.MaxSizeBlobSet, exp, created, notCreated)
	}
	return "Blob/upload", map[string]any{
		"accountId":  resolvedAccountID(ctx.caller, reqAcct),
		"oldState":   nil,
		"newState":   stateToken(st, "Blob"),
		"created":    created,
		"notCreated": notCreated,
	}, nil
}

func uploadOneBlob(
	ctx *methodCtx,
	st *objectstore.Store,
	cid string,
	rawObj any,
	maxBytes, exp int64,
	created map[string]any,
	notCreated map[string]SetError,
) {
	obj, ok := rawObj.(map[string]any)
	if !ok {
		notCreated[cid] = SetError{Type: "invalidArguments"}
		return
	}
	dataSources, ok := obj["data"].([]any)
	if !ok {
		notCreated[cid] = SetError{Type: "invalidProperties", Description: "data array required"}
		return
	}
	buf, serr := assembleBlobSources(ctx, st, dataSources, maxBytes)
	if serr != nil {
		notCreated[cid] = *serr
		return
	}
	ctype := asString(obj["type"])
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	bid := newBlobID()
	rec, err := st.SaveJMAPBlob(bid, ctype, buf, exp)
	if err != nil {
		notCreated[cid] = SetError{Type: "serverFail", Description: err.Error()}
		return
	}
	ctx.created[cid] = rec.BlobID
	created[cid] = map[string]any{
		"id":   rec.BlobID,
		"type": rec.MediaType,
		"size": rec.SizeBytes,
	}
}

func assembleBlobSources(ctx *methodCtx, st *objectstore.Store, sources []any, maxBytes int64) ([]byte, *SetError) {
	var out []byte
	for i := range sources {
		chunk, serr := resolveOneBlobSource(ctx, st, sources[i])
		if serr != nil {
			return nil, serr
		}
		if maxBytes > 0 && int64(len(out))+int64(len(chunk)) > maxBytes {
			return nil, &SetError{Type: "tooLarge", Description: "maxSizeBlobSet exceeded"}
		}
		out = append(out, chunk...)
	}
	return out, nil
}

func resolveOneBlobSource(ctx *methodCtx, st *objectstore.Store, rawSrc any) ([]byte, *SetError) {
	m, ok := rawSrc.(map[string]any)
	if !ok {
		return nil, &SetError{Type: "invalidProperties", Description: "blob data source object required"}
	}
	if txt, hasText := m["data:asText"].(string); hasText {
		return []byte(txt), nil
	}
	if b64, hasB64 := m["data:asBase64"].(string); hasB64 {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			return nil, &SetError{Type: "invalidProperties", Description: "invalid base64 data"}
		}
		return decoded, nil
	}
	if bid := resolveRefString(asString(m["blobId"]), ctx.created); bid != "" {
		raw, _, err := loadBlobContent(st, bid)
		if err != nil {
			return nil, &SetError{Type: "blobNotFound"}
		}
		sliced, _ := sliceBlobRange(raw, m["offset"], m["length"])
		return sliced, nil
	}
	return nil, &SetError{Type: "invalidProperties", Description: "unsupported blob data source"}
}

func resolveRefString(id string, created map[string]string) string {
	if stripped, ok := strings.CutPrefix(id, "#"); ok {
		if mapped, ok2 := created[stripped]; ok2 {
			return mapped
		}
	}
	return id
}

func handleBlobGet(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids := stringSlice(args["ids"])
	props := stringSlice(args["properties"])
	list := make([]map[string]any, 0, len(ids))
	var notFound []string
	for i := range ids {
		raw, _, err := loadBlobContent(st, ids[i])
		if err != nil {
			notFound = append(notFound, ids[i])
			continue
		}
		list = append(list, serializeBlobItem(ids[i], raw, args["offset"], args["length"], props))
	}
	return "Blob/get", map[string]any{
		"accountId": resolvedAccountID(ctx.caller, reqAcct),
		"list":      list,
		"notFound":  nonNilStrings(notFound),
	}, nil
}

func sliceBlobRange(raw []byte, offsetRaw, lengthRaw any) ([]byte, bool) {
	start := max(asInt(offsetRaw, 0), 0)
	if start >= len(raw) {
		return []byte{}, len(raw) > 0 && lengthRaw != nil
	}
	length := max(asInt(lengthRaw, len(raw)-start), 0)
	end := min(start+length, len(raw))
	return raw[start:end], end < len(raw)
}

func serializeBlobItem(id string, full []byte, offsetRaw, lengthRaw any, props []string) map[string]any {
	sub, truncated := sliceBlobRange(full, offsetRaw, lengthRaw)
	// #nosec G401 -- RFC 9404 Blob/get digest:sha requires SHA-1
	sha1Sum := sha1.Sum(sub)
	sha256Sum := sha256.Sum256(sub)
	isEncProb := !utf8.Valid(sub)
	all := map[string]any{
		"id":                id,
		"size":              len(full),
		"data:asBase64":     base64.StdEncoding.EncodeToString(sub),
		"isTruncated":       truncated,
		"isEncodingProblem": isEncProb,
		"digest:sha":        base64.StdEncoding.EncodeToString(sha1Sum[:]),
		"digest:sha-256":    base64.StdEncoding.EncodeToString(sha256Sum[:]),
	}
	if !isEncProb {
		all["data:asText"] = string(sub)
	} else {
		all["data:asText"] = nil
	}
	if len(props) == 0 {
		return all
	}
	out := map[string]any{"id": id}
	for i := range props {
		if val, ok := all[props[i]]; ok {
			out[props[i]] = val
		}
	}
	return out
}

func handleBlobLookup(ctx *methodCtx, args map[string]any) (string, any, *SetError) {
	reqAcct := asString(args["accountId"])
	st, serr := ctx.srv.openStoreForAccount(ctx.caller, reqAcct)
	if serr != nil {
		return "", nil, serr
	}
	defer closeStoreLogged(ctx.srv, st)

	ids := stringSlice(args["ids"])
	typeNames := stringSlice(args["typeNames"])
	wantEmail := len(typeNames) == 0 || slices.Contains(typeNames, "Email")
	wantContact := len(typeNames) == 0 || slices.Contains(typeNames, "ContactCard")
	wantCal := len(typeNames) == 0 || slices.Contains(typeNames, "CalendarEvent")

	matched := make(map[string]map[string][]string)
	for i := range ids {
		entry := lookupBlobReferences(st, ids[i], wantEmail, wantContact, wantCal)
		if len(entry) > 0 {
			matched[ids[i]] = entry
		}
	}
	return "Blob/lookup", map[string]any{
		"accountId":  resolvedAccountID(ctx.caller, reqAcct),
		"matchedIds": matched,
	}, nil
}

func lookupBlobReferences(st *objectstore.Store, blobID string, wantEmail, wantContact, wantCal bool) map[string][]string {
	out := map[string][]string{}
	if wantEmail {
		if fid, uid, ok := parseLookupEmailBlob(blobID); ok {
			if _, err := st.MessageByUID(fid, uid); err == nil {
				out["Email"] = []string{formatEmailID(fid, uid)}
			}
		}
	}
	if wantContact && strings.HasPrefix(blobID, "vc:") {
		if id := lookupCollectionBlob(st, isContactFolder, "cc", strings.TrimPrefix(blobID, "vc:")); id != "" {
			out["ContactCard"] = []string{id}
		}
	}
	if wantCal && strings.HasPrefix(blobID, "ic:") {
		if id := lookupCollectionBlob(st, isCalendarFolder, "ce", strings.TrimPrefix(blobID, "ic:")); id != "" {
			out["CalendarEvent"] = []string{id}
		}
	}
	return out
}

func parseLookupEmailBlob(blobID string) (int64, uint32, bool) {
	if strings.HasPrefix(blobID, "e:") {
		return parseFolderUIDBlob(blobID)
	}
	if strings.HasPrefix(blobID, "p:") {
		parts := strings.Split(blobID, ":")
		if len(parts) == 4 {
			return parseFolderUIDBlob("e:" + parts[1] + ":" + parts[2])
		}
	}
	return 0, 0, false
}

func lookupCollectionBlob(st *objectstore.Store, match func(*objectstore.Store, int64) bool, outPrefix, rest string) string {
	fid, id, ok := parseCollectionObjID(outPrefix, outPrefix+"_"+strings.Replace(rest, ":", "_", 1))
	if !ok || !match(st, fid) {
		return ""
	}
	objs, err := st.ListFolderObjects(fid)
	if err != nil {
		return ""
	}
	for i := range objs {
		if objs[i].ID == id && objs[i].ID != 0 {
			return formatCollectionObjID(outPrefix, fid, id)
		}
	}
	if fid == int64(mapi.PrivateFIDContacts) || fid == int64(mapi.PrivateFIDCalendar) {
		return ""
	}
	return ""
}
