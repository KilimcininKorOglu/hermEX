package migrateops

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/publicfolder"
)

type fakeCloudDeps struct {
	mu      sync.Mutex
	users   map[string]directory.UserDetail
	itemMap map[string]struct{ fid, oid int64 }
}

func newFakeCloudDeps(validUsers ...string) *fakeCloudDeps {
	m := map[string]directory.UserDetail{}
	for i, u := range validUsers {
		m[strings.ToLower(u)] = directory.UserDetail{ID: int64(i + 1), Username: u}
	}
	return &fakeCloudDeps{
		users:   m,
		itemMap: map[string]struct{ fid, oid int64 }{},
	}
}

func (f *fakeCloudDeps) GetUser(email string) (directory.UserDetail, bool, error) {
	u, ok := f.users[strings.ToLower(strings.TrimSpace(email))]
	return u, ok, nil
}

func (f *fakeCloudDeps) LookupMigrationItem(_ int64, kind, sourceID string) (int64, int64, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.itemMap[kind+":"+sourceID]
	return v.fid, v.oid, ok, nil
}

func (f *fakeCloudDeps) UpsertMigrationItem(_ int64, kind, sourceID string, fid, oid int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.itemMap[kind+":"+sourceID] = struct{ fid, oid int64 }{fid: fid, oid: oid}
	return nil
}

func (f *fakeCloudDeps) DeleteMigrationItem(_ int64, kind, sourceID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.itemMap, kind+":"+sourceID)
	return nil
}

type testPubPaths struct{ root string }

func (p testPubPaths) HomedirFor(domain string) string {
	return filepath.Join(p.root, "domains", domain)
}

func testSyncWriterDeps(t *testing.T, dst *objectstore.Store, fcd *fakeCloudDeps, pub *publicfolder.Service) SyncWriterDeps {
	t.Helper()
	return SyncWriterDeps{
		JobID:        99,
		DomainName:   "hermex.test",
		Dst:          dst,
		ItemMap:      fcd,
		Users:        fcd,
		PublicFolder: pub,
		Scope: SyncScope{
			Mail: true, Calendar: true, Contacts: true, Tasks: true,
			Rules: true, Permissions: true, PublicFolders: true, UpdateExisting: true,
		},
		Report:   &MigrationReport{Phase: directory.MigrationPhaseInitial},
		Progress: &directory.MigrationProgress{},
	}
}

func generateTestServiceAccount(t *testing.T) (string, *rsa.PublicKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa generate: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	sa := map[string]string{
		"type":         "service_account",
		"client_email": "mig-sa@proj.iam.gserviceaccount.com",
		"private_key":  string(pemBytes),
	}
	raw, err := json.Marshal(sa)
	if err != nil {
		t.Fatalf("marshal sa: %v", err)
	}
	return string(raw), &priv.PublicKey
}

func verifySignedJWTAssertion(t *testing.T, jwtStr string, pub *rsa.PublicKey, wantSub string) {
	t.Helper()
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		t.Fatalf("jwt parts=%d want 3", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode jwt sig: %v", err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatalf("jwt RS256 verify failed: %v", err)
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode jwt claims: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	if claims["sub"] != wantSub || claims["iss"] != "mig-sa@proj.iam.gserviceaccount.com" {
		t.Fatalf("unexpected jwt claims: %+v", claims)
	}
}

func TestTokenProviderFlowsAndRFC7523JWT(t *testing.T) {
	saJSON, pubKey := generateTestServiceAccount(t)
	var mu sync.Mutex
	var calls int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveMockTokenEndpoint(t, w, r, pubKey, &mu, &calls)
	}))
	defer srv.Close()
	assertClientCredentialsFlow(t, srv.URL)
	assertRefreshTokenFlow(t, srv.URL)
	assertServiceAccountFlow(t, srv.URL, saJSON)
	if _, badErr := NewTokenProvider(OAuthConfig{Mode: directory.MigrationAuthClientCreds}); badErr == nil {
		t.Fatal("expected error for incomplete client_credentials config")
	}
}

func serveMockTokenEndpoint(t *testing.T, w http.ResponseWriter, r *http.Request, pubKey *rsa.PublicKey, mu *sync.Mutex, calls *int) {
	t.Helper()
	body, rErr := io.ReadAll(r.Body)
	if rErr != nil {
		http.Error(w, rErr.Error(), http.StatusBadRequest)
		return
	}
	if cErr := r.Body.Close(); cErr != nil {
		return
	}
	q := string(body)
	mu.Lock()
	*calls++
	curCall := *calls
	mu.Unlock()
	switch {
	case strings.Contains(q, "grant_type=client_credentials"):
		writeTokenJSON(w, "cc-tok-"+string(rune('0'+curCall)))
	case strings.Contains(q, "grant_type=refresh_token"):
		writeTokenJSON(w, "rt-tok")
	case strings.Contains(q, "jwt-bearer"):
		params, pErr := urlQueryParse(q)
		if pErr != nil {
			http.Error(w, pErr.Error(), http.StatusBadRequest)
			return
		}
		verifySignedJWTAssertion(t, params["assertion"], pubKey, "alice@src.test")
		writeTokenJSON(w, "sa-tok")
	default:
		http.Error(w, "unknown grant", http.StatusBadRequest)
	}
}

func assertClientCredentialsFlow(t *testing.T, tokURL string) {
	t.Helper()
	ccTP, err := NewTokenProvider(OAuthConfig{
		Mode: directory.MigrationAuthClientCreds, TokenURL: tokURL,
		ClientID: "cid", ClientSecret: "sec", AllowInternal: true, VerifyTLS: false,
	})
	if err != nil {
		t.Fatalf("NewTokenProvider client_credentials: %v", err)
	}
	t1, err := ccTP.AccessToken(context.Background(), "a@src.test")
	if err != nil || !strings.HasPrefix(t1, "cc-tok-") {
		t.Fatalf("client_credentials token=%q err=%v", t1, err)
	}
	t2, err := ccTP.AccessToken(context.Background(), "a@src.test")
	if err != nil || t2 != t1 {
		t.Fatalf("expected cached token %q, got %q err=%v", t1, t2, err)
	}
}

func assertRefreshTokenFlow(t *testing.T, tokURL string) {
	t.Helper()
	rtTP, err := NewTokenProvider(OAuthConfig{
		Mode: directory.MigrationAuthRefreshToken, TokenURL: tokURL,
		ClientID: "cid", ClientSecret: "sec", RefreshToken: "ref-1", AllowInternal: true, VerifyTLS: false,
	})
	if err != nil {
		t.Fatalf("NewTokenProvider refresh_token: %v", err)
	}
	if rtTok, rtErr := rtTP.AccessToken(context.Background(), ""); rtErr != nil || rtTok != "rt-tok" {
		t.Fatalf("refresh_token got %q err=%v", rtTok, rtErr)
	}
}

func assertServiceAccountFlow(t *testing.T, tokURL, saJSON string) {
	t.Helper()
	saTP, err := NewTokenProvider(OAuthConfig{
		Mode: directory.MigrationAuthServiceAccount, TokenURL: tokURL,
		ServiceAccountJSON: saJSON, Scopes: "https://mail.google.com/", AllowInternal: true, VerifyTLS: false,
	})
	if err != nil {
		t.Fatalf("NewTokenProvider service_account: %v", err)
	}
	if saTok, saErr := saTP.AccessToken(context.Background(), "alice@src.test"); saErr != nil || saTok != "sa-tok" {
		t.Fatalf("service_account token=%q err=%v", saTok, saErr)
	}
}

func urlQueryParse(raw string) (map[string]string, error) {
	out := map[string]string{}
	for _, pair := range strings.Split(raw, "&") {
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		out[k] = decodeFormComponent(v)
	}
	return out, nil
}

func decodeFormComponent(s string) string {
	s = strings.ReplaceAll(s, "+", " ")
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := hexVal(s[i+1]); ok1 {
				if lo, ok2 := hexVal(s[i+2]); ok2 {
					b.WriteByte(byte(hi<<4 | lo))
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hexVal(c byte) (int, bool) {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0'), true
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10, true
	default:
		return 0, false
	}
}

func writeTokenJSON(w http.ResponseWriter, tok string) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "expires_in": 3600}); err != nil {
		return
	}
}

func TestSyncMicrosoftGraphInitialDeltaAndWorkloads(t *testing.T) {
	var mu sync.Mutex
	pass := 1
	var srvURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		curPass := pass
		mu.Unlock()
		serveMockGraph(w, r, srvURL, curPass)
	}))
	defer srv.Close()
	srvURL = srv.URL

	tp, err := NewTokenProvider(OAuthConfig{Mode: "static", AccessToken: "graph-tok", AllowInternal: true, VerifyTLS: false})
	if err != nil {
		t.Fatal(err)
	}
	dst := openMigrateTestStore(t)
	fcd := newFakeCloudDeps("alice@hermex.test", "bob@hermex.test")
	pub := publicfolder.New(testPubPaths{root: t.TempDir()})
	deps := testSyncWriterDeps(t, dst, fcd, pub)
	cfg := GraphConfig{
		BaseURL: srv.URL, SourceUser: "alice@src.test", TokenSource: tp,
		SharedMailboxes: []string{"shared@src.test"}, AllowInternal: true, VerifyTLS: false,
	}

	prog1, wm1, rep1, err := SyncMicrosoftGraph(context.Background(), cfg, deps, "")
	if err != nil {
		t.Fatalf("Graph initial sync err: %v", err)
	}
	assertGraphInitialState(t, dst, pub, prog1, rep1)

	mu.Lock()
	pass = 2
	mu.Unlock()
	deps2 := testSyncWriterDeps(t, dst, fcd, pub)
	deps2.Scope.MirrorDeletes = true
	deps2.Report.Phase = directory.MigrationPhaseDelta
	_, wm2, rep2, err := SyncMicrosoftGraph(context.Background(), cfg, deps2, wm1)
	if err != nil {
		t.Fatalf("Graph delta sync err: %v", err)
	}
	if rep2.DeletedItems != 1 || wm2 == "" {
		t.Fatalf("Graph delta report=%+v wm2=%q, want DeletedItems=1", rep2, wm2)
	}
}

func assertGraphInitialState(t *testing.T, dst *objectstore.Store, pub *publicfolder.Service, prog directory.MigrationProgress, rep MigrationReport) {
	t.Helper()
	assertGraphCopiedCounts(t, prog, rep)
	rules, err := dst.ListRules(mapi.PrivateFIDInbox)
	if err != nil || len(rules) != 1 || rules[0].Name != "VIP Rule" {
		t.Fatalf("ListRules = %+v err=%v", rules, err)
	}
	perms, err := dst.ListPermissions(int64(mapi.PrivateFIDCalendar))
	if err != nil || len(perms) == 0 {
		t.Fatalf("ListPermissions = %+v err=%v", perms, err)
	}
	pfs, err := pub.Folders("hermex.test")
	if err != nil || len(pfs) < 1 {
		t.Fatalf("PublicFolder Folders = %+v err=%v", pfs, err)
	}
	if !strings.Contains(strings.Join(rep.Warnings, ";"), "ghost@missing.test") {
		t.Fatalf("expected missing user warning, got %v", rep.Warnings)
	}
}

func assertGraphCopiedCounts(t *testing.T, prog directory.MigrationProgress, rep MigrationReport) {
	t.Helper()
	if prog.FailedItems != 0 || rep.MailCopied != 1 || rep.CalendarCopied != 1 {
		t.Fatalf("unexpected graph report=%+v prog=%+v", rep, prog)
	}
	if rep.ContactsCopied != 1 || rep.TasksCopied != 1 || rep.RulesCopied != 1 || rep.PublicFoldersCopied != 1 {
		t.Fatalf("unexpected graph workload counts=%+v", rep)
	}
}

func serveMockGraph(w http.ResponseWriter, r *http.Request, base string, pass int) {
	p := r.URL.Path
	switch {
	case strings.HasSuffix(p, "/mailFolders/delta"):
		writeJSONAny(w, map[string]any{
			"value": []map[string]any{
				{"id": "f-inbox", "displayName": "Inbox", "wellKnownName": "inbox"},
			},
			"@odata.deltaLink": base + "/users/alice@src.test/mailFolders/delta?deltatoken=fld1",
		})
	case strings.HasSuffix(p, "/mailFolders/f-inbox/messages/delta"):
		serveGraphMsgDelta(w, r, base, pass)
	case p == "/users/alice@src.test/messages/gm1/$value":
		writeText(w, "From: sender@src.test\r\nSubject: Graph Msg\r\nMessage-ID: <gm1@src.test>\r\n\r\nHello Graph\r\n")
	case p == "/users/alice@src.test/calendars":
		writeJSONAny(w, map[string]any{"value": []map[string]any{{"id": "cal-1", "name": "Calendar", "isDefaultCalendar": true}}})
	case strings.HasSuffix(p, "/events/delta"):
		writeJSONAny(w, map[string]any{
			"value": []map[string]any{
				{
					"id": "ev-1", "iCalUId": "ev-uid-1", "subject": "Standup",
					"start": map[string]string{"dateTime": "2026-03-01T09:00:00"},
					"end":   map[string]string{"dateTime": "2026-03-01T09:30:00"},
				},
			},
			"@odata.deltaLink": base + "/users/alice@src.test/calendars/cal-1/events/delta?deltatoken=c1",
		})
	case strings.HasSuffix(p, "/calendarPermissions"):
		writeJSONAny(w, map[string]any{
			"value": []map[string]any{
				{"role": "read", "emailAddress": map[string]string{"address": "bob@hermex.test"}},
				{"role": "write", "emailAddress": map[string]string{"address": "ghost@missing.test"}},
			},
		})
	default:
		serveMockGraphSecondary(w, r, base)
	}
}

func serveGraphMsgDelta(w http.ResponseWriter, r *http.Request, base string, pass int) {
	if pass == 2 || r.URL.Query().Get("deltatoken") == "m1" {
		writeJSONAny(w, map[string]any{
			"value":            []map[string]any{{"id": "gm1", "@removed": map[string]string{"reason": "deleted"}}},
			"@odata.deltaLink": base + "/users/alice@src.test/mailFolders/f-inbox/messages/delta?deltatoken=m2",
		})
		return
	}
	writeJSONAny(w, map[string]any{
		"value": []map[string]any{
			{"id": "gm1", "isRead": true, "receivedDateTime": "2026-03-01T08:00:00Z"},
		},
		"@odata.deltaLink": base + "/users/alice@src.test/mailFolders/f-inbox/messages/delta?deltatoken=m1",
	})
}

func serveMockGraphSecondary(w http.ResponseWriter, r *http.Request, base string) {
	p := r.URL.Path
	switch {
	case strings.HasSuffix(p, "/contacts/delta"):
		writeJSONAny(w, map[string]any{
			"value": []map[string]any{
				{"id": "ct-1", "displayName": "Ada Lovelace", "emailAddresses": []map[string]string{{"address": "ada@src.test"}}},
			},
			"@odata.deltaLink": base + "/users/alice@src.test/contacts/delta?deltatoken=ct1",
		})
	case strings.HasSuffix(p, "/todo/lists"):
		writeJSONAny(w, map[string]any{"value": []map[string]any{{"id": "tl-1"}}})
	case strings.HasSuffix(p, "/todo/lists/tl-1/tasks"):
		writeJSONAny(w, map[string]any{"value": []map[string]any{{"id": "tk-1", "title": "Ship Migration", "status": "notStarted", "importance": "high"}}})
	case strings.HasSuffix(p, "/messageRules"):
		writeJSONAny(w, map[string]any{
			"value": []map[string]any{
				{"displayName": "VIP Rule", "isEnabled": true, "conditions": map[string]any{"subjectContains": []string{"VIP"}}, "actions": map[string]any{"markAsRead": true}},
			},
		})
	case p == "/users/alice@src.test/mailFolders":
		writeJSONAny(w, map[string]any{"value": []map[string]any{}})
	case p == "/users/shared@src.test/messages":
		writeJSONAny(w, map[string]any{"value": []map[string]any{{"id": "pm-1", "receivedDateTime": "2026-03-01T10:00:00Z"}}})
	case p == "/users/shared@src.test/messages/pm-1/$value":
		writeText(w, "From: ext@src.test\r\nSubject: Shared Mail\r\nMessage-ID: <pm1@src.test>\r\n\r\nShared Body\r\n")
	default:
		http.NotFound(w, r)
	}
}

func TestSyncExchangeEWSInitialDeltaAndReset(t *testing.T) {
	var mu sync.Mutex
	var syncState string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveMockEWSEndpoint(t, w, r, &syncState, &mu)
	}))
	defer srv.Close()

	tp, err := NewTokenProvider(OAuthConfig{Mode: "static", AccessToken: "ews-tok", AllowInternal: true, VerifyTLS: false})
	if err != nil {
		t.Fatal(err)
	}
	dst := openMigrateTestStore(t)
	fcd := newFakeCloudDeps("alice@hermex.test", "bob@hermex.test")
	pub := publicfolder.New(testPubPaths{root: t.TempDir()})
	cfg := EWSConfig{
		EndpointURL: srv.URL, SourceUser: "alice@src.test", TokenSource: tp,
		Impersonate: true, AllowInternal: true, VerifyTLS: false,
	}

	prog1, wm1, rep1, err := SyncExchangeEWS(context.Background(), cfg, testSyncWriterDeps(t, dst, fcd, pub), "")
	if err != nil {
		t.Fatalf("EWS initial sync err: %v", err)
	}
	if prog1.FailedItems != 0 || rep1.MailCopied != 1 || rep1.RulesCopied != 1 || rep1.PermissionsApplied == 0 {
		t.Fatalf("unexpected EWS report=%+v prog=%+v", rep1, prog1)
	}

	deps2 := testSyncWriterDeps(t, dst, fcd, pub)
	deps2.Report.Phase = directory.MigrationPhaseDelta
	_, wm2, rep2, err := SyncExchangeEWS(context.Background(), cfg, deps2, wm1)
	if err != nil || wm2 == "" {
		t.Fatalf("EWS ErrorInvalidSyncStateData reset failed: err=%v rep=%+v", err, rep2)
	}
}

func serveMockEWSEndpoint(t *testing.T, w http.ResponseWriter, r *http.Request, syncState *string, mu *sync.Mutex) {
	t.Helper()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if cErr := r.Body.Close(); cErr != nil {
		return
	}
	reqXML := string(raw)
	assertEWSSOAPContract(t, reqXML)
	mu.Lock()
	curState := *syncState
	mu.Unlock()
	respXML := buildMockEWSResponse(reqXML, curState, syncState, mu)
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	if _, wErr := io.WriteString(w, respXML); wErr != nil {
		return
	}
}

func assertEWSSOAPContract(t *testing.T, reqXML string) {
	t.Helper()
	if strings.Contains(reqXML, "<m:SyncFolderItems>") {
		if !strings.Contains(reqXML, "<t:BaseShape>IdOnly</t:BaseShape>") || strings.Contains(reqXML, "IncludeMimeContent") {
			t.Fatalf("EWS SyncFolderItems violated MS-OXWSCDATA IdOnly rule: %s", reqXML)
		}
	}
	if strings.Contains(reqXML, "<m:GetItem>") && !strings.Contains(reqXML, "<t:IncludeMimeContent>true</t:IncludeMimeContent>") {
		t.Fatalf("EWS GetItem missing IncludeMimeContent=true: %s", reqXML)
	}
}

func buildMockEWSResponse(reqXML, curState string, syncState *string, mu *sync.Mutex) string {
	switch {
	case strings.Contains(reqXML, `DistinguishedFolderId Id="publicfoldersroot"`):
		return `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:SyncFolderHierarchyResponse xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><m:ResponseMessages><m:SyncFolderHierarchyResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode><m:SyncState>pf1</m:SyncState><m:IncludesLastFolderInRange>true</m:IncludesLastFolderInRange><m:Changes/></m:SyncFolderHierarchyResponseMessage></m:ResponseMessages></m:SyncFolderHierarchyResponse></s:Body></s:Envelope>`
	case strings.Contains(reqXML, "<m:SyncFolderHierarchy>"):
		if curState == "stale-1" {
			mu.Lock()
			*syncState = "fresh-1"
			mu.Unlock()
			return `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:SyncFolderHierarchyResponse xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"><m:ResponseMessages><m:SyncFolderHierarchyResponseMessage ResponseClass="Error"><m:ResponseCode>ErrorInvalidSyncStateData</m:ResponseCode></m:SyncFolderHierarchyResponseMessage></m:ResponseMessages></m:SyncFolderHierarchyResponse></s:Body></s:Envelope>`
		}
		mu.Lock()
		*syncState = "stale-1"
		mu.Unlock()
		return `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:SyncFolderHierarchyResponse xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><m:ResponseMessages><m:SyncFolderHierarchyResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode><m:SyncState>stale-1</m:SyncState><m:IncludesLastFolderInRange>true</m:IncludesLastFolderInRange><m:Changes><t:Create><t:Folder><t:FolderId Id="ews-inbox"/><t:FolderClass>IPF.Note</t:FolderClass><t:DisplayName>Inbox</t:DisplayName></t:Folder></t:Create></m:Changes></m:SyncFolderHierarchyResponseMessage></m:ResponseMessages></m:SyncFolderHierarchyResponse></s:Body></s:Envelope>`
	case strings.Contains(reqXML, "<m:SyncFolderItems>"):
		return `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:SyncFolderItemsResponse xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><m:ResponseMessages><m:SyncFolderItemsResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode><m:SyncState>it-s1</m:SyncState><m:IncludesLastItemInRange>true</m:IncludesLastItemInRange><m:Changes><t:Create><t:Message><t:ItemId Id="ews-msg-1"/></t:Message></t:Create></m:Changes></m:SyncFolderItemsResponseMessage></m:ResponseMessages></m:SyncFolderItemsResponse></s:Body></s:Envelope>`
	case strings.Contains(reqXML, "<m:GetItem>"):
		b64 := base64.StdEncoding.EncodeToString([]byte("From: a@src.test\r\nSubject: EWS Item\r\nMessage-ID: <ews1@src.test>\r\n\r\nEWS body\r\n"))
		return `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:GetItemResponse xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><m:ResponseMessages><m:GetItemResponseMessage ResponseClass="Success"><m:Items><t:Message><t:ItemId Id="ews-msg-1"/><t:MimeContent>` + b64 + `</t:MimeContent><t:DateTimeReceived>2026-03-01T11:00:00Z</t:DateTimeReceived><t:IsRead>true</t:IsRead></t:Message></m:Items></m:GetItemResponseMessage></m:ResponseMessages></m:GetItemResponse></s:Body></s:Envelope>`
	case strings.Contains(reqXML, "<m:GetInboxRules/>"):
		return `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:GetInboxRulesResponse xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"><m:InboxRules><m:Rule><m:DisplayName>EWS Archive</m:DisplayName><m:IsEnabled>true</m:IsEnabled><m:Conditions><m:ContainsSubjectStrings><m:String>Invoice</m:String></m:ContainsSubjectStrings></m:Conditions><m:Actions><m:MarkAsRead>true</m:MarkAsRead></m:Actions></m:Rule></m:InboxRules></m:GetInboxRulesResponse></s:Body></s:Envelope>`
	case strings.Contains(reqXML, "<m:GetDelegate"):
		return `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:GetDelegateResponse xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><m:ResponseMessages><m:DelegateUserResponseMessageType><m:DelegateUser><t:UserId><t:PrimarySmtpAddress>bob@hermex.test</t:PrimarySmtpAddress></t:UserId><t:DelegatePermissions><t:CalendarFolderPermissionLevel>Editor</t:CalendarFolderPermissionLevel></t:DelegatePermissions></m:DelegateUser></m:DelegateUserResponseMessageType></m:ResponseMessages></m:GetDelegateResponse></s:Body></s:Envelope>`
	default:
		return `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:GetFolderResponse xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><m:ResponseMessages><m:GetFolderResponseMessage><m:Folders><t:Folder><t:PermissionSet><t:Permissions><t:Permission><t:UserId><t:PrimarySmtpAddress>bob@hermex.test</t:PrimarySmtpAddress></t:UserId><t:PermissionLevel>Reviewer</t:PermissionLevel></t:Permission></t:Permissions></t:PermissionSet></t:Folder></m:Folders></m:GetFolderResponseMessage></m:ResponseMessages></m:GetFolderResponse></s:Body></s:Envelope>`
	}
}

func TestSyncGoogleWorkspaceFullDeltaAndReset(t *testing.T) {
	var mu sync.Mutex
	pass := 1
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		curPass := pass
		mu.Unlock()
		serveMockGoogle(w, r, curPass)
	}))
	defer srv.Close()

	tp, err := NewTokenProvider(OAuthConfig{Mode: "static", AccessToken: "goog-tok", AllowInternal: true, VerifyTLS: false})
	if err != nil {
		t.Fatal(err)
	}
	dst := openMigrateTestStore(t)
	fcd := newFakeCloudDeps("alice@hermex.test", "bob@hermex.test")
	cfg := GoogleConfig{
		GmailBaseURL: srv.URL, CalendarBaseURL: srv.URL, PeopleBaseURL: srv.URL, TasksBaseURL: srv.URL,
		SourceUser: "alice@src.test", TokenSource: tp, AllowInternal: true, VerifyTLS: false,
	}
	prog1, wm1, rep1, err := SyncGoogleWorkspace(context.Background(), cfg, testSyncWriterDeps(t, dst, fcd, nil), "")
	if err != nil {
		t.Fatalf("Google initial sync err: %v", err)
	}
	assertGoogleInitialState(t, prog1, rep1)

	mu.Lock()
	pass = 2
	mu.Unlock()
	deps2 := testSyncWriterDeps(t, dst, fcd, nil)
	deps2.Scope.MirrorDeletes = true
	deps2.Report.Phase = directory.MigrationPhaseDelta
	_, wm2, rep2, err := SyncGoogleWorkspace(context.Background(), cfg, deps2, wm1)
	if err != nil || rep2.MailCopied != 1 || rep2.DeletedItems != 1 || wm2 == "" {
		t.Fatalf("Google delta report=%+v wm2=%q err=%v", rep2, wm2, err)
	}

	mu.Lock()
	pass = 3
	mu.Unlock()
	if _, _, _, err := SyncGoogleWorkspace(context.Background(), cfg, testSyncWriterDeps(t, dst, fcd, nil), wm2); err != nil {
		t.Fatalf("Google 404 history reset fallback failed: %v", err)
	}
}

func assertGoogleInitialState(t *testing.T, prog directory.MigrationProgress, rep MigrationReport) {
	t.Helper()
	if prog.FailedItems != 0 || rep.MailCopied != 1 || rep.CalendarCopied != 1 {
		t.Fatalf("unexpected google initial report=%+v prog=%+v", rep, prog)
	}
	if rep.ContactsCopied != 1 || rep.TasksCopied != 1 || rep.RulesCopied != 1 {
		t.Fatalf("unexpected google workload counts=%+v", rep)
	}
	if !strings.Contains(strings.Join(rep.Warnings, ";"), "ghost@missing.test") {
		t.Fatalf("expected missing delegate warning, got %v", rep.Warnings)
	}
}

func serveMockGoogle(w http.ResponseWriter, r *http.Request, pass int) {
	switch r.URL.Path {
	case "/users/me/labels":
		writeJSONAny(w, map[string]any{"labels": []map[string]string{{"id": "Label_1", "name": "Projects"}}})
	case "/users/me/messages":
		writeJSONAny(w, map[string]any{"messages": []map[string]string{{"id": "gm-1"}}})
	case "/users/me/messages/gm-1":
		raw := base64.RawURLEncoding.EncodeToString([]byte("From: a@src.test\r\nSubject: Gmail 1\r\nMessage-ID: <gm-1@src.test>\r\n\r\nHi Gmail\r\n"))
		writeJSONAny(w, map[string]any{"id": "gm-1", "raw": raw, "labelIds": []string{"INBOX", "STARRED"}, "internalDate": "1772323200000"})
	case "/users/me/messages/gm-2":
		raw := base64.RawURLEncoding.EncodeToString([]byte("From: b@src.test\r\nSubject: Gmail Delta\r\nMessage-ID: <gm-2@src.test>\r\n\r\nDelta\r\n"))
		writeJSONAny(w, map[string]any{"id": "gm-2", "raw": raw, "labelIds": []string{"Label_1"}, "internalDate": "1772326800000"})
	case "/users/me/profile":
		writeJSONAny(w, map[string]any{"historyId": "100"})
	case "/users/me/history":
		if pass == 3 {
			http.NotFound(w, r)
			return
		}
		writeJSONAny(w, map[string]any{
			"historyId": "105",
			"history": []map[string]any{
				{
					"messagesAdded":   []map[string]any{{"message": map[string]string{"id": "gm-2"}}},
					"messagesDeleted": []map[string]any{{"message": map[string]string{"id": "gm-1"}}},
				},
			},
		})
	default:
		serveMockGoogleSecondary(w, r)
	}
}

func serveMockGoogleSecondary(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/users/me/settings/filters":
		writeJSONAny(w, map[string]any{
			"filter": []map[string]any{
				{"id": "f1", "criteria": map[string]any{"subject": "Newsletter"}, "action": map[string]any{"removeLabelIds": []string{"UNREAD"}}},
			},
		})
	case "/users/me/settings/delegates":
		writeJSONAny(w, map[string]any{
			"delegates": []map[string]string{
				{"delegateEmail": "bob@hermex.test"},
				{"delegateEmail": "ghost@missing.test"},
			},
		})
	case "/users/me/settings/sendAs":
		writeJSONAny(w, map[string]any{"sendAs": []map[string]any{{"sendAsEmail": "bob@hermex.test", "isPrimary": false}}})
	case "/users/me/calendarList":
		writeJSONAny(w, map[string]any{"items": []map[string]any{{"id": "primary", "summary": "Calendar", "primary": true}}})
	case "/calendars/primary/events":
		writeJSONAny(w, map[string]any{
			"items": []map[string]any{
				{
					"id": "gev-1", "iCalUID": "gev-uid-1", "summary": "Google Sync Meeting",
					"start": map[string]string{"dateTime": "2026-03-02T10:00:00Z"},
					"end":   map[string]string{"dateTime": "2026-03-02T11:00:00Z"},
				},
			},
			"nextSyncToken": "gcal-s1",
		})
	case "/calendars/primary/acl":
		writeJSONAny(w, map[string]any{"items": []map[string]any{{"role": "reader", "scope": map[string]string{"type": "user", "value": "bob@hermex.test"}}}})
	case "/people/me/connections":
		writeJSONAny(w, map[string]any{
			"connections": []map[string]any{
				{
					"resourceName":   "people/c1",
					"names":          []map[string]string{{"displayName": "Grace Hopper"}},
					"emailAddresses": []map[string]string{{"value": "grace@src.test"}},
				},
			},
			"nextSyncToken": "ppl-s1",
		})
	case "/users/@me/lists":
		writeJSONAny(w, map[string]any{"items": []map[string]string{{"id": "list-1"}}})
	case "/lists/list-1/tasks":
		writeJSONAny(w, map[string]any{"items": []map[string]any{{"id": "gt-1", "title": "Verify Google Tasks", "status": "needsAction"}}})
	default:
		http.NotFound(w, r)
	}
}

func writeJSONAny(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return
	}
}

func writeText(w http.ResponseWriter, s string) {
	w.Header().Set("Content-Type", "message/rfc822")
	if _, err := io.WriteString(w, s); err != nil {
		return
	}
}
