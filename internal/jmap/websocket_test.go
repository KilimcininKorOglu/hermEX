package jmap

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"hermex/internal/mapi"
)

func dialJMAPWS(t *testing.T, srv *Server, user, pass string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	wsURL := strings.Replace(ts.URL, "http://", "ws://", 1) + "/jmap/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	hdr := http.Header{}
	if user != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		hdr.Set("Authorization", "Basic "+cred)
	}
	return websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader:   hdr,
		Subprotocols: []string{"jmap"},
	})
}

func TestJMAPWebSocketRequestResponseAndPush(t *testing.T) {
	dir, _, _ := newFakeJMAPDir(t)
	srv := NewServer(dir, dir, dir, "mail.test.example")

	conn, resp, err := dialJMAPWS(t, srv, "alice@test.example", "pw-alice")
	if err != nil || conn.Subprotocol() != "jmap" {
		t.Fatalf("websocket.Dial: err=%v subprotocol=%v", err, resp)
	}
	defer closeWSForTest(t, conn)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	verifyWSEchoAndBadCap(t, ctx, conn)
	verifyWSPushEnableAndDelta(t, ctx, conn)
	writeWSReq(t, ctx, conn, map[string]any{"@type": "WebSocketPushDisable"})
}

func closeWSForTest(t *testing.T, conn *websocket.Conn) {
	t.Helper()
	if conn != nil {
		if cerr := conn.CloseNow(); cerr != nil {
			t.Logf("close ws: %v", cerr)
		}
	}
}

func verifyWSEchoAndBadCap(t *testing.T, ctx context.Context, conn *websocket.Conn) {
	t.Helper()
	writeWSReq(t, ctx, conn, map[string]any{
		"@type": "Request", "id": "ws-1", "using": []string{CapCore, CapMail},
		"methodCalls": [][]any{{"Core/echo", map[string]any{"msg": "hello-ws"}, "c0"}},
	})
	frame := readWSJSON(t, ctx, conn)
	if frame["@type"] != "Response" || frame["requestId"] != "ws-1" {
		t.Fatalf("unexpected WS Response frame: %v", frame)
	}
	writeWSReq(t, ctx, conn, map[string]any{
		"@type": "Request", "id": "ws-bad-cap", "using": []string{"urn:example:unknown"}, "methodCalls": [][]any{},
	})
	errFrame := readWSJSON(t, ctx, conn)
	if errFrame["@type"] != "RequestError" || errFrame["requestId"] != "ws-bad-cap" || errFrame["type"] != "urn:ietf:params:jmap:error:unknownCapability" {
		t.Fatalf("expected RequestError unknownCapability, got %v", errFrame)
	}
}

func verifyWSPushEnableAndDelta(t *testing.T, ctx context.Context, conn *websocket.Conn) {
	t.Helper()
	writeWSReq(t, ctx, conn, map[string]any{
		"@type": "WebSocketPushEnable", "dataTypes": []string{"Email", "Mailbox"},
	})
	writeWSReq(t, ctx, conn, map[string]any{
		"@type": "Request", "id": "ws-2", "using": []string{CapCore, CapMail},
		"methodCalls": [][]any{
			{"Email/set", map[string]any{
				"accountId": AccountIDFor("alice@test.example"),
				"create": map[string]any{
					"e1": map[string]any{
						"mailboxIds": map[string]any{MailboxID(int64(mapi.PrivateFIDInbox)): true},
						"subject":    "WS Push Check",
					},
				},
			}, "e0"},
		},
	})
	sawResp, sawPush := false, false
	for !sawResp || !sawPush {
		msg := readWSJSON(t, ctx, conn)
		if msg["@type"] == "Response" && msg["requestId"] == "ws-2" {
			sawResp = true
		}
		if msg["@type"] == "StateChange" {
			sawPush = true
		}
	}
}

func TestJMAPWebSocketHostileAuthAndDisabledSetting(t *testing.T) {
	dir, _, _ := newFakeJMAPDir(t)
	srv := NewServer(dir, dir, dir, "mail.test.example")

	assertWSRejectsStatus(t, srv, "", "", http.StatusUnauthorized)

	dir.mu.Lock()
	dir.jmapCfg.WebSocketEnabled = false
	dir.mu.Unlock()
	assertWSRejectsStatus(t, srv, "alice@test.example", "pw-alice", http.StatusNotFound)
}

func assertWSRejectsStatus(t *testing.T, srv *Server, user, pass string, want int) {
	t.Helper()
	conn, resp, err := dialJMAPWS(t, srv, user, pass)
	if err == nil || resp == nil || resp.StatusCode != want {
		closeWSForTest(t, conn)
		t.Fatalf("expected HTTP %d on WS dial, got err=%v resp=%v", want, err, resp)
	}
}

func writeWSReq(t *testing.T, ctx context.Context, conn *websocket.Conn, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Write(ctx, websocket.MessageText, b); err != nil {
		t.Fatalf("ws Write: %v", err)
	}
}

func readWSJSON(t *testing.T, ctx context.Context, conn *websocket.Conn) map[string]any {
	t.Helper()
	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("ws Read: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal ws json: %v", err)
	}
	return out
}
