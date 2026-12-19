package jmap

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"hermex/internal/notifyd"
)

type wsPushState struct {
	mu        sync.Mutex
	enabled   bool
	dataTypes []string
	prev      map[string]map[string]string
}

func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	jcfg := s.liveJMAPSettings()
	if !jcfg.WebSocketEnabled {
		http.Error(w, "websocket disabled", http.StatusNotFound)
		return
	}
	c, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:    []string{"jmap"},
		CompressionMode: websocket.CompressionContextTakeover,
	})
	if err != nil {
		s.logErr("ws.accept", err)
		return
	}
	defer s.closeWS(conn)

	if jcfg.MaxRequestBytes > 0 {
		conn.SetReadLimit(jcfg.MaxRequestBytes)
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var writeMu sync.Mutex
	pushState := &wsPushState{prev: map[string]map[string]string{}}
	go s.runWSPushLoop(ctx, conn, &writeMu, c, pushState)

	s.readWSFrames(ctx, conn, &writeMu, c, pushState)
}

func (s *Server) closeWS(conn *websocket.Conn) {
	if err := conn.CloseNow(); err != nil {
		s.logErr("ws.close", err)
	}
}

func (s *Server) writeWSFrame(ctx context.Context, conn *websocket.Conn, writeMu *sync.Mutex, v any) bool {
	raw, err := json.Marshal(v)
	if err != nil {
		return false
	}
	writeMu.Lock()
	defer writeMu.Unlock()
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := conn.Write(wctx, websocket.MessageText, raw); err != nil {
		return false
	}
	return true
}

func (s *Server) readWSFrames(
	ctx context.Context,
	conn *websocket.Conn,
	writeMu *sync.Mutex,
	c caller,
	pushState *wsPushState,
) {
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		if !s.handleWSMessage(ctx, conn, writeMu, c, pushState, data) {
			return
		}
	}
}

func (s *Server) handleWSMessage(
	ctx context.Context,
	conn *websocket.Conn,
	writeMu *sync.Mutex,
	c caller,
	pushState *wsPushState,
	data []byte,
) bool {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(data, &envelope); err != nil {
		return s.writeWSFrame(ctx, conn, writeMu, map[string]any{
			"@type":  "RequestError",
			"type":   "urn:ietf:params:jmap:error:notJSON",
			"status": http.StatusBadRequest,
			"detail": "malformed JSON frame",
		})
	}
	typ := ""
	if rawTyp, ok := envelope["@type"]; ok {
		if jerr := json.Unmarshal(rawTyp, &typ); jerr != nil {
			typ = ""
		}
	}
	switch typ {
	case "Request":
		return s.handleWSRequest(ctx, conn, writeMu, c, data)
	case "WebSocketPushEnable":
		return s.enableWSPush(c, pushState, data)
	case "WebSocketPushDisable":
		pushState.mu.Lock()
		pushState.enabled = false
		pushState.mu.Unlock()
		return true
	default:
		reqID := extractWSRequestID(envelope["id"])
		return s.writeWSFrame(ctx, conn, writeMu, wsRequestError(reqID, "urn:ietf:params:jmap:error:invalidArguments", http.StatusBadRequest, "unsupported @type"))
	}
}

func extractWSRequestID(raw json.RawMessage) string {
	var id string
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &id); err != nil {
			return ""
		}
	}
	return id
}

func wsRequestError(reqID, errType string, status int, detail string) map[string]any {
	out := map[string]any{
		"@type":  "RequestError",
		"type":   errType,
		"status": status,
		"detail": detail,
	}
	if reqID != "" {
		out["requestId"] = reqID
	}
	return out
}

type wsRequestFrame struct {
	ID          string            `json:"id"`
	Using       []string          `json:"using"`
	MethodCalls []json.RawMessage `json:"methodCalls"`
	CreatedIDs  map[string]string `json:"createdIds,omitempty"`
}

func (s *Server) handleWSRequest(
	ctx context.Context,
	conn *websocket.Conn,
	writeMu *sync.Mutex,
	c caller,
	data []byte,
) bool {
	var frame wsRequestFrame
	if err := json.Unmarshal(data, &frame); err != nil {
		return s.writeWSFrame(ctx, conn, writeMu, wsRequestError("", "urn:ietf:params:jmap:error:notJSON", http.StatusBadRequest, "malformed Request frame"))
	}
	jcfg := s.liveJMAPSettings()
	if !s.acquireSlot(jcfg.MaxConcurrentRequests) {
		return s.writeWSFrame(ctx, conn, writeMu, wsRequestError(frame.ID, "urn:ietf:params:jmap:error:limit", http.StatusTooManyRequests, "maxConcurrentRequests exceeded"))
	}
	defer s.releaseSlot(true)

	if len(frame.MethodCalls) > jcfg.MaxCallsInRequest {
		return s.writeWSFrame(ctx, conn, writeMu, wsRequestError(frame.ID, "urn:ietf:params:jmap:error:limit", http.StatusBadRequest, "maxCallsInRequest exceeded"))
	}
	if badCap := findUnknownCapability(frame.Using, jcfg, s.maskedEmailsEnabled()); badCap != "" {
		return s.writeWSFrame(ctx, conn, writeMu, wsRequestError(frame.ID, "urn:ietf:params:jmap:error:unknownCapability", http.StatusBadRequest, "unknown capability: "+badCap))
	}
	resp := s.executeCallsWithConfig(c, Request{
		Using:       frame.Using,
		MethodCalls: frame.MethodCalls,
		CreatedIDs:  frame.CreatedIDs,
	}, jcfg)
	out := map[string]any{
		"@type":           "Response",
		"requestId":       frame.ID,
		"methodResponses": resp.MethodResponses,
		"sessionState":    resp.SessionState,
	}
	if len(resp.CreatedIDs) > 0 {
		out["createdIds"] = resp.CreatedIDs
	}
	return s.writeWSFrame(ctx, conn, writeMu, out)
}

func (s *Server) enableWSPush(c caller, pushState *wsPushState, data []byte) bool {
	var frame struct {
		DataTypes []string `json:"dataTypes"`
		PushState string   `json:"pushState"`
	}
	if err := json.Unmarshal(data, &frame); err != nil {
		return true
	}
	snap := s.collectUserAccountStates(c.email, frame.DataTypes)
	pushState.mu.Lock()
	pushState.enabled = true
	pushState.dataTypes = frame.DataTypes
	if frame.PushState == "" {
		pushState.prev = snap
	}
	pushState.mu.Unlock()
	return true
}

func (s *Server) runWSPushLoop(
	ctx context.Context,
	conn *websocket.Conn,
	writeMu *sync.Mutex,
	c caller,
	pushState *wsPushState,
) {
	watchID, internalWake := s.addWatcher()
	defer s.removeWatcher(watchID)

	var notifyCh <-chan notifyd.Event
	if s.notifier != nil {
		ch, unsub := s.notifier.RegisterAll()
		defer unsub()
		notifyCh = ch
	}
	poll := time.NewTicker(2 * time.Second)
	defer poll.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-internalWake:
			s.flushWSPushDelta(ctx, conn, writeMu, c, pushState)
		case <-notifyCh:
			s.flushWSPushDelta(ctx, conn, writeMu, c, pushState)
		case <-poll.C:
			s.flushWSPushDelta(ctx, conn, writeMu, c, pushState)
		}
	}
}

func (s *Server) flushWSPushDelta(
	ctx context.Context,
	conn *websocket.Conn,
	writeMu *sync.Mutex,
	c caller,
	pushState *wsPushState,
) {
	pushState.mu.Lock()
	enabled := pushState.enabled
	types := append([]string(nil), pushState.dataTypes...)
	prev := pushState.prev
	pushState.mu.Unlock()
	if !enabled {
		return
	}
	cur := s.collectUserAccountStates(c.email, types)
	changed := diffAccountStates(prev, cur)
	if len(changed) == 0 {
		return
	}
	if !s.writeWSFrame(ctx, conn, writeMu, map[string]any{
		"@type":   "StateChange",
		"changed": changed,
	}) {
		return
	}
	pushState.mu.Lock()
	pushState.prev = cur
	pushState.mu.Unlock()
}
