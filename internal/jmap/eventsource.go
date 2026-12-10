package jmap

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

func (s *Server) handleEventSource(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	c, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	lastState := s.sessionStateFor(c)
	if !s.emitSSEState(w, flusher, c, lastState) {
		return
	}
	if r.URL.Query().Get("closeafter") == "state" {
		return
	}
	s.loopEventSource(w, flusher, r, c, lastState)
}

func (s *Server) emitSSEState(w http.ResponseWriter, flusher http.Flusher, c caller, state string) bool {
	changed := map[string]map[string]string{
		c.accountID: s.snapshotStoreStates(c.mailbox, nil),
	}
	if len(changed[c.accountID]) == 0 {
		changed[c.accountID] = map[string]string{"Session": state, "Email": state, "Mailbox": state}
	} else {
		changed[c.accountID]["Session"] = state
	}
	payload, err := json.Marshal(map[string]any{
		"@type":   "StateChange",
		"changed": changed,
	})
	if err != nil {
		return false
	}
	if _, err := fmt.Fprintf(w, "event: state\ndata: %s\n\n", payload); err != nil {
		return false
	}
	flusher.Flush()
	return true
}

func (s *Server) loopEventSource(w http.ResponseWriter, flusher http.Flusher, r *http.Request, c caller, lastState string) {
	pingSec, err := strconv.Atoi(r.URL.Query().Get("ping"))
	if err != nil || pingSec <= 0 {
		pingSec = 30
	}
	poll := time.NewTicker(2 * time.Second)
	defer poll.Stop()
	ping := time.NewTicker(time.Duration(pingSec) * time.Second)
	defer ping.Stop()

	var wakeCh <-chan struct{}
	if s.notifier != nil {
		ch, unsubscribe := s.notifier.Register(c.mailbox)
		defer unsubscribe()
		wakeCh = ch
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case <-wakeCh:
			lastState = s.checkAndPushSSE(w, flusher, c, lastState)
		case <-poll.C:
			lastState = s.checkAndPushSSE(w, flusher, c, lastState)
		case <-ping.C:
			if _, perr := fmt.Fprintf(w, "event: ping\ndata: {\"interval\":%d}\n\n", pingSec); perr != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *Server) checkAndPushSSE(w http.ResponseWriter, flusher http.Flusher, c caller, prev string) string {
	cur := s.sessionStateFor(c)
	if cur != prev {
		if s.emitSSEState(w, flusher, c, cur) {
			return cur
		}
	}
	return prev
}
