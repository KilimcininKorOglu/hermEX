package jmap

import (
	"encoding/json"
	"io"
	"net/http"
)

type methodCtx struct {
	srv     *Server
	caller  caller
	created map[string]string
	jcfg    int
}

type methodHandler func(ctx *methodCtx, args map[string]any) (string, any, *SetError)

func (s *Server) handleAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	c, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	jcfg := s.liveJMAPSettings()
	if !s.acquireSlot(jcfg.MaxConcurrentRequests) {
		s.writeProblem(w, http.StatusTooManyRequests, "urn:ietf:params:jmap:error:limit", "maxConcurrentRequests exceeded")
		return
	}
	defer s.releaseSlot(true)

	body, ok := s.readLimitedBody(w, r, jcfg.MaxRequestBytes)
	if !ok {
		return
	}
	var req Request
	if err := json.Unmarshal(body, &req); err != nil {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:jmap:error:notJSON", "malformed JSON request")
		return
	}
	if len(req.MethodCalls) > jcfg.MaxCallsInRequest {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:jmap:error:limit", "maxCallsInRequest exceeded")
		return
	}
	resp := s.executeCalls(c, req, jcfg.MaxObjectsInGet)
	s.writeJSONStatus(w, http.StatusOK, resp)
}

func (s *Server) readLimitedBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, bool) {
	rd := http.MaxBytesReader(w, r.Body, maxBytes)
	body, err := io.ReadAll(rd)
	if err != nil {
		s.writeProblem(w, http.StatusRequestEntityTooLarge, "urn:ietf:params:jmap:error:limit", "request size exceeded")
		return nil, false
	}
	return body, true
}

func (s *Server) writeProblem(w http.ResponseWriter, status int, probType, detail string) {
	s.writeJSONStatus(w, status, map[string]any{
		"type":   probType,
		"status": status,
		"detail": detail,
	})
}

func (s *Server) executeCalls(c caller, req Request, maxGet int) Response {
	created := make(map[string]string, len(req.CreatedIDs))
	for k, v := range req.CreatedIDs {
		created[k] = v
	}
	ctx := &methodCtx{srv: s, caller: c, created: created, jcfg: maxGet}
	var responses [][]any
	for i := range req.MethodCalls {
		inv, ok := decodeInvocation(req.MethodCalls[i])
		if !ok {
			responses = append(responses, []any{"error", map[string]any{"type": "invalidArguments"}, ""})
			continue
		}
		responses = append(responses, ctx.runOne(inv, responses))
	}
	return Response{
		MethodResponses: responses,
		CreatedIDs:      created,
		SessionState:    s.sessionStateFor(c),
	}
}

func decodeInvocation(raw json.RawMessage) (Invocation, bool) {
	var tuple []json.RawMessage
	if err := json.Unmarshal(raw, &tuple); err != nil || len(tuple) != 3 {
		return Invocation{}, false
	}
	var name, callID string
	var args map[string]any
	if err := json.Unmarshal(tuple[0], &name); err != nil || json.Unmarshal(tuple[2], &callID) != nil {
		return Invocation{}, false
	}
	if err := json.Unmarshal(tuple[1], &args); err != nil {
		return Invocation{}, false
	}
	if args == nil {
		args = map[string]any{}
	}
	return Invocation{Name: name, Args: args, CallID: callID}, true
}

func (ctx *methodCtx) runOne(inv Invocation, prev [][]any) []any {
	args, serr := resolveInvocationArgs(inv.Args, prev, ctx.created)
	if serr != nil {
		return []any{"error", serr, inv.CallID}
	}
	fn := lookupMethod(inv.Name)
	if fn == nil {
		return []any{"error", map[string]any{"type": "unknownMethod"}, inv.CallID}
	}
	outName, outArgs, merr := fn(ctx, args)
	if merr != nil {
		return []any{"error", merr, inv.CallID}
	}
	if outName == "" {
		outName = inv.Name
	}
	return []any{outName, outArgs, inv.CallID}
}

func lookupMethod(name string) methodHandler {
	handlers := map[string]methodHandler{
		"Core/echo":                       handleCoreEcho,
		"Blob/copy":                       handleBlobCopy,
		"PushSubscription/get":            handlePushSubscriptionGet,
		"PushSubscription/set":            handlePushSubscriptionSet,
		"Mailbox/get":                     handleMailboxGet,
		"Mailbox/changes":                 handleMailboxChanges,
		"Mailbox/query":                   handleMailboxQuery,
		"Mailbox/queryChanges":            handleMailboxQueryChanges,
		"Mailbox/set":                     handleMailboxSet,
		"Thread/get":                      handleThreadGet,
		"Thread/changes":                  handleThreadChanges,
		"Email/get":                       handleEmailGet,
		"Email/changes":                   handleEmailChanges,
		"Email/query":                     handleEmailQuery,
		"Email/queryChanges":              handleEmailQueryChanges,
		"Email/set":                       handleEmailSet,
		"Email/copy":                      handleEmailCopy,
		"Email/import":                    handleEmailImport,
		"Email/parse":                     handleEmailParse,
		"SearchSnippet/get":               handleSearchSnippetGet,
		"Identity/get":                    handleIdentityGet,
		"Identity/changes":                handleIdentityChanges,
		"Identity/set":                    handleIdentitySet,
		"EmailSubmission/get":             handleSubmissionGet,
		"EmailSubmission/changes":         handleSubmissionChanges,
		"EmailSubmission/query":           handleSubmissionQuery,
		"EmailSubmission/queryChanges":    handleSubmissionQueryChanges,
		"EmailSubmission/set":             handleSubmissionSet,
		"VacationResponse/get":            handleVacationGet,
		"VacationResponse/set":            handleVacationSet,
		"SieveScript/get":                 handleSieveScriptGet,
		"SieveScript/set":                 handleSieveScriptSet,
		"SieveScript/query":               handleSieveScriptQuery,
		"SieveScript/validate":            handleSieveScriptValidate,
		"Quota/get":                       handleQuotaGet,
		"Quota/changes":                   handleQuotaChanges,
		"Quota/query":                     handleQuotaQuery,
		"Quota/queryChanges":              handleQuotaQueryChanges,
	}
	return handlers[name]
}

func handleCoreEcho(_ *methodCtx, args map[string]any) (string, any, *SetError) {
	return "Core/echo", args, nil
}
