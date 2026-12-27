package jmap

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"strings"

	"hermex/internal/directory"
)

type methodCtx struct {
	srv             *Server
	caller          caller
	created         map[string]string
	jcfg            int
	maxObjectsInSet int
	using           map[string]bool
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
	if badCap := findUnknownCapability(req.Using, jcfg, s.maskedEmailsEnabled()); badCap != "" {
		s.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:jmap:error:unknownCapability", "unknown capability: "+badCap)
		return
	}
	resp := s.executeCallsWithConfig(c, req, jcfg)
	s.writeJSONStatus(w, http.StatusOK, resp)
}

func findUnknownCapability(using []string, jcfg directory.JMAPSettings, maskedEnabled bool) string {
	for i := range using {
		switch using[i] {
		case CapCore, CapMail, CapSubmission, CapVacationResponse, CapSieve, CapQuota,
			CapMDN, CapBlob, CapContacts, CapCalendars, CapPrincipals, CapPrincipalsOwner,
			CapTasks, CapTasksParse:
			continue
		case CapWebSocket:
			if !jcfg.WebSocketEnabled {
				return using[i]
			}
		case CapMaskedEmail:
			if !maskedEnabled {
				return using[i]
			}
		default:
			return using[i]
		}
	}
	return ""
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

func (s *Server) executeCallsWithConfig(c caller, req Request, jcfg directory.JMAPSettings) Response {
	created := make(map[string]string, len(req.CreatedIDs))
	maps.Copy(created, req.CreatedIDs)
	usingMap := make(map[string]bool, len(req.Using))
	for i := range req.Using {
		usingMap[req.Using[i]] = true
	}
	ctx := &methodCtx{
		srv:             s,
		caller:          c,
		created:         created,
		jcfg:            jcfg.MaxObjectsInGet,
		maxObjectsInSet: jcfg.MaxObjectsInSet,
		using:           usingMap,
	}
	var responses [][]any
	for i := range req.MethodCalls {
		inv, ok := decodeInvocation(req.MethodCalls[i])
		if !ok {
			responses = append(responses, []any{"error", map[string]any{"type": "invalidArguments"}, ""})
			continue
		}
		responses = append(responses, ctx.runOne(inv, responses))
	}
	s.notifyWatchers()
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
	if reqAcct := asString(args["accountId"]); reqAcct != "" {
		if capErr := checkAccountMethodSupport(ctx.caller, reqAcct, inv.Name); capErr != nil {
			return []any{"error", capErr, inv.CallID}
		}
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

func checkAccountMethodSupport(c caller, reqAcct, methodName string) *SetError {
	if _, ok := storePathForAccount(c, reqAcct); !ok {
		return nil
	}
	if c.archiveAccountID != "" && reqAcct == c.archiveAccountID {
		return archiveSupportsMethod(methodName)
	}
	if sh, ok := c.shared[reqAcct]; ok {
		return sharedSupportsMethod(sh, methodName)
	}
	return nil
}

func archiveSupportsMethod(methodName string) *SetError {
	prefix, _, _ := strings.Cut(methodName, "/")
	switch prefix {
	case "Core", "Mailbox", "Thread", "Email", "SearchSnippet", "Quota", "Blob":
		return nil
	default:
		return &SetError{Type: "accountNotSupportedByMethod", Description: "archive account does not support " + methodName}
	}
}

func sharedSupportsMethod(sh sharedAccount, methodName string) *SetError {
	prefix, _, _ := strings.Cut(methodName, "/")
	switch prefix {
	case "Core", "Blob":
		return nil
	case "Mailbox", "Thread", "Email", "SearchSnippet", "Quota":
		if !sh.hasMail {
			return &SetError{Type: "accountNotSupportedByMethod"}
		}
	case "AddressBook", "ContactCard":
		if !sh.hasContacts {
			return &SetError{Type: "accountNotSupportedByMethod"}
		}
	case "Calendar", "CalendarEvent", "ParticipantIdentity", "CalendarEventNotification":
		if !sh.hasCalendars {
			return &SetError{Type: "accountNotSupportedByMethod"}
		}
	case "TaskList", "Task":
		if !sh.hasTasks {
			return &SetError{Type: "accountNotSupportedByMethod"}
		}
	default:
		return &SetError{Type: "accountNotSupportedByMethod"}
	}
	return nil
}

func lookupMethod(name string) methodHandler {
	handlers := map[string]methodHandler{
		"Core/echo":                              handleCoreEcho,
		"Blob/copy":                              handleBlobCopy,
		"Blob/upload":                            handleBlobUpload,
		"Blob/get":                               handleBlobGet,
		"Blob/lookup":                            handleBlobLookup,
		"PushSubscription/get":                   handlePushSubscriptionGet,
		"PushSubscription/set":                   handlePushSubscriptionSet,
		"Mailbox/get":                            handleMailboxGet,
		"Mailbox/changes":                        handleMailboxChanges,
		"Mailbox/query":                          handleMailboxQuery,
		"Mailbox/queryChanges":                   handleMailboxQueryChanges,
		"Mailbox/set":                            handleMailboxSet,
		"Thread/get":                             handleThreadGet,
		"Thread/changes":                         handleThreadChanges,
		"Email/get":                              handleEmailGet,
		"Email/changes":                          handleEmailChanges,
		"Email/query":                            handleEmailQuery,
		"Email/queryChanges":                     handleEmailQueryChanges,
		"Email/set":                              handleEmailSet,
		"Email/copy":                             handleEmailCopy,
		"Email/import":                           handleEmailImport,
		"Email/parse":                            handleEmailParse,
		"SearchSnippet/get":                      handleSearchSnippetGet,
		"Identity/get":                           handleIdentityGet,
		"Identity/changes":                       handleIdentityChanges,
		"Identity/set":                           handleIdentitySet,
		"EmailSubmission/get":                    handleSubmissionGet,
		"EmailSubmission/changes":                handleSubmissionChanges,
		"EmailSubmission/query":                  handleSubmissionQuery,
		"EmailSubmission/queryChanges":           handleSubmissionQueryChanges,
		"EmailSubmission/set":                    handleSubmissionSet,
		"VacationResponse/get":                   handleVacationGet,
		"VacationResponse/set":                   handleVacationSet,
		"SieveScript/get":                        handleSieveScriptGet,
		"SieveScript/set":                        handleSieveScriptSet,
		"SieveScript/query":                      handleSieveScriptQuery,
		"SieveScript/validate":                   handleSieveScriptValidate,
		"Quota/get":                              handleQuotaGet,
		"Quota/changes":                          handleQuotaChanges,
		"Quota/query":                            handleQuotaQuery,
		"Quota/queryChanges":                     handleQuotaQueryChanges,
		"MDN/send":                               handleMDNSend,
		"MDN/parse":                              handleMDNParse,
		"AddressBook/get":                        handleAddressBookGet,
		"AddressBook/changes":                    handleAddressBookChanges,
		"AddressBook/set":                        handleAddressBookSet,
		"ContactCard/get":                        handleContactCardGet,
		"ContactCard/changes":                    handleContactCardChanges,
		"ContactCard/query":                      handleContactCardQuery,
		"ContactCard/queryChanges":               handleContactCardQueryChanges,
		"ContactCard/set":                        handleContactCardSet,
		"ContactCard/copy":                       handleContactCardCopy,
		"Calendar/get":                           handleCalendarGet,
		"Calendar/changes":                       handleCalendarChanges,
		"Calendar/set":                           handleCalendarSet,
		"CalendarEvent/get":                      handleCalendarEventGet,
		"CalendarEvent/changes":                  handleCalendarEventChanges,
		"CalendarEvent/query":                    handleCalendarEventQuery,
		"CalendarEvent/queryChanges":             handleCalendarEventQueryChanges,
		"CalendarEvent/set":                      handleCalendarEventSet,
		"CalendarEvent/copy":                     handleCalendarEventCopy,
		"CalendarEvent/parse":                    handleCalendarEventParse,
		"ParticipantIdentity/get":                handleParticipantIdentityGet,
		"ParticipantIdentity/changes":            handleParticipantIdentityChanges,
		"ParticipantIdentity/set":                handleParticipantIdentitySet,
		"CalendarEventNotification/get":          handleCalendarNotificationGet,
		"CalendarEventNotification/changes":      handleCalendarNotificationChanges,
		"CalendarEventNotification/query":        handleCalendarNotificationQuery,
		"CalendarEventNotification/queryChanges": handleCalendarNotificationQueryChanges,
		"CalendarEventNotification/set":          handleCalendarNotificationSet,
		"Principal/get":                          handlePrincipalGet,
		"Principal/changes":                      handlePrincipalChanges,
		"Principal/set":                          handlePrincipalSet,
		"Principal/query":                        handlePrincipalQuery,
		"Principal/queryChanges":                 handlePrincipalQueryChanges,
		"ShareNotification/get":                  handleShareNotificationGet,
		"ShareNotification/changes":              handleShareNotificationChanges,
		"ShareNotification/set":                  handleShareNotificationSet,
		"ShareNotification/query":                handleShareNotificationQuery,
		"ShareNotification/queryChanges":         handleShareNotificationQueryChanges,
		"TaskList/get":                           handleTaskListGet,
		"TaskList/changes":                       handleTaskListChanges,
		"TaskList/set":                           handleTaskListSet,
		"Task/get":                               handleTaskGet,
		"Task/changes":                           handleTaskChanges,
		"Task/set":                               handleTaskSet,
		"Task/copy":                              handleTaskCopy,
		"Task/query":                             handleTaskQuery,
		"Task/queryChanges":                      handleTaskQueryChanges,
		"Task/parse":                             handleTaskParse,
		"MaskedEmail/get":                        handleMaskedEmailGet,
		"MaskedEmail/set":                        handleMaskedEmailSet,
	}
	return handlers[name]
}

func handleCoreEcho(_ *methodCtx, args map[string]any) (string, any, *SetError) {
	return "Core/echo", args, nil
}
