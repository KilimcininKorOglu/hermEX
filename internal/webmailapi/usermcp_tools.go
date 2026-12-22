package webmailapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/buildinfo"
	"hermex/internal/directory"
	"hermex/internal/serve"
)

func (s *Server) handleUserMCP() http.Handler {
	streamable := mcp.NewStreamableHTTPHandler(s.userMCPServerForRequest, &mcp.StreamableHTTPOptions{
		Stateless:                  true,
		DisableLocalhostProtection: true,
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		store, ok := s.userMCPStore()
		if !ok {
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "personal mcp unavailable"})
			return
		}
		cfg, err := s.userMCPSettings(store)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "personal mcp settings unavailable"})
			return
		}
		if !cfg.Enabled {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "personal mcp is disabled by administrator"})
			return
		}
		sess, status, errMsg := s.authenticateUserMCP(r, store, cfg)
		if status == http.StatusUnauthorized {
			s.writeUserMCPUnauthorized(w, errMsg)
			return
		}
		if status != http.StatusOK {
			writeJSON(w, status, map[string]string{"error": errMsg})
			return
		}
		if s.Bridge != nil && s.Bridge.ForwardUserHTTP(w, r, sess.email) {
			return
		}
		serve.SetUser(r, sess.email)
		ctx := context.WithValue(r.Context(), userMCPSessionKey{}, sess)
		streamable.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) userMCPServerForRequest(r *http.Request) *mcp.Server {
	sess, ok := r.Context().Value(userMCPSessionKey{}).(userMCPSession)
	if !ok {
		return nil
	}
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "hermex-user-mcp",
		Version: buildinfo.Display(),
	}, nil)
	s.registerUserMCPMailTools(srv, sess)
	s.registerUserMCPCalendarTools(srv, sess)
	s.registerUserMCPContactsTools(srv, sess)
	s.registerUserMCPTasksTools(srv, sess)
	s.registerUserMCPSharedTools(srv, sess)
	s.registerUserMCPPublicFolderTools(srv, sess)
	return srv
}

func umcpText(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

func umcpErr(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}

func (s *Server) callInternalAPI(ctx context.Context, sess userMCPSession, method, path string, body any) (int, []byte, error) {
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	if sess.remoteIP != "" {
		req.RemoteAddr = sess.remoteIP
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c := sessionClaims{
		Email:   sess.email,
		Mailbox: sess.mailbox,
		Jti:     sess.correlationID,
		Exp:     time.Now().Add(5 * time.Minute).Unix(),
	}
	req = req.WithContext(context.WithValue(ctx, userMCPInternalKey{}, c))
	rec := httptest.NewRecorder()
	s.apiMux.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes(), nil
}

func addUMCPTool[In any](
	s *Server,
	srv *mcp.Server,
	sess userMCPSession,
	reqScope string,
	name, desc string,
	fn func(context.Context, In) (*mcp.CallToolResult, string, string, map[string]any),
) {
	if !s.hasUserMCPScope(sess.scopes, reqScope) {
		return
	}
	mcp.AddTool(srv, &mcp.Tool{Name: name, Description: desc}, func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		res, targetType, target, details := fn(ctx, in)
		outcome := directory.AuditOutcomeSuccess
		if res != nil && res.IsError {
			outcome = directory.AuditOutcomeFailure
		}
		if details == nil {
			details = map[string]any{}
		}
		details["tool"] = name
		s.recordUserMCPAudit(sess, "user_mcp."+name, outcome, targetType, target, details)
		return res, nil, nil
	})
}

func (s *Server) checkOwnerAccess(sess userMCPSession, owner string) string {
	owner = strings.TrimSpace(owner)
	if owner == "" || strings.EqualFold(owner, sess.email) {
		return ""
	}
	if !sess.cfg.AllowShared {
		return "shared mailbox access is disabled by administrator policy"
	}
	if !s.hasUserMCPScope(sess.scopes, directory.UserMCPScopeShared) {
		return "missing required scope mcp:shared"
	}
	return ""
}

func withOwnerQuery(path, owner string) string {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return path
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + "owner=" + url.QueryEscape(owner)
}

func (s *Server) execUMCPJSON(ctx context.Context, sess userMCPSession, method, path string, body any) (*mcp.CallToolResult, int) {
	code, raw, err := s.callInternalAPI(ctx, sess, method, path, body)
	if err != nil {
		return umcpErr("internal dispatch failed"), http.StatusInternalServerError
	}
	if code >= 400 {
		return umcpErr(fmt.Sprintf("HTTP %d: %s", code, strings.TrimSpace(string(raw)))), code
	}
	return umcpText(string(raw)), code
}

func truncateBodyJSON(raw []byte, maxBytes int) ([]byte, bool) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return raw, false
	}
	body, ok := obj["body"].(string)
	if !ok || len(body) <= maxBytes {
		return raw, false
	}
	obj["body"] = body[:maxBytes]
	obj["body_truncated"] = true
	out, err := json.Marshal(obj)
	if err != nil {
		return raw, false
	}
	return out, true
}

func bodyTooLarge(body string, maxBytes int) bool {
	return len(body) > maxBytes
}

type umcpEmptyIn struct{}

type umcpOwnerIn struct {
	Owner string `json:"owner,omitempty"`
}

type umcpListMailIn struct {
	Folder   string `json:"folder"`
	Page     int    `json:"page,omitempty"`
	PageSize int    `json:"page_size,omitempty"`
	Filter   string `json:"filter,omitempty"`
	Owner    string `json:"owner,omitempty"`
}

type umcpSearchMailIn struct {
	Query string `json:"query"`
	Owner string `json:"owner,omitempty"`
}

type umcpGetMailIn struct {
	ID    string `json:"id"`
	Owner string `json:"owner,omitempty"`
}

type umcpDraftMailIn struct {
	ID      string   `json:"id,omitempty"`
	To      []string `json:"to"`
	Cc      []string `json:"cc,omitempty"`
	Bcc     []string `json:"bcc,omitempty"`
	Subject string   `json:"subject"`
	Body    string   `json:"body"`
}

type umcpSendMailIn struct {
	To      []string `json:"to"`
	Cc      []string `json:"cc,omitempty"`
	Bcc     []string `json:"bcc,omitempty"`
	Subject string   `json:"subject"`
	Body    string   `json:"body"`
	IsHTML  bool     `json:"is_html,omitempty"`
	From    string   `json:"from,omitempty"`
	DraftID string   `json:"draft_id,omitempty"`
}

type umcpMoveMailIn struct {
	ID    string `json:"id"`
	To    string `json:"to"`
	Owner string `json:"owner,omitempty"`
}

type umcpFlagMailIn struct {
	ID    string `json:"id"`
	Flag  string `json:"flag"`
	Value bool   `json:"value"`
	Owner string `json:"owner,omitempty"`
}

type umcpMarkReadIn struct {
	ID    string `json:"id"`
	Read  bool   `json:"read"`
	Owner string `json:"owner,omitempty"`
}

func (s *Server) registerUserMCPMailTools(srv *mcp.Server, sess userMCPSession) {
	s.registerUserMCPMailReadTools(srv, sess)
	s.registerUserMCPMailComposeTools(srv, sess)
	s.registerUserMCPMailOrganizeTools(srv, sess)
}

func (s *Server) registerUserMCPMailReadTools(srv *mcp.Server, sess userMCPSession) {
	addUMCPTool(s, srv, sess, directory.UserMCPScopeMailRead, "list_folders", "List built-in and custom mail folders",
		func(ctx context.Context, _ umcpEmptyIn) (*mcp.CallToolResult, string, string, map[string]any) {
			return s.umcpListFolders(ctx, sess)
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeMailRead, "list_mail", "List messages in a folder (supports authorized shared mailbox owner)",
		func(ctx context.Context, in umcpListMailIn) (*mcp.CallToolResult, string, string, map[string]any) {
			return s.umcpListMail(ctx, sess, in)
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeMailRead, "search_mail", "Search mail using KQL queries",
		func(ctx context.Context, in umcpSearchMailIn) (*mcp.CallToolResult, string, string, map[string]any) {
			return s.umcpSearchMail(ctx, sess, in)
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeMailRead, "get_mail", "Fetch one message body truncated at max_body_bytes",
		func(ctx context.Context, in umcpGetMailIn) (*mcp.CallToolResult, string, string, map[string]any) {
			return s.umcpGetMail(ctx, sess, in)
		})
}

func (s *Server) umcpListFolders(ctx context.Context, sess userMCPSession) (*mcp.CallToolResult, string, string, map[string]any) {
	code, raw, err := s.callInternalAPI(ctx, sess, http.MethodGet, "/api/v1/mailboxes", nil)
	if err != nil || code >= 400 {
		return umcpErr("could not list folders"), "mailbox", sess.email, map[string]any{"status": code}
	}
	var data map[string]any
	if uErr := json.Unmarshal(raw, &data); uErr != nil {
		return umcpErr("invalid folder payload"), "mailbox", sess.email, map[string]any{"status": code}
	}
	data["builtin"] = []string{"inbox", "sent", "drafts", "trash", "spam", "archive", "snoozed"}
	out, mErr := json.Marshal(data)
	if mErr != nil {
		return umcpErr("could not encode folders"), "mailbox", sess.email, map[string]any{"status": http.StatusInternalServerError}
	}
	return umcpText(string(out)), "mailbox", sess.email, map[string]any{"status": code}
}

func (s *Server) umcpListMail(ctx context.Context, sess userMCPSession, in umcpListMailIn) (*mcp.CallToolResult, string, string, map[string]any) {
	if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
		return umcpErr(msg), "mailbox", in.Owner, map[string]any{"denied": true}
	}
	folder := strings.TrimSpace(in.Folder)
	if folder == "" {
		folder = "inbox"
	}
	q := url.Values{}
	if in.PageSize > 0 {
		q.Set("pageSize", strconv.Itoa(min(in.PageSize, 100)))
		q.Set("page", strconv.Itoa(max(in.Page, 0)))
	}
	if in.Filter != "" {
		q.Set("filter", in.Filter)
	}
	path := "/api/v1/mail/" + url.PathEscape(folder)
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	res, code := s.execUMCPJSON(ctx, sess, http.MethodGet, withOwnerQuery(path, in.Owner), nil)
	return res, "folder", folder, map[string]any{"owner": in.Owner, "status": code}
}

func (s *Server) umcpSearchMail(ctx context.Context, sess userMCPSession, in umcpSearchMailIn) (*mcp.CallToolResult, string, string, map[string]any) {
	if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
		return umcpErr(msg), "mailbox", in.Owner, map[string]any{"denied": true}
	}
	path := withOwnerQuery("/api/v1/search?q="+url.QueryEscape(in.Query), in.Owner)
	res, code := s.execUMCPJSON(ctx, sess, http.MethodGet, path, nil)
	return res, "mailbox", sess.email, map[string]any{"owner": in.Owner, "status": code}
}

func (s *Server) umcpGetMail(ctx context.Context, sess userMCPSession, in umcpGetMailIn) (*mcp.CallToolResult, string, string, map[string]any) {
	if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
		return umcpErr(msg), "message", in.ID, map[string]any{"denied": true}
	}
	path := withOwnerQuery("/api/v1/mail/message?id="+url.QueryEscape(in.ID), in.Owner)
	code, raw, err := s.callInternalAPI(ctx, sess, http.MethodGet, path, nil)
	if err != nil || code >= 400 {
		return umcpErr(fmt.Sprintf("HTTP %d: could not read message", code)), "message", in.ID, map[string]any{"owner": in.Owner, "status": code}
	}
	trimmed, truncated := truncateBodyJSON(raw, sess.cfg.MaxBodyBytes)
	return umcpText(string(trimmed)), "message", in.ID, map[string]any{"owner": in.Owner, "status": code, "body_truncated": truncated}
}

func (s *Server) registerUserMCPMailComposeTools(srv *mcp.Server, sess userMCPSession) {
	addUMCPTool(s, srv, sess, directory.UserMCPScopeMailDraft, "draft_mail", "Save a new or updated email draft",
		func(ctx context.Context, in umcpDraftMailIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if bodyTooLarge(in.Body, sess.cfg.MaxBodyBytes) {
				return umcpErr("body exceeds max_body_bytes limit"), "draft", in.ID, map[string]any{"rejected": "body_too_large"}
			}
			res, code := s.execUMCPJSON(ctx, sess, http.MethodPost, "/api/v1/mail/draft", in)
			return res, "draft", in.ID, map[string]any{"status": code, "recipient_count": len(in.To) + len(in.Cc) + len(in.Bcc)}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeMailDraft, "reply_draft", "Save a reply draft referencing an existing subject/recipients",
		func(ctx context.Context, in umcpDraftMailIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if bodyTooLarge(in.Body, sess.cfg.MaxBodyBytes) {
				return umcpErr("body exceeds max_body_bytes limit"), "draft", in.ID, map[string]any{"rejected": "body_too_large"}
			}
			if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(in.Subject)), "re:") {
				in.Subject = "Re: " + strings.TrimSpace(in.Subject)
			}
			res, code := s.execUMCPJSON(ctx, sess, http.MethodPost, "/api/v1/mail/draft", in)
			return res, "draft", in.ID, map[string]any{"status": code, "recipient_count": len(in.To) + len(in.Cc) + len(in.Bcc)}
		})
	if sess.cfg.AllowSend {
		addUMCPTool(s, srv, sess, directory.UserMCPScopeMailSend, "send_mail", "Send an email through outbound AV/DLP/DKIM and rate limits",
			func(ctx context.Context, in umcpSendMailIn) (*mcp.CallToolResult, string, string, map[string]any) {
				if !sess.cfg.AllowSend {
					return umcpErr("sending mail via personal MCP is disabled by administrator"), "mail", sess.email, map[string]any{"denied": true}
				}
				if bodyTooLarge(in.Body, sess.cfg.MaxBodyBytes) {
					return umcpErr("body exceeds max_body_bytes limit"), "mail", sess.email, map[string]any{"rejected": "body_too_large"}
				}
				payload := map[string]any{
					"to": in.To, "cc": in.Cc, "bcc": in.Bcc, "subject": in.Subject,
					"body": in.Body, "is_html": in.IsHTML, "from": in.From, "draftId": in.DraftID,
				}
				res, code := s.execUMCPJSON(ctx, sess, http.MethodPost, "/api/v1/mail/send", payload)
				return res, "mail", sess.email, map[string]any{"status": code, "recipient_count": len(in.To) + len(in.Cc) + len(in.Bcc)}
			})
	}
}

func (s *Server) registerUserMCPMailOrganizeTools(srv *mcp.Server, sess userMCPSession) {
	addUMCPTool(s, srv, sess, directory.UserMCPScopeMailOrganize, "move_mail", "Move a message to another folder",
		func(ctx context.Context, in umcpMoveMailIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "message", in.ID, map[string]any{"denied": true}
			}
			res, code := s.execUMCPJSON(ctx, sess, http.MethodPost, withOwnerQuery("/api/v1/mail/move", in.Owner), map[string]string{"id": in.ID, "to": in.To})
			return res, "message", in.ID, map[string]any{"to": in.To, "owner": in.Owner, "status": code}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeMailOrganize, "flag_mail", "Star or unstar a message",
		func(ctx context.Context, in umcpFlagMailIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "message", in.ID, map[string]any{"denied": true}
			}
			flag := `\Flagged`
			if strings.EqualFold(in.Flag, `\Seen`) || strings.EqualFold(in.Flag, "seen") {
				flag = `\Seen`
			}
			res, code := s.execUMCPJSON(ctx, sess, http.MethodPost, withOwnerQuery("/api/v1/mail/flag", in.Owner), map[string]any{"id": in.ID, "flag": flag, "value": in.Value})
			return res, "message", in.ID, map[string]any{"flag": flag, "value": in.Value, "owner": in.Owner, "status": code}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeMailOrganize, "mark_mail_read", "Mark a message read or unread",
		func(ctx context.Context, in umcpMarkReadIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "message", in.ID, map[string]any{"denied": true}
			}
			res, code := s.execUMCPJSON(ctx, sess, http.MethodPost, withOwnerQuery("/api/v1/mail/flag", in.Owner), map[string]any{"id": in.ID, "flag": `\Seen`, "value": in.Read})
			return res, "message", in.ID, map[string]any{"read": in.Read, "owner": in.Owner, "status": code}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeMailOrganize, "delete_mail", "Soft-delete a message (moves to Trash or Recoverable Items; never permanently purges)",
		func(ctx context.Context, in umcpGetMailIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "message", in.ID, map[string]any{"denied": true}
			}
			path := withOwnerQuery("/api/v1/mail/delete?id="+url.QueryEscape(in.ID), in.Owner)
			res, code := s.execUMCPJSON(ctx, sess, http.MethodDelete, path, nil)
			return res, "message", in.ID, map[string]any{"owner": in.Owner, "status": code, "soft_delete": true}
		})
}

type umcpListEventsIn struct {
	Start string `json:"start,omitempty"`
	End   string `json:"end,omitempty"`
	Owner string `json:"owner,omitempty"`
}

type umcpEventWriteIn struct {
	UID               string   `json:"uid,omitempty"`
	CalendarID        string   `json:"calendar_id,omitempty"`
	Summary           string   `json:"summary"`
	Description       string   `json:"description,omitempty"`
	Location          string   `json:"location,omitempty"`
	Start             string   `json:"start"`
	End               string   `json:"end,omitempty"`
	AllDay            bool     `json:"all_day,omitempty"`
	Attendees         []string `json:"attendees,omitempty"`
	ExpectedETag      string   `json:"expected_etag,omitempty"`
	ExpectedChangeKey string   `json:"expected_change_key,omitempty"`
	Owner             string   `json:"owner,omitempty"`
}

type umcpDeleteByIDIn struct {
	ID    string `json:"id"`
	Owner string `json:"owner,omitempty"`
}

func (s *Server) registerUserMCPCalendarTools(srv *mcp.Server, sess userMCPSession) {
	addUMCPTool(s, srv, sess, directory.UserMCPScopeCalendarRead, "list_calendars", "List calendars in the mailbox",
		func(ctx context.Context, in umcpOwnerIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "calendar", in.Owner, map[string]any{"denied": true}
			}
			res, code := s.execUMCPJSON(ctx, sess, http.MethodGet, withOwnerQuery("/api/v1/calendar/calendars", in.Owner), nil)
			return res, "calendar", in.Owner, map[string]any{"status": code}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeCalendarRead, "list_events", "List calendar events within an optional RFC3339 range",
		func(ctx context.Context, in umcpListEventsIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "calendar", in.Owner, map[string]any{"denied": true}
			}
			q := url.Values{}
			if in.Start != "" {
				q.Set("start", in.Start)
			}
			if in.End != "" {
				q.Set("end", in.End)
			}
			path := "/api/v1/calendar/events"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			res, code := s.execUMCPJSON(ctx, sess, http.MethodGet, withOwnerQuery(path, in.Owner), nil)
			return res, "calendar", in.Owner, map[string]any{"status": code}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeCalendarWrite, "create_event", "Create a calendar event",
		func(ctx context.Context, in umcpEventWriteIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "event", in.Owner, map[string]any{"denied": true}
			}
			payload := eventPayloadFromUMCP(in)
			res, code := s.execUMCPJSON(ctx, sess, http.MethodPost, withOwnerQuery("/api/v1/calendar/events", in.Owner), payload)
			return res, "event", in.Owner, map[string]any{"status": code}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeCalendarWrite, "update_event", "Update a calendar event (supports optimistic lock expected_etag)",
		func(ctx context.Context, in umcpEventWriteIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "event", in.UID, map[string]any{"denied": true}
			}
			payload := eventPayloadFromUMCP(in)
			path := withOwnerQuery("/api/v1/calendar/events/"+url.PathEscape(in.UID), in.Owner)
			res, code := s.execUMCPJSON(ctx, sess, http.MethodPut, path, payload)
			return res, "event", in.UID, map[string]any{"status": code, "owner": in.Owner}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeCalendarWrite, "delete_event", "Soft-delete a calendar event",
		func(ctx context.Context, in umcpDeleteByIDIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "event", in.ID, map[string]any{"denied": true}
			}
			path := withOwnerQuery("/api/v1/calendar/events/"+url.PathEscape(in.ID), in.Owner)
			res, code := s.execUMCPJSON(ctx, sess, http.MethodDelete, path, nil)
			return res, "event", in.ID, map[string]any{"status": code, "owner": in.Owner, "soft_delete": true}
		})
}

func eventPayloadFromUMCP(in umcpEventWriteIn) map[string]any {
	return map[string]any{
		"uid": in.UID, "calendarId": in.CalendarID, "summary": in.Summary,
		"description": in.Description, "location": in.Location, "start": in.Start,
		"end": in.End, "allDay": in.AllDay, "attendees": in.Attendees,
		"expectedEtag": in.ExpectedETag, "expectedChangeKey": in.ExpectedChangeKey,
	}
}

type umcpContactWriteIn struct {
	ID                string `json:"id,omitempty"`
	Name              string `json:"name"`
	Email             string `json:"email"`
	Phone             string `json:"phone,omitempty"`
	Company           string `json:"company,omitempty"`
	JobTitle          string `json:"job_title,omitempty"`
	Department        string `json:"department,omitempty"`
	ExpectedETag      string `json:"expected_etag,omitempty"`
	ExpectedChangeKey string `json:"expected_change_key,omitempty"`
	Owner             string `json:"owner,omitempty"`
}

func (s *Server) registerUserMCPContactsTools(srv *mcp.Server, sess userMCPSession) {
	addUMCPTool(s, srv, sess, directory.UserMCPScopeContactsRead, "list_contacts", "List contacts in the mailbox",
		func(ctx context.Context, in umcpOwnerIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "contact", in.Owner, map[string]any{"denied": true}
			}
			res, code := s.execUMCPJSON(ctx, sess, http.MethodGet, withOwnerQuery("/api/v1/contacts", in.Owner), nil)
			return res, "contact", in.Owner, map[string]any{"status": code}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeContactsWrite, "create_contact", "Create a contact",
		func(ctx context.Context, in umcpContactWriteIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "contact", in.Owner, map[string]any{"denied": true}
			}
			payload := map[string]any{
				"name": in.Name, "email": in.Email, "phone": in.Phone,
				"company": in.Company, "jobTitle": in.JobTitle, "department": in.Department,
			}
			res, code := s.execUMCPJSON(ctx, sess, http.MethodPost, withOwnerQuery("/api/v1/contacts", in.Owner), payload)
			return res, "contact", in.Owner, map[string]any{"status": code}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeContactsWrite, "update_contact", "Update a contact (supports optimistic lock expected_etag)",
		func(ctx context.Context, in umcpContactWriteIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "contact", in.ID, map[string]any{"denied": true}
			}
			payload := map[string]any{
				"id": in.ID, "name": in.Name, "email": in.Email, "phone": in.Phone,
				"company": in.Company, "jobTitle": in.JobTitle, "department": in.Department,
				"expectedEtag": in.ExpectedETag, "expectedChangeKey": in.ExpectedChangeKey,
			}
			path := withOwnerQuery("/api/v1/contacts/"+url.PathEscape(in.ID), in.Owner)
			res, code := s.execUMCPJSON(ctx, sess, http.MethodPut, path, payload)
			return res, "contact", in.ID, map[string]any{"status": code, "owner": in.Owner}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeContactsWrite, "delete_contact", "Soft-delete a contact",
		func(ctx context.Context, in umcpDeleteByIDIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "contact", in.ID, map[string]any{"denied": true}
			}
			path := withOwnerQuery("/api/v1/contacts/"+url.PathEscape(in.ID), in.Owner)
			res, code := s.execUMCPJSON(ctx, sess, http.MethodDelete, path, nil)
			return res, "contact", in.ID, map[string]any{"status": code, "owner": in.Owner, "soft_delete": true}
		})
}

type umcpTaskWriteIn struct {
	UID               string `json:"uid,omitempty"`
	Summary           string `json:"summary"`
	Description       string `json:"description,omitempty"`
	Due               string `json:"due,omitempty"`
	Status            int    `json:"status,omitempty"`
	Percent           int    `json:"percent,omitempty"`
	Completed         bool   `json:"completed,omitempty"`
	ExpectedETag      string `json:"expected_etag,omitempty"`
	ExpectedChangeKey string `json:"expected_change_key,omitempty"`
	Owner             string `json:"owner,omitempty"`
}

func (s *Server) registerUserMCPTasksTools(srv *mcp.Server, sess userMCPSession) {
	addUMCPTool(s, srv, sess, directory.UserMCPScopeTasksRead, "list_tasks", "List tasks in the mailbox",
		func(ctx context.Context, in umcpOwnerIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "task", in.Owner, map[string]any{"denied": true}
			}
			res, code := s.execUMCPJSON(ctx, sess, http.MethodGet, withOwnerQuery("/api/v1/tasks", in.Owner), nil)
			return res, "task", in.Owner, map[string]any{"status": code}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeTasksWrite, "create_task", "Create a task",
		func(ctx context.Context, in umcpTaskWriteIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "task", in.Owner, map[string]any{"denied": true}
			}
			payload := map[string]any{
				"summary": in.Summary, "description": in.Description, "due": in.Due,
				"status": in.Status, "percent": in.Percent, "completed": in.Completed,
			}
			res, code := s.execUMCPJSON(ctx, sess, http.MethodPost, withOwnerQuery("/api/v1/tasks", in.Owner), payload)
			return res, "task", in.Owner, map[string]any{"status": code}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeTasksWrite, "update_task", "Update a task (supports optimistic lock expected_etag)",
		func(ctx context.Context, in umcpTaskWriteIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "task", in.UID, map[string]any{"denied": true}
			}
			payload := map[string]any{
				"uid": in.UID, "summary": in.Summary, "description": in.Description, "due": in.Due,
				"status": in.Status, "percent": in.Percent, "completed": in.Completed,
				"expectedEtag": in.ExpectedETag, "expectedChangeKey": in.ExpectedChangeKey,
			}
			path := withOwnerQuery("/api/v1/tasks/"+url.PathEscape(in.UID), in.Owner)
			res, code := s.execUMCPJSON(ctx, sess, http.MethodPut, path, payload)
			return res, "task", in.UID, map[string]any{"status": code, "owner": in.Owner}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopeTasksWrite, "delete_task", "Soft-delete a task",
		func(ctx context.Context, in umcpDeleteByIDIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if msg := s.checkOwnerAccess(sess, in.Owner); msg != "" {
				return umcpErr(msg), "task", in.ID, map[string]any{"denied": true}
			}
			path := withOwnerQuery("/api/v1/tasks/"+url.PathEscape(in.ID), in.Owner)
			res, code := s.execUMCPJSON(ctx, sess, http.MethodDelete, path, nil)
			return res, "task", in.ID, map[string]any{"status": code, "owner": in.Owner, "soft_delete": true}
		})
}

func (s *Server) registerUserMCPSharedTools(srv *mcp.Server, sess userMCPSession) {
	if !sess.cfg.AllowShared {
		return
	}
	addUMCPTool(s, srv, sess, directory.UserMCPScopeShared, "list_shared_mailboxes", "List shared and delegated mailboxes authorized for this user",
		func(ctx context.Context, _ umcpEmptyIn) (*mcp.CallToolResult, string, string, map[string]any) {
			res, code := s.execUMCPJSON(ctx, sess, http.MethodGet, "/api/v1/mailboxes/shared", nil)
			return res, "shared_mailbox", sess.email, map[string]any{"status": code}
		})
}

type umcpPublicFolderIn struct {
	FID int64 `json:"fid"`
}

type umcpPublicMessageIn struct {
	FID int64  `json:"fid"`
	UID uint32 `json:"uid"`
}

type umcpPublicPostWriteIn struct {
	FID               int64  `json:"fid"`
	UID               uint32 `json:"uid,omitempty"`
	Subject           string `json:"subject"`
	Body              string `json:"body"`
	IsHTML            bool   `json:"is_html,omitempty"`
	ReplyToUID        uint32 `json:"reply_to_uid,omitempty"`
	ExpectedETag      string `json:"expected_etag,omitempty"`
	ExpectedChangeKey string `json:"expected_change_key,omitempty"`
}

func (s *Server) registerUserMCPPublicFolderTools(srv *mcp.Server, sess userMCPSession) {
	if !sess.cfg.AllowPublicFolders {
		return
	}
	addUMCPTool(s, srv, sess, directory.UserMCPScopePublicFolders, "list_public_folders", "List authorized domain Public Folders",
		func(ctx context.Context, _ umcpEmptyIn) (*mcp.CallToolResult, string, string, map[string]any) {
			res, code := s.execUMCPJSON(ctx, sess, http.MethodGet, "/api/v1/public-folders", nil)
			return res, "public_folder", sess.email, map[string]any{"status": code}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopePublicFolders, "list_public_messages", "List posts in an authorized Public Folder",
		func(ctx context.Context, in umcpPublicFolderIn) (*mcp.CallToolResult, string, string, map[string]any) {
			path := fmt.Sprintf("/api/v1/public-folders/%d/messages", in.FID)
			res, code := s.execUMCPJSON(ctx, sess, http.MethodGet, path, nil)
			return res, "public_folder", strconv.FormatInt(in.FID, 10), map[string]any{"status": code}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopePublicFolders, "get_public_message", "Read one Public Folder post truncated at max_body_bytes",
		func(ctx context.Context, in umcpPublicMessageIn) (*mcp.CallToolResult, string, string, map[string]any) {
			path := fmt.Sprintf("/api/v1/public-message?fid=%d&uid=%d", in.FID, in.UID)
			code, raw, err := s.callInternalAPI(ctx, sess, http.MethodGet, path, nil)
			if err != nil || code >= 400 {
				return umcpErr(fmt.Sprintf("HTTP %d: could not read public message", code)), "public_message", fmt.Sprintf("%d:%d", in.FID, in.UID), map[string]any{"status": code}
			}
			trimmed, truncated := truncateBodyJSON(raw, sess.cfg.MaxBodyBytes)
			return umcpText(string(trimmed)), "public_message", fmt.Sprintf("%d:%d", in.FID, in.UID), map[string]any{"status": code, "body_truncated": truncated}
		})
	s.registerUserMCPPublicFolderWriteTools(srv, sess)
}

func (s *Server) registerUserMCPPublicFolderWriteTools(srv *mcp.Server, sess userMCPSession) {
	addUMCPTool(s, srv, sess, directory.UserMCPScopePublicFolders, "create_public_post", "Create a post in an authorized Public Folder",
		func(ctx context.Context, in umcpPublicPostWriteIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if bodyTooLarge(in.Body, sess.cfg.MaxBodyBytes) {
				return umcpErr("body exceeds max_body_bytes limit"), "public_folder", strconv.FormatInt(in.FID, 10), map[string]any{"rejected": "body_too_large"}
			}
			path := fmt.Sprintf("/api/v1/public-folders/%d/posts", in.FID)
			payload := map[string]any{"subject": in.Subject, "body": in.Body, "is_html": in.IsHTML, "reply_to_uid": in.ReplyToUID}
			res, code := s.execUMCPJSON(ctx, sess, http.MethodPost, path, payload)
			return res, "public_folder", strconv.FormatInt(in.FID, 10), map[string]any{"status": code}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopePublicFolders, "update_public_post", "Edit an authorized Public Folder post (supports optimistic lock expected_etag)",
		func(ctx context.Context, in umcpPublicPostWriteIn) (*mcp.CallToolResult, string, string, map[string]any) {
			if bodyTooLarge(in.Body, sess.cfg.MaxBodyBytes) {
				return umcpErr("body exceeds max_body_bytes limit"), "public_message", fmt.Sprintf("%d:%d", in.FID, in.UID), map[string]any{"rejected": "body_too_large"}
			}
			path := fmt.Sprintf("/api/v1/public-folders/%d/messages/%d", in.FID, in.UID)
			payload := map[string]any{
				"subject": in.Subject, "body": in.Body, "is_html": in.IsHTML,
				"expectedEtag": in.ExpectedETag, "expectedChangeKey": in.ExpectedChangeKey,
			}
			res, code := s.execUMCPJSON(ctx, sess, http.MethodPut, path, payload)
			return res, "public_message", fmt.Sprintf("%d:%d", in.FID, in.UID), map[string]any{"status": code}
		})
	addUMCPTool(s, srv, sess, directory.UserMCPScopePublicFolders, "delete_public_post", "Soft-delete an authorized Public Folder post",
		func(ctx context.Context, in umcpPublicMessageIn) (*mcp.CallToolResult, string, string, map[string]any) {
			path := fmt.Sprintf("/api/v1/public-folders/%d/messages/%d", in.FID, in.UID)
			res, code := s.execUMCPJSON(ctx, sess, http.MethodDelete, path, nil)
			return res, "public_message", fmt.Sprintf("%d:%d", in.FID, in.UID), map[string]any{"status": code, "soft_delete": true}
		})
}
