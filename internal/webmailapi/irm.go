package webmailapi

import (
	"bytes"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/irm"
	"hermex/internal/objectstore"
)

type mailIRMJSON struct {
	Protected                 bool    `json:"protected"`
	TemplateID                string  `json:"templateId"`
	TemplateName              string  `json:"templateName"`
	TemplateDescription       string  `json:"templateDescription,omitempty"`
	EditAllowed               bool    `json:"editAllowed"`
	ReplyAllowed              bool    `json:"replyAllowed"`
	ReplyAllAllowed           bool    `json:"replyAllAllowed"`
	ForwardAllowed            bool    `json:"forwardAllowed"`
	ModifyRecipientsAllowed   bool    `json:"modifyRecipientsAllowed"`
	ExtractAllowed            bool    `json:"extractAllowed"`
	PrintAllowed              bool    `json:"printAllowed"`
	ExportAllowed             bool    `json:"exportAllowed"`
	ProgrammaticAccessAllowed bool    `json:"programmaticAccessAllowed"`
	IsOwner                   bool    `json:"isOwner"`
	ContentOwner              string  `json:"contentOwner"`
	ContentExpiryDate         string  `json:"contentExpiryDate,omitempty"`
	Expired                   bool    `json:"expired"`
	WatermarkEnabled          bool    `json:"watermarkEnabled"`
	WatermarkText             string  `json:"watermarkText,omitempty"`
	WatermarkOpacity          float64 `json:"watermarkOpacity"`
}

type irmTemplateJSON struct {
	TemplateUUID              string `json:"templateId"`
	Name                      string `json:"name"`
	Description               string `json:"description,omitempty"`
	EditAllowed               bool   `json:"editAllowed"`
	ReplyAllowed              bool   `json:"replyAllowed"`
	ReplyAllAllowed           bool   `json:"replyAllAllowed"`
	ForwardAllowed            bool   `json:"forwardAllowed"`
	ModifyRecipientsAllowed   bool   `json:"modifyRecipientsAllowed"`
	ExtractAllowed            bool   `json:"extractAllowed"`
	PrintAllowed              bool   `json:"printAllowed"`
	ExportAllowed             bool   `json:"exportAllowed"`
	ProgrammaticAccessAllowed bool   `json:"programmaticAccessAllowed"`
	ContentExpiryDays         int    `json:"contentExpiryDays"`
	WatermarkEnabled          bool   `json:"watermarkEnabled"`
	IsBuiltin                 bool   `json:"isBuiltin,omitempty"`
}

type irmTemplatesResponse struct {
	Enabled          bool              `json:"enabled"`
	WatermarkEnabled bool              `json:"watermarkEnabled"`
	Templates        []irmTemplateJSON `json:"templates"`
}

func (s *Server) irmProvider() irm.Provider {
	if s == nil {
		return nil
	}
	if p, ok := s.accounts.(irm.Provider); ok {
		return p
	}
	if p, ok := s.auth.(irm.Provider); ok {
		return p
	}
	return nil
}

func (s *Server) handleIRMTemplates(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.session(r); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	prov := s.irmProvider()
	if prov == nil {
		writeJSON(w, http.StatusOK, irmTemplatesResponse{Templates: []irmTemplateJSON{}})
		return
	}
	cfg, found, err := prov.GetIRMSettings()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read IRM settings"})
		return
	}
	if !found || !cfg.Enabled {
		writeJSON(w, http.StatusOK, irmTemplatesResponse{Enabled: false, Templates: []irmTemplateJSON{}})
		return
	}
	list, err := prov.ListEnabledIRMTemplates()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list IRM templates"})
		return
	}
	out := make([]irmTemplateJSON, 0, len(list))
	for i := range list {
		t := list[i]
		out = append(out, irmTemplateJSON{
			TemplateUUID:              t.TemplateUUID,
			Name:                      t.Name,
			Description:               t.Description,
			EditAllowed:               t.EditAllowed,
			ReplyAllowed:              t.ReplyAllowed,
			ReplyAllAllowed:           t.ReplyAllAllowed,
			ForwardAllowed:            t.ForwardAllowed,
			ModifyRecipientsAllowed:   t.ModifyRecipientsAllowed,
			ExtractAllowed:            t.ExtractAllowed,
			PrintAllowed:              t.PrintAllowed,
			ExportAllowed:             t.ExportAllowed,
			ProgrammaticAccessAllowed: t.ProgrammaticAccessAllowed,
			ContentExpiryDays:         t.ContentExpiryDays,
			WatermarkEnabled:          t.WatermarkEnabled,
			IsBuiltin:                 t.IsBuiltin,
		})
	}
	writeJSON(w, http.StatusOK, irmTemplatesResponse{
		Enabled:          true,
		WatermarkEnabled: cfg.WatermarkEnabled,
		Templates:        out,
	})
}

func licenseToJSON(lic irm.License) *mailIRMJSON {
	if !lic.Protected {
		return nil
	}
	return &mailIRMJSON{
		Protected:                 true,
		TemplateID:                lic.TemplateID,
		TemplateName:              lic.TemplateName,
		TemplateDescription:       lic.TemplateDescription,
		EditAllowed:               lic.EditAllowed,
		ReplyAllowed:              lic.ReplyAllowed,
		ReplyAllAllowed:           lic.ReplyAllAllowed,
		ForwardAllowed:            lic.ForwardAllowed,
		ModifyRecipientsAllowed:   lic.ModifyRecipientsAllowed,
		ExtractAllowed:            lic.ExtractAllowed,
		PrintAllowed:              lic.PrintAllowed,
		ExportAllowed:             lic.ExportAllowed,
		ProgrammaticAccessAllowed: lic.ProgrammaticAccessAllowed,
		IsOwner:                   lic.IsOwner,
		ContentOwner:              lic.ContentOwner,
		ContentExpiryDate:         lic.ContentExpiryDate,
		Expired:                   lic.Expired,
		WatermarkEnabled:          lic.WatermarkEnabled,
		WatermarkText:             lic.WatermarkText,
		WatermarkOpacity:          lic.WatermarkOpacity,
	}
}

func (s *Server) applyMailIRM(d *mailDetailJSON, st *objectstore.Store, fid int64, uid uint32, raw []byte, viewer string) {
	prov := s.irmProvider()
	if prov == nil {
		return
	}
	var msgID int64
	if info, err := st.MessageByUID(fid, uid); err == nil {
		msgID = info.ID
	}
	lic, ok := irm.ResolveMessageLicense(prov, st, msgID, raw, viewer, time.Now())
	if !ok {
		return
	}
	d.IRM = licenseToJSON(lic)
	if lic.Expired && !lic.IsOwner {
		d.Body = ""
		d.BodyType = "text"
		d.Preview = ""
		d.Attachments = nil
		d.HasAttachments = false
	}
}

func (s *Server) checkMessageIRMForHTTP(w http.ResponseWriter, r *http.Request, st *objectstore.Store, fid int64, uid uint32, raw []byte, action irm.Action) bool {
	prov := s.irmProvider()
	if prov == nil {
		return true
	}
	viewer := ""
	if c, ok := s.session(r); ok {
		viewer = c.Email
	}
	var msgID int64
	if info, err := st.MessageByUID(fid, uid); err == nil {
		msgID = info.ID
	}
	lic, ok := irm.ResolveMessageLicense(prov, st, msgID, raw, viewer, time.Now())
	if !ok {
		return true
	}
	if err := irm.CheckAction(lic, action); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return false
	}
	return true
}

func (s *Server) enforceWebmailSendIRM(w http.ResponseWriter, c sessionClaims, recipients []string, raw []byte, req sendRequest) ([]byte, bool) {
	inheritedTpl := ""
	if req.SourceMessageID != "" {
		var ok bool
		inheritedTpl, ok = s.checkWebmailSourceIRM(w, c, recipients, req.SourceMessageID, req.ResponseAction)
		if !ok {
			return nil, false
		}
	}
	tplID := strings.TrimSpace(req.IRMTemplateID)
	if tplID == "" {
		tplID = inheritedTpl
	}
	if tplID == "" {
		return irm.StripClientIRMHeaders(raw), true
	}
	prov := s.irmProvider()
	if prov == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": irm.ErrIRMDisabled.Error()})
		return nil, false
	}
	_, tpl, err := irm.ResolveEnabledTemplate(prov, tplID)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, irm.ErrIRMDisabled) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return nil, false
	}
	exp := irm.ComputeExpiry(tpl, time.Now())
	return irm.StampMIMEHeaders(raw, tpl, c.Email, exp), true
}

func (s *Server) checkWebmailSourceIRM(w http.ResponseWriter, c sessionClaims, newRcpts []string, srcID, action string) (string, bool) {
	raw, lic, hasIRM := s.loadSourceMessageIRM(c, srcID)
	if !hasIRM {
		return "", true
	}
	isForward := strings.EqualFold(strings.TrimSpace(action), "forward")
	origSender, origRcpts := parseHeaderSenderAndRcpts(raw)
	if err := irm.CheckResponseRecipients(lic, isForward, origSender, origRcpts, newRcpts); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return "", false
	}
	if !lic.ExportAllowed && !lic.IsOwner {
		return lic.TemplateID, true
	}
	return "", true
}

func (s *Server) loadSourceMessageIRM(c sessionClaims, srcID string) ([]byte, irm.License, bool) {
	prov := s.irmProvider()
	if prov == nil {
		return nil, irm.License{}, false
	}
	folder, uid, ok := parseMessageID(srcID)
	if !ok {
		return nil, irm.License{}, false
	}
	st, err := objectstore.OpenExisting(c.Mailbox)
	if err != nil {
		return nil, irm.License{}, false
	}
	defer closeStore(st)
	fid, ok := resolveFolder(st, folder)
	if !ok {
		return nil, irm.License{}, false
	}
	raw, err := st.GetMessageRaw(fid, uid)
	if err != nil {
		return nil, irm.License{}, false
	}
	var msgID int64
	if info, ierr := st.MessageByUID(fid, uid); ierr == nil {
		msgID = info.ID
	}
	lic, hasIRM := irm.ResolveMessageLicense(prov, st, msgID, raw, c.Email, time.Now())
	return raw, lic, hasIRM
}

func parseHeaderSenderAndRcpts(raw []byte) (string, []string) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", nil
	}
	sender := ""
	if from, ferr := msg.Header.AddressList("From"); ferr == nil && len(from) > 0 {
		sender = from[0].Address
	}
	var rcpts []string
	for _, hdr := range []string{"To", "Cc"} {
		if list, lerr := msg.Header.AddressList(hdr); lerr == nil {
			for i := range list {
				rcpts = append(rcpts, list[i].Address)
			}
		}
	}
	return sender, rcpts
}
