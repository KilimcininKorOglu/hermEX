package webmailapi

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/irm"
	"hermex/internal/objectstore"
	"hermex/internal/sensitivity"
)

type sensitivityLabelJSON struct {
	LabelUUID        string `json:"labelId"`
	Name             string `json:"name"`
	Description      string `json:"description,omitempty"`
	Level            int    `json:"level"`
	Color            string `json:"color"`
	MAPISensitivity  int    `json:"mapiSensitivity"`
	IRMTemplateUUID  string `json:"irmTemplateId,omitempty"`
	AutoEncryptMode  string `json:"autoEncryptMode"`
	WatermarkEnabled bool   `json:"watermarkEnabled"`
	ExternalPolicy   string `json:"externalPolicy"`
	IsBuiltin        bool   `json:"isBuiltin,omitempty"`
}

type sensitivityLabelsResponse struct {
	Enabled            bool                   `json:"enabled"`
	RequireLabel       bool                   `json:"requireLabel"`
	DefaultLabelID     string                 `json:"defaultLabelId,omitempty"`
	AutoEncryptEnabled bool                   `json:"autoEncryptEnabled"`
	Labels             []sensitivityLabelJSON `json:"labels"`
}

type mailSensitivityJSON struct {
	LabelID          string  `json:"labelId"`
	Name             string  `json:"name"`
	Description      string  `json:"description,omitempty"`
	Level            int     `json:"level"`
	Color            string  `json:"color"`
	ExternalPolicy   string  `json:"externalPolicy"`
	AutoEncryptMode  string  `json:"autoEncryptMode"`
	WatermarkEnabled bool    `json:"watermarkEnabled"`
	WatermarkText    string  `json:"watermarkText,omitempty"`
	WatermarkOpacity float64 `json:"watermarkOpacity"`
}

func (s *Server) sensitivityProvider() sensitivity.Provider {
	if s == nil {
		return nil
	}
	if p, ok := s.accounts.(sensitivity.Provider); ok {
		return p
	}
	if p, ok := s.auth.(sensitivity.Provider); ok {
		return p
	}
	return nil
}

func (s *Server) handleSensitivityLabels(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.session(r); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	prov := s.sensitivityProvider()
	if prov == nil {
		writeJSON(w, http.StatusOK, sensitivityLabelsResponse{Labels: []sensitivityLabelJSON{}})
		return
	}
	cfg, _, err := prov.GetSensitivityLabelSettings()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read sensitivity label settings"})
		return
	}
	if !cfg.Enabled {
		writeJSON(w, http.StatusOK, sensitivityLabelsResponse{Enabled: false, Labels: []sensitivityLabelJSON{}})
		return
	}
	list, err := prov.ListEnabledSensitivityLabels()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list sensitivity labels"})
		return
	}
	out := make([]sensitivityLabelJSON, 0, len(list))
	for i := range list {
		l := list[i]
		out = append(out, sensitivityLabelJSON{
			LabelUUID:        l.LabelUUID,
			Name:             l.Name,
			Description:      l.Description,
			Level:            l.Level,
			Color:            l.Color,
			MAPISensitivity:  l.MAPISensitivity,
			IRMTemplateUUID:  l.IRMTemplateUUID,
			AutoEncryptMode:  l.AutoEncryptMode,
			WatermarkEnabled: l.WatermarkEnabled,
			ExternalPolicy:   l.ExternalPolicy,
			IsBuiltin:        l.IsBuiltin,
		})
	}
	writeJSON(w, http.StatusOK, sensitivityLabelsResponse{
		Enabled:            true,
		RequireLabel:       cfg.RequireLabel,
		DefaultLabelID:     cfg.DefaultLabelID,
		AutoEncryptEnabled: cfg.AutoEncryptEnabled,
		Labels:             out,
	})
}

func (s *Server) resolveItemSensitivity(st *objectstore.Store, fid int64, uid uint32, raw []byte, viewer string) (sensitivity.Effective, bool) {
	prov := s.sensitivityProvider()
	if prov == nil {
		return sensitivity.Effective{}, false
	}
	var msgID int64
	if st != nil {
		if info, err := st.MessageByUID(fid, uid); err == nil {
			msgID = info.ID
		}
	}
	meta := sensitivity.ReadItemLabel(st, msgID)
	if meta.LabelUUID == "" && len(raw) > 0 {
		meta = sensitivity.ExtractFromHeaders(raw)
	}
	return sensitivity.ResolveEffective(prov, meta.LabelUUID, viewer, time.Now())
}

func effectiveToJSON(eff sensitivity.Effective) *mailSensitivityJSON {
	return &mailSensitivityJSON{
		LabelID:          eff.LabelUUID,
		Name:             eff.Name,
		Description:      eff.Description,
		Level:            eff.Level,
		Color:            eff.Color,
		ExternalPolicy:   eff.ExternalPolicy,
		AutoEncryptMode:  eff.AutoEncryptMode,
		WatermarkEnabled: eff.WatermarkEnabled,
		WatermarkText:    eff.WatermarkText,
		WatermarkOpacity: eff.WatermarkOpacity,
	}
}

func (s *Server) applyMailSensitivity(d *mailDetailJSON, st *objectstore.Store, fid int64, uid uint32, raw []byte, viewer string) {
	eff, ok := s.resolveItemSensitivity(st, fid, uid, raw, viewer)
	if !ok {
		return
	}
	d.SensitivityLabel = effectiveToJSON(eff)
}

func (s *Server) applyAttachmentSensitivityHeaders(w http.ResponseWriter, st *objectstore.Store, fid int64, uid uint32, raw []byte, viewer string) (sensitivity.Effective, bool) {
	eff, ok := s.resolveItemSensitivity(st, fid, uid, raw, viewer)
	if !ok {
		return sensitivity.Effective{}, false
	}
	w.Header().Set(sensitivity.HeaderLabelID, eff.LabelUUID)
	w.Header().Set(sensitivity.HeaderLabelName, eff.Name)
	w.Header().Set(sensitivity.HeaderLabelLvl, strconv.Itoa(eff.Level))
	return eff, true
}

func (s *Server) enforceWebmailSendSensitivity(w http.ResponseWriter, c sessionClaims, raw []byte, req *sendRequest) ([]byte, bool) {
	prov := s.sensitivityProvider()
	if prov == nil {
		return sensitivity.StripClientHeaders(raw, false), true
	}
	cfg, _, err := prov.GetSensitivityLabelSettings()
	if err != nil || !cfg.Enabled {
		return sensitivity.StripClientHeaders(raw, false), true
	}
	lbl, found, ok := pickSendSensitivityLabel(w, prov, cfg, req)
	if !ok {
		return nil, false
	}
	if !found {
		return finishUnlabeledWebmailSend(w, cfg, raw)
	}
	if req.IRMTemplateID == "" && lbl.IRMTemplateUUID != "" {
		req.IRMTemplateID = lbl.IRMTemplateUUID
	}
	stamped := sensitivity.StampMIMEHeaders(raw, lbl, time.Now())
	return s.applyLinkedIRMDuringSend(stamped, lbl, c.Email), true
}

func pickSendSensitivityLabel(w http.ResponseWriter, prov sensitivity.Provider, cfg directory.SensitivityLabelSettings, req *sendRequest) (directory.SensitivityLabel, bool, bool) {
	candidates := append([]string{strings.TrimSpace(req.SensitivityLabelID)}, req.AttachmentLabels...)
	lbl, found, err := sensitivity.PickHighestLabel(prov, candidates...)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not validate sensitivity label"})
		return directory.SensitivityLabel{}, false, false
	}
	if !found && cfg.DefaultLabelID != "" {
		lbl, found, err = sensitivity.PickHighestLabel(prov, cfg.DefaultLabelID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load default sensitivity label"})
			return directory.SensitivityLabel{}, false, false
		}
	}
	return lbl, found, true
}

func finishUnlabeledWebmailSend(w http.ResponseWriter, cfg directory.SensitivityLabelSettings, raw []byte) ([]byte, bool) {
	if cfg.RequireLabel {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "a sensitivity label is required"})
		return nil, false
	}
	return sensitivity.StripClientHeaders(raw, false), true
}

func (s *Server) applyLinkedIRMDuringSend(raw []byte, lbl directory.SensitivityLabel, owner string) []byte {
	if lbl.IRMTemplateUUID == "" || strings.TrimSpace(irm.ExtractFromHeaders(raw).TemplateUUID) != "" {
		return raw
	}
	prov := s.irmProvider()
	if prov == nil {
		return raw
	}
	_, tpl, err := irm.ResolveEnabledTemplate(prov, lbl.IRMTemplateUUID)
	if err != nil {
		return raw
	}
	return irm.StampMIMEHeaders(raw, tpl, owner, irm.ComputeExpiry(tpl, time.Now()))
}
