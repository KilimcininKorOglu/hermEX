package webmailapi

import (
	"encoding/json"
	"net/http"

	"hermex/internal/directory"
	"hermex/internal/dlp"
	"hermex/internal/mta"
)

type dlpCheckMatchView struct {
	Type          string `json:"type"`
	Source        string `json:"source"`
	MaskedPreview string `json:"masked_preview"`
	Count         int    `json:"count"`
}

type dlpCheckFindingView struct {
	RuleID        int64               `json:"rule_id"`
	RuleName      string              `json:"rule_name"`
	Action        string              `json:"action"`
	PolicyTip     string              `json:"policy_tip,omitempty"`
	AllowOverride bool                `json:"allow_override"`
	Matches       []dlpCheckMatchView `json:"matches"`
	TotalMatches  int                 `json:"total_matches"`
}

type dlpCheckResponse struct {
	Decision      string                `json:"decision"`
	AllowOverride bool                  `json:"allow_override"`
	Findings      []dlpCheckFindingView `json:"findings"`
}

// handleMailDLPCheck runs a side-effect-free DLP pre-scan on a composed message
// so Webmail Compose can display policy warnings or block reasons before send.
func (s *Server) handleMailDLPCheck(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req sendRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	recipients, ok := validRecipients(w, req)
	if !ok {
		return
	}
	representing, sender, ok := s.resolveSender(c.Email, req.From)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "you may not send as this address"})
		return
	}
	raw, err := s.buildOutgoing(representing, sender, req)
	if err != nil {
		writeBuildError(w, err, "could not build the message")
		return
	}
	evalRes, matched, err := mta.CheckDLP(c.Email, recipients, raw)
	if err != nil || !matched {
		writeJSON(w, http.StatusOK, dlpCheckResponse{Findings: []dlpCheckFindingView{}})
		return
	}
	writeJSON(w, http.StatusOK, buildDLPCheckResponse(evalRes))
}

func buildDLPCheckResponse(res dlp.EvalResult) dlpCheckResponse {
	findings := make([]dlpCheckFindingView, 0, len(res.Matched))
	for i := range res.Matched {
		m := res.Matched[i]
		matches := make([]dlpCheckMatchView, 0, len(m.Matches))
		for j := range m.Matches {
			hit := m.Matches[j]
			matches = append(matches, dlpCheckMatchView{
				Type:          hit.Type,
				Source:        hit.Source,
				MaskedPreview: hit.MaskedPreview,
				Count:         hit.Count,
			})
		}
		findings = append(findings, dlpCheckFindingView{
			RuleID:        m.Rule.ID,
			RuleName:      m.Rule.Name,
			Action:        m.Rule.Action,
			PolicyTip:     m.Rule.PolicyTip,
			AllowOverride: m.Rule.Action == directory.DLPActionWarn && m.Rule.AllowOverride,
			Matches:       matches,
			TotalMatches:  m.TotalMatches,
		})
	}
	return dlpCheckResponse{
		Decision:      res.Decision,
		AllowOverride: res.AllowOverride,
		Findings:      findings,
	}
}
