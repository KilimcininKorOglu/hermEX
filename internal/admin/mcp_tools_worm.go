package admin

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/worm"
)

type mcpWORMIDIn struct {
	ID int64 `json:"id"`
}

type mcpWORMRecordsIn struct {
	TargetID   int64  `json:"target_id,omitempty"`
	SourceType string `json:"source_type,omitempty"`
	MessageID  string `json:"message_id,omitempty"`
	Limit      int    `json:"limit,omitempty"`
}

type mcpWORMTargetIn struct {
	Name                 string `json:"name"`
	Kind                 string `json:"kind"`
	Enabled              bool   `json:"enabled,omitempty"`
	S3Endpoint           string `json:"s3_endpoint,omitempty"`
	S3Region             string `json:"s3_region,omitempty"`
	S3Bucket             string `json:"s3_bucket,omitempty"`
	S3Prefix             string `json:"s3_prefix,omitempty"`
	S3AccessKey          string `json:"s3_access_key,omitempty"`
	S3SecretKey          string `json:"s3_secret_key,omitempty"`
	S3PathStyle          bool   `json:"s3_path_style,omitempty"`
	LocalPath            string `json:"local_path,omitempty"`
	AllowInternal        bool   `json:"allow_internal,omitempty"`
	LockMode             string `json:"lock_mode,omitempty"`
	DefaultRetentionDays int    `json:"default_retention_days,omitempty"`
	TSAMode              string `json:"tsa_mode,omitempty"`
	TSAURL               string `json:"tsa_url,omitempty"`
	TSAPolicyOID         string `json:"tsa_policy_oid,omitempty"`
	TSAAuthHeader        string `json:"tsa_auth_header,omitempty"`
	TSACAPEM             string `json:"tsa_ca_pem,omitempty"`
}

type mcpWORMPolicyIn struct {
	Name            string `json:"name"`
	ScopeType       string `json:"scope_type,omitempty"`
	ScopeID         int64  `json:"scope_id,omitempty"`
	TargetID        int64  `json:"target_id"`
	Enabled         bool   `json:"enabled,omitempty"`
	SourceType      string `json:"source_type,omitempty"`
	JournalScope    string `json:"journal_scope,omitempty"`
	RecipientFilter string `json:"recipient_filter,omitempty"`
	LockMode        string `json:"lock_mode,omitempty"`
	RetentionDays   int    `json:"retention_days,omitempty"`
	AutoLegalHold   bool   `json:"auto_legal_hold,omitempty"`
}

type mcpWORMSealIn struct {
	TargetID   int64    `json:"target_id"`
	PolicyID   int64    `json:"policy_id,omitempty"`
	SourceType string   `json:"source_type,omitempty"`
	ScopeType  string   `json:"scope_type,omitempty"`
	ScopeID    int64    `json:"scope_id,omitempty"`
	Sender     string   `json:"sender,omitempty"`
	Recipients []string `json:"recipients,omitempty"`
	Subject    string   `json:"subject,omitempty"`
	MessageID  string   `json:"message_id,omitempty"`
	RawEML     string   `json:"raw_eml"`
	LegalHold  bool     `json:"legal_hold,omitempty"`
}

type mcpWORMExtendIn struct {
	ID          int64 `json:"id"`
	RetainUntil int64 `json:"retain_until"`
}

type mcpWORMHoldIn struct {
	ID        int64 `json:"id"`
	LegalHold bool  `json:"legal_hold"`
}

func (s *Server) registerWORMMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerWORMReadMCPTools(srv, sess)
	s.registerWORMWriteMCPTools(srv, sess)
}

func (s *Server) registerWORMReadMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierComplianceRead, false, "list_worm_targets",
		"List configured S3 Object Lock and local WORM targets (secrets redacted)",
		func(_ context.Context, _ struct{}) (*mcp.CallToolResult, error) {
			return s.mcpListWORMTargets(sess)
		})
	addMCPTool(srv, sess, tierComplianceRead, false, "show_worm_target",
		"Show one WORM target by ID (secrets redacted)",
		func(_ context.Context, in mcpWORMIDIn) (*mcp.CallToolResult, error) {
			return s.mcpShowWORMTarget(sess, in.ID)
		})
	addMCPTool(srv, sess, tierComplianceRead, false, "list_worm_policies",
		"List WORM archiving policies inside caller scope",
		func(_ context.Context, _ struct{}) (*mcp.CallToolResult, error) {
			return s.mcpListWORMPolicies(sess)
		})
	addMCPTool(srv, sess, tierComplianceRead, false, "list_worm_records",
		"List sealed WORM ledger records inside caller scope",
		func(_ context.Context, in mcpWORMRecordsIn) (*mcp.CallToolResult, error) {
			return s.mcpListWORMRecords(sess, in)
		})
	addMCPTool(srv, sess, tierComplianceRead, false, "show_worm_record",
		"Show one sealed WORM ledger record by ID",
		func(_ context.Context, in mcpWORMIDIn) (*mcp.CallToolResult, error) {
			return s.mcpShowWORMRecord(sess, in.ID)
		})
	addMCPTool(srv, sess, tierComplianceRead, false, "verify_worm_record",
		"Verify remote object SHA-256, Object Lock retention/hold state, and RFC 3161 timestamp for one record",
		func(ctx context.Context, in mcpWORMIDIn) (*mcp.CallToolResult, error) {
			return s.mcpVerifyWORMRecord(ctx, sess, in.ID)
		})
	addMCPTool(srv, sess, tierComplianceRead, false, "verify_worm_chain",
		"Verify the SHA-256 ledger hash chain across all sealed records for one target ID",
		func(_ context.Context, in mcpWORMIDIn) (*mcp.CallToolResult, error) {
			return s.mcpVerifyWORMChain(sess, in.ID)
		})
}

func (s *Server) registerWORMWriteMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "create_worm_target",
		"Create an S3 Object Lock or local read-only WORM storage target",
		func(in mcpWORMTargetIn) (string, string, any, error) {
			return http.MethodPost, "/admin/worm/targets", in, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "delete_worm_target",
		"Delete a WORM target when no active legal hold or COMPLIANCE records exist",
		func(in mcpWORMIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/worm/targets/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "test_worm_target",
		"Test Object Lock configuration and RFC 3161 TSA connectivity for a WORM target",
		func(in mcpWORMIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/worm/targets/%d/test", in.ID), map[string]any{}, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "create_worm_policy",
		"Create a WORM archiving policy for journaling or Online Archive traffic",
		func(in mcpWORMPolicyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/worm/policies", in, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "delete_worm_policy",
		"Delete a WORM archiving policy by ID",
		func(in mcpWORMIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/worm/policies/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "seal_worm_eml",
		"Timestamp and seal raw RFC 5322 .eml content directly into a WORM target",
		func(in mcpWORMSealIn) (string, string, any, error) {
			return http.MethodPost, "/admin/worm/seal", in, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "extend_worm_retention",
		"Extend retain_until forward on both WORM storage and ledger (shortening refused)",
		func(in mcpWORMExtendIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/worm/records/%d/extend-retention", in.ID), map[string]any{"retain_until": in.RetainUntil}, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "set_worm_legal_hold",
		"Enable or disable Object Lock legal hold on a sealed WORM record",
		func(in mcpWORMHoldIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/worm/records/%d/legal-hold", in.ID), map[string]any{"legal_hold": in.LegalHold}, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "flush_worm_queue",
		"Seal pending WORM outbox queue items immediately",
		func(_ struct{}) (string, string, any, error) {
			return http.MethodPost, "/admin/worm/queue/flush", map[string]any{}, nil
		})
}

func (s *Server) mcpListWORMTargets(sess mcpSession) (*mcp.CallToolResult, error) {
	st, ok := s.wormStore()
	if !ok {
		return errResult("worm archive unavailable"), nil
	}
	sc, err := s.callerComplianceScopes(sess.auth.UserID, false)
	if err != nil || !sc.hasAnyRead() {
		return errResult("forbidden: insufficient privileges"), nil
	}
	list, err := st.ListWORMTargets()
	if err != nil {
		return errResult("server error"), nil
	}
	return jsonResult(list)
}

func (s *Server) mcpShowWORMTarget(sess mcpSession, id int64) (*mcp.CallToolResult, error) {
	if id <= 0 {
		return errResult("invalid id"), nil
	}
	st, ok := s.wormStore()
	if !ok {
		return errResult("worm archive unavailable"), nil
	}
	sc, err := s.callerComplianceScopes(sess.auth.UserID, false)
	if err != nil || !sc.hasAnyRead() {
		return errResult("forbidden: insufficient privileges"), nil
	}
	tgt, found, err := st.GetWORMTarget(id)
	if err != nil || !found {
		return errResult("target not found"), nil
	}
	return jsonResult(tgt)
}

func (s *Server) mcpListWORMPolicies(sess mcpSession) (*mcp.CallToolResult, error) {
	st, ok := s.wormStore()
	if !ok {
		return errResult("worm archive unavailable"), nil
	}
	sc, err := s.callerComplianceScopes(sess.auth.UserID, false)
	if err != nil || !sc.hasAnyRead() {
		return errResult("forbidden: insufficient privileges"), nil
	}
	all, err := st.ListWORMPolicies()
	if err != nil {
		return errResult("server error"), nil
	}
	return jsonResult(filterWORMPolicies(sc, all))
}

func (s *Server) mcpListWORMRecords(sess mcpSession, in mcpWORMRecordsIn) (*mcp.CallToolResult, error) {
	st, ok := s.wormStore()
	if !ok {
		return errResult("worm archive unavailable"), nil
	}
	sc, err := s.callerComplianceScopes(sess.auth.UserID, false)
	if err != nil || !sc.hasAnyRead() {
		return errResult("forbidden: insufficient privileges"), nil
	}
	all, err := st.ListWORMRecords(directory.WORMRecordFilter{
		TargetID: in.TargetID, SourceType: in.SourceType, MessageID: in.MessageID, Limit: in.Limit,
	})
	if err != nil {
		return errResult("server error"), nil
	}
	return jsonResult(filterWORMRecords(sc, all))
}

func (s *Server) mcpShowWORMRecord(sess mcpSession, id int64) (*mcp.CallToolResult, error) {
	_, rec, errRes := s.mcpLoadWORMRecord(sess, id)
	if errRes != nil {
		return errRes, nil
	}
	return jsonResult(rec)
}

func (s *Server) mcpVerifyWORMRecord(ctx context.Context, sess mcpSession, id int64) (*mcp.CallToolResult, error) {
	st, rec, errRes := s.mcpLoadWORMRecord(sess, id)
	if errRes != nil {
		return errRes, nil
	}
	res, err := worm.VerifyRecord(ctx, st, rec.ID, time.Now().UTC())
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(res)
}

func (s *Server) mcpVerifyWORMChain(sess mcpSession, targetID int64) (*mcp.CallToolResult, error) {
	if targetID <= 0 {
		return errResult("invalid target_id"), nil
	}
	st, ok := s.wormStore()
	if !ok {
		return errResult("worm archive unavailable"), nil
	}
	sc, err := s.callerComplianceScopes(sess.auth.UserID, false)
	if err != nil || !sc.hasAnyRead() {
		return errResult("forbidden: insufficient privileges"), nil
	}
	check, err := st.VerifyWORMHashChain(targetID)
	if err != nil {
		return errResult("server error"), nil
	}
	return jsonResult(check)
}

func (s *Server) mcpLoadWORMRecord(sess mcpSession, id int64) (WORMStore, directory.WORMRecord, *mcp.CallToolResult) {
	if id <= 0 {
		return nil, directory.WORMRecord{}, errResult("invalid id")
	}
	st, ok := s.wormStore()
	if !ok {
		return nil, directory.WORMRecord{}, errResult("worm archive unavailable")
	}
	sc, err := s.callerComplianceScopes(sess.auth.UserID, false)
	if err != nil || !sc.hasAnyRead() {
		return nil, directory.WORMRecord{}, errResult("forbidden: insufficient privileges")
	}
	rec, found, rErr := st.GetWORMRecord(id)
	if rErr != nil || !found {
		return nil, directory.WORMRecord{}, errResult("record not found")
	}
	if !wormRecordAllowed(sc, rec, false) {
		return nil, directory.WORMRecord{}, errResult("forbidden: record outside caller scope")
	}
	return st, rec, nil
}
