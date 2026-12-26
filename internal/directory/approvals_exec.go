package directory

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"
)

// ApprovalSysAdminPayload encodes a queued SystemAdmin grant, role change, or direct JIT grant.
type ApprovalSysAdminPayload struct {
	Kind        string       `json:"kind"`
	UserID      int64        `json:"user_id,omitempty"`
	Username    string       `json:"username,omitempty"`
	Role        string       `json:"role,omitempty"`
	ScopeID     int64        `json:"scope_id,omitempty"`
	RoleID      int64        `json:"role_id,omitempty"`
	Name        string       `json:"name,omitempty"`
	Description string       `json:"description,omitempty"`
	Permissions []Permission `json:"permissions,omitempty"`
	UserIDs     []int64      `json:"user_ids,omitempty"`
	Permission  string       `json:"permission,omitempty"`
	Params      string       `json:"params,omitempty"`
	DurationMin int          `json:"duration_min,omitempty"`
	Reason      string       `json:"reason,omitempty"`
	Actor       string       `json:"actor,omitempty"`
}

// ApprovalDomainDeletePayload encodes a queued domain purge.
type ApprovalDomainDeletePayload struct {
	DomainID    int64 `json:"domain_id"`
	DeleteFiles bool  `json:"delete_files"`
}

// ApprovalArchivePurgePayload encodes a queued online archive purge.
type ApprovalArchivePurgePayload struct {
	Email string `json:"email"`
}

// ApprovalHoldRemovePayload encodes a queued litigation or eDiscovery hold removal/weakening.
type ApprovalHoldRemovePayload struct {
	Kind           string          `json:"kind"`
	HoldID         int64           `json:"hold_id"`
	LitigationHold *LitigationHold `json:"litigation_hold,omitempty"`
	EDiscoveryHold *EDiscoveryHold `json:"ediscovery_hold,omitempty"`
}

// ApprovalItemExportPayload encodes a queued single held-item EML export authorization.
type ApprovalItemExportPayload struct {
	Email     string `json:"email"`
	MessageID int64  `json:"message_id"`
	Store     string `json:"store,omitempty"`
}

// ExecuteApprovalPayload executes the stored payload for a claimed approval request.
// It returns a JSON result summary for audit records and download authorization.
func (d *SQLDirectory) ExecuteApprovalPayload(req ApprovalRequest) (string, error) {
	switch req.Action {
	case ApprovalActionEDiscoveryExport:
		return d.execApprovalEDiscoveryExport(req.PayloadJSON)
	case ApprovalActionEDiscoveryItemExport:
		return execApprovalItemExport(req.ID, req.PayloadJSON)
	case ApprovalActionSystemAdminGrant:
		return d.execApprovalSysAdminGrant(req.PayloadJSON)
	case ApprovalActionDomainDelete:
		return d.execApprovalDomainDelete(req.PayloadJSON)
	case ApprovalActionArchivePurge:
		return d.execApprovalArchivePurge(req.PayloadJSON)
	case ApprovalActionLitigationHoldRemove:
		return d.execApprovalHoldRemove(req.PayloadJSON)
	case ApprovalActionAliasCreate:
		return d.execApprovalAliasCreate(req.PayloadJSON)
	default:
		return "", fmt.Errorf("%w: unsupported action %q", ErrInvalidApprovalRequest, req.Action)
	}
}

func marshalResult(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (d *SQLDirectory) execApprovalEDiscoveryExport(raw string) (string, error) {
	var in EDiscoveryExport
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return "", err
	}
	id, err := d.CreateEDiscoveryExport(in)
	if err != nil {
		return "", err
	}
	return marshalResult(map[string]any{"export_id": id, "case_id": in.CaseID})
}

func execApprovalItemExport(approvalID int64, raw string) (string, error) {
	var in ApprovalItemExportPayload
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return "", err
	}
	if in.Email == "" || in.MessageID <= 0 {
		return "", ErrInvalidApprovalRequest
	}
	dlPath := fmt.Sprintf("/admin/ediscovery/%s/items/%d/export?approval_id=%d", url.PathEscape(in.Email), in.MessageID, approvalID)
	uiPath := fmt.Sprintf("/admin/ui/litigation-holds/ediscovery/export?email=%s&mid=%d&approval_id=%d", url.QueryEscape(in.Email), in.MessageID, approvalID)
	if in.Store != "" {
		dlPath += "&store=" + url.QueryEscape(in.Store)
		uiPath += "&store=" + url.QueryEscape(in.Store)
	}
	return marshalResult(map[string]any{
		"email":            in.Email,
		"message_id":       in.MessageID,
		"store":            in.Store,
		"download_path":    dlPath,
		"ui_download_path": uiPath,
	})
}

func (d *SQLDirectory) execApprovalSysAdminGrant(raw string) (string, error) {
	var in ApprovalSysAdminPayload
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return "", err
	}
	return d.execApprovalSysAdminKind(in)
}

func (d *SQLDirectory) execApprovalSysAdminKind(in ApprovalSysAdminPayload) (string, error) {
	switch in.Kind {
	case "admin_role":
		return d.execGrantAdminRoleApproval(in)
	case "role_create":
		id, err := d.CreateRole(in.Name, in.Description, in.Permissions, in.UserIDs)
		if err != nil {
			return "", err
		}
		return marshalResult(map[string]any{"role_id": id, "name": in.Name})
	case "role_update":
		return d.execUpdateRoleApproval(in)
	case "jit_direct":
		g, err := d.CreateDirectJITGrant(in.UserID, Permission{Name: in.Permission, Params: in.Params}, in.DurationMin, in.Reason, in.Actor)
		if err != nil {
			return "", err
		}
		return marshalResult(map[string]any{"grant_id": g.ID, "user_id": g.UserID, "permission": g.Permission})
	default:
		return "", fmt.Errorf("%w: unknown system_admin_grant kind %q", ErrInvalidApprovalRequest, in.Kind)
	}
}

func (d *SQLDirectory) execGrantAdminRoleApproval(in ApprovalSysAdminPayload) (string, error) {
	if err := d.GrantAdminRole(in.UserID, in.Role, in.ScopeID); err != nil {
		return "", err
	}
	return marshalResult(map[string]any{"user_id": in.UserID, "role": in.Role, "scope_id": in.ScopeID})
}

func (d *SQLDirectory) execUpdateRoleApproval(in ApprovalSysAdminPayload) (string, error) {
	found, err := d.UpdateRole(in.RoleID, in.Name, in.Description, in.Permissions, in.UserIDs)
	if err != nil {
		return "", err
	}
	if !found {
		return "", errors.New("directory: role not found")
	}
	return marshalResult(map[string]any{"role_id": in.RoleID, "updated": true})
}

func (d *SQLDirectory) execApprovalDomainDelete(raw string) (string, error) {
	var in ApprovalDomainDeletePayload
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return "", err
	}
	ok, err := d.PurgeDomain(in.DomainID, in.DeleteFiles)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("directory: domain not found")
	}
	return marshalResult(map[string]any{"domain_id": in.DomainID, "deleted": true})
}

func (d *SQLDirectory) execApprovalArchivePurge(raw string) (string, error) {
	var in ApprovalArchivePurgePayload
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return "", err
	}
	ok, err := d.PurgeUserArchive(in.Email)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("directory: user not found")
	}
	return marshalResult(map[string]any{"email": in.Email, "purged": true})
}

func (d *SQLDirectory) execApprovalHoldRemove(raw string) (string, error) {
	var in ApprovalHoldRemovePayload
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return "", err
	}
	switch in.Kind {
	case "litigation_delete", "litigation_update":
		return d.execApprovalLitigationHold(in)
	case "ediscovery_delete", "ediscovery_update":
		return d.execApprovalEDiscoveryHold(in)
	default:
		return "", fmt.Errorf("%w: unknown hold removal kind %q", ErrInvalidApprovalRequest, in.Kind)
	}
}

func (d *SQLDirectory) execApprovalLitigationHold(in ApprovalHoldRemovePayload) (string, error) {
	if in.Kind == "litigation_delete" {
		deleted, err := d.DeleteLitigationHold(in.HoldID)
		if err != nil || !deleted {
			return "", holdExecErr(deleted, err)
		}
		return marshalResult(map[string]any{"hold_id": in.HoldID, "deleted": true})
	}
	if in.LitigationHold == nil {
		return "", ErrInvalidApprovalRequest
	}
	updated, err := d.UpdateLitigationHold(*in.LitigationHold)
	if err != nil || !updated {
		return "", holdExecErr(updated, err)
	}
	return marshalResult(map[string]any{"hold_id": in.LitigationHold.ID, "updated": true})
}

func (d *SQLDirectory) execApprovalEDiscoveryHold(in ApprovalHoldRemovePayload) (string, error) {
	if in.Kind == "ediscovery_delete" {
		deleted, err := d.DeleteEDiscoveryHold(in.HoldID)
		if err != nil || !deleted {
			return "", holdExecErr(deleted, err)
		}
		return marshalResult(map[string]any{"hold_id": in.HoldID, "deleted": true})
	}
	if in.EDiscoveryHold == nil {
		return "", ErrInvalidApprovalRequest
	}
	updated, err := d.UpdateEDiscoveryHold(*in.EDiscoveryHold)
	if err != nil || !updated {
		return "", holdExecErr(updated, err)
	}
	return marshalResult(map[string]any{"hold_id": in.EDiscoveryHold.ID, "updated": true})
}

func holdExecErr(ok bool, err error) error {
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("directory: hold not found")
	}
	return nil
}

func (d *SQLDirectory) execApprovalAliasCreate(raw string) (string, error) {
	var in ApprovalAliasCreatePayload
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return "", err
	}
	if in.Alias == "" || in.Main == "" {
		return "", ErrInvalidAliasRequest
	}
	expiresAt := in.ExpiresAt
	if expiresAt == 0 && in.DurationDays > 0 {
		expiresAt = time.Now().Add(time.Duration(in.DurationDays) * 24 * time.Hour).Unix()
	}
	if err := d.CreateAliasWithExpiry(in.Alias, in.Main, expiresAt); err != nil {
		return "", err
	}
	return marshalResult(map[string]any{"alias": in.Alias, "main": in.Main, "expires_at": expiresAt})
}
