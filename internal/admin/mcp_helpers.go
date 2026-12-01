package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

func mergeSettingsTool[T any](
	srv *mcp.Server,
	sess mcpSession,
	name, desc string,
	getFn func() (T, bool, error),
	setFn func(T) error,
) {
	addMCPTool(srv, sess, tierSystemWrite, true, name, desc,
		func(_ context.Context, in mcpMapIn) (*mcp.CallToolResult, error) {
			cur, _, err := getFn()
			if err != nil {
				return errResult(err.Error()), nil
			}
			if err := mergeJSONInto(in.Settings, &cur); err != nil {
				return errResult(err.Error()), nil
			}
			if err := setFn(cur); err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(cur)
		})
}

func parseFolderRights(raw string) (uint32, bool) {
	trimmed := strings.TrimSpace(raw)
	for _, lvl := range folderRightsLevels {
		if strings.EqualFold(lvl.Name, trimmed) {
			return lvl.Rights, true
		}
	}
	v, err := strconv.ParseUint(trimmed, 0, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

type aliasDeleter interface {
	DeleteAlias(aliasname string) (bool, error)
}

type mcpWebmailSessionStore interface {
	ListWebmailSessions(email string, now int64) ([]directory.WebmailSession, error)
	DeleteWebmailSessionsFor(email string) (int64, error)
}

type avQuarantineStore interface {
	GetQuarantine(id int64) (directory.QuarantineRecord, bool, error)
	DeleteQuarantine(id int64) error
}

func jsonResult(v any) (*mcp.CallToolResult, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return textResult(string(b)), nil
}

func mergeJSONInto(m map[string]any, dst any) error {
	if len(m) == 0 {
		return nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

func (s *Server) requireDomainAccess(sess mcpSession, nameOrID string, write bool) (directory.DomainDetail, error) {
	idStr, err := s.resolveDomainID(nameOrID)
	if err != nil {
		return directory.DomainDetail{}, err
	}
	var id int64
	if _, scanErr := fmt.Sscanf(idStr, "%d", &id); scanErr != nil {
		return directory.DomainDetail{}, fmt.Errorf("invalid domain id %q", idStr)
	}
	if write {
		if !domainWriteAllowed(sess.perms, id) {
			return directory.DomainDetail{}, fmt.Errorf("forbidden: no write access to domain %s", nameOrID)
		}
	} else if !domainReadAllowed(sess.perms, id) {
		return directory.DomainDetail{}, fmt.Errorf("forbidden: no read access to domain %s", nameOrID)
	}
	dd, ok, err := s.dir.GetDomain(id)
	if err != nil {
		return directory.DomainDetail{}, err
	}
	if !ok {
		return directory.DomainDetail{}, fmt.Errorf("domain %q not found", nameOrID)
	}
	return dd, nil
}

func (s *Server) requireUserAccess(sess mcpSession, email string, write bool) (directory.UserDetail, error) {
	trimmed := strings.TrimSpace(email)
	if trimmed == "" {
		return directory.UserDetail{}, fmt.Errorf("email is required")
	}
	u, ok, err := s.dir.GetUser(trimmed)
	if err != nil {
		return directory.UserDetail{}, err
	}
	if !ok {
		return directory.UserDetail{}, fmt.Errorf("user %q not found", trimmed)
	}
	if write {
		if !domainWriteAllowed(sess.perms, u.DomainID) {
			return directory.UserDetail{}, fmt.Errorf("forbidden: no write access to %s", trimmed)
		}
	} else if !domainReadAllowed(sess.perms, u.DomainID) {
		return directory.UserDetail{}, fmt.Errorf("forbidden: no read access to %s", trimmed)
	}
	return u, nil
}

func (s *Server) scopedDomainFilter(sess mcpSession) (all bool, ids []int64, err error) {
	if hasPerm(sess.perms, "system", "") {
		return true, nil, nil
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return false, nil, err
	}
	for _, d := range domains {
		if domainReadAllowed(sess.perms, d.ID) {
			ids = append(ids, d.ID)
		}
	}
	return false, ids, nil
}
