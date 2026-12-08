package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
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

// normalizeNilSlice replaces a typed nil slice (other than []byte) with an
// empty slice so JSON encoding emits [] instead of null.
func normalizeNilSlice(v any) any {
	rv := reflect.ValueOf(v)
	if rv.IsValid() && rv.Kind() == reflect.Slice && rv.IsNil() && rv.Type().Elem().Kind() != reflect.Uint8 {
		return []struct{}{}
	}
	return v
}

func jsonResult(v any) (*mcp.CallToolResult, error) {
	b, err := json.Marshal(normalizeNilSlice(v))
	if err != nil {
		return nil, err
	}
	return textResult(string(b)), nil
}

func fieldJSONName(f reflect.StructField) string {
	tag := f.Tag.Get("json")
	if tag == "-" {
		return ""
	}
	if idx := strings.IndexByte(tag, ','); idx >= 0 {
		tag = tag[:idx]
	}
	if tag != "" {
		return tag
	}
	return f.Name
}

func normalizeKey(s string) string {
	return strings.ToLower(strings.ReplaceAll(s, "_", ""))
}

func structFieldLookup(rt reflect.Type) map[string]string {
	lookup := make(map[string]string, rt.NumField()*2)
	for i := range rt.NumField() {
		f := rt.Field(i)
		canonical := fieldJSONName(f)
		if canonical == "" {
			continue
		}
		lookup[canonical] = canonical
		lookup[normalizeKey(f.Name)] = canonical
		lookup[normalizeKey(canonical)] = canonical
	}
	return lookup
}

func normalizeSettingsMap(m map[string]any, dst any) map[string]any {
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return m
	}
	lookup := structFieldLookup(rv.Elem().Type())
	out := make(map[string]any, len(m))
	for k, v := range m {
		if mapped, ok := lookup[k]; ok {
			out[mapped] = v
			continue
		}
		if mapped, ok := lookup[normalizeKey(k)]; ok {
			out[mapped] = v
			continue
		}
		out[k] = v
	}
	return out
}

func mergeJSONInto(m map[string]any, dst any) error {
	if len(m) == 0 {
		return nil
	}
	b, err := json.Marshal(normalizeSettingsMap(m, dst))
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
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

func (s *Server) requireQuarantineUserAccess(sess mcpSession, email string, write bool) (directory.UserDetail, error) {
	if hasPerm(sess.perms, directory.PermQuarantineOperator, "") {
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
		return u, nil
	}
	return s.requireUserAccess(sess, email, write)
}

func (s *Server) scopedDomainFilter(sess mcpSession) (all bool, ids []int64, err error) {
	if hasPerm(sess.perms, directory.PermSystemAdmin, "") || hasPerm(sess.perms, directory.PermSystemAdminRO, "") {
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
