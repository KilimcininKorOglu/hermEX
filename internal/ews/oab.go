package ews

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/oab"
	"hermex/internal/serve"
)

type oabScopeResolver interface {
	ResolveUserOABScope(user string) (scopeType string, scopeID int64, ok bool, err error)
}

var _ oabScopeResolver = (*directory.SQLDirectory)(nil)

func (s *Server) oabURLForUser(ctx context.Context, host, user string) string {
	if s.OAB == nil || host == "" {
		return ""
	}
	settings, err := s.OAB.EffectiveSettings()
	if err != nil || !settings.Enabled {
		return ""
	}
	resolver, ok := s.accounts.(oabScopeResolver)
	if !ok {
		return ""
	}
	scopeType, scopeID, found, err := resolver.ResolveUserOABScope(user)
	if err != nil || !found {
		return ""
	}
	guid, err := s.OAB.EnsureTenantBuilt(ctx, scopeType, scopeID)
	if err != nil || guid == "" {
		return ""
	}
	return "https://" + host + "/oab/" + guid + "/"
}

func (s *Server) serveOAB(w http.ResponseWriter, r *http.Request) {
	user, _, ok := s.basicAuth(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.oabActive() {
		http.NotFound(w, r)
		return
	}
	reqGUID, fileName, valid := parseOABPath(r.URL.Path)
	if !valid {
		http.NotFound(w, r)
		return
	}
	allowed, err := s.authorizeOABRequest(r.Context(), user, reqGUID, fileName)
	if err != nil {
		s.Logger.Emit(logging.Event{
			Level:      logging.LevelError,
			Subsystem:  logging.EWS,
			Name:       "oab.authorize.fail",
			User:       user,
			RemoteAddr: serve.ClientAddr(r),
			Err:        err.Error(),
		})
		http.Error(w, "an internal error occurred", http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.serveOABFile(w, r, user, reqGUID, fileName)
}

func (s *Server) oabActive() bool {
	if s.OAB == nil {
		return false
	}
	settings, err := s.OAB.EffectiveSettings()
	return err == nil && settings.Enabled
}

func parseOABPath(rawPath string) (guid, file string, ok bool) {
	if len(rawPath) < 6 || !strings.EqualFold(rawPath[:5], "/oab/") {
		return "", "", false
	}
	rest := rawPath[5:]
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 || slash == len(rest)-1 {
		return "", "", false
	}
	guid = strings.ToLower(rest[:slash])
	file = rest[slash+1:]
	if strings.ContainsRune(file, '/') || !oab.ValidateUUID(guid) || !oab.ValidateFileName(file) {
		return "", "", false
	}
	return guid, file, true
}

func (s *Server) authorizeOABRequest(ctx context.Context, user, reqGUID, fileName string) (bool, error) {
	resolver, ok := s.accounts.(oabScopeResolver)
	if !ok {
		return false, nil
	}
	scopeType, scopeID, found, err := resolver.ResolveUserOABScope(user)
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	tenantGUID, err := s.OAB.EnsureTenantBuilt(ctx, scopeType, scopeID)
	if err != nil {
		return false, err
	}
	return strings.EqualFold(reqGUID, tenantGUID), nil
}

func (s *Server) serveOABFile(w http.ResponseWriter, r *http.Request, user, guid, fileName string) {
	filePath, contentType, err := s.OAB.ResolveFile(guid, fileName)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(filePath) // #nosec G304 -- ResolveFile restricts to validated UUID dir and whitelisted filename
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			s.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.EWS, Name: "oab.close.fail", Err: closeErr.Error()})
		}
	}()
	info, err := f.Stat()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	etag := fmt.Sprintf(`"%x-%x"`, info.Size(), info.ModTime().UnixNano())
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "private, max-age=300")
	w.Header().Set("ETag", etag)
	if s.Logger != nil {
		s.Logger.Emit(logging.Event{
			Level:      logging.LevelInfo,
			Subsystem:  logging.EWS,
			Name:       "oab.fetch",
			User:       user,
			RemoteAddr: serve.ClientAddr(r),
			Fields:     logging.Fields{"oab_guid": guid, "file": fileName},
		})
	}
	http.ServeContent(w, r, fileName, info.ModTime(), f)
}
