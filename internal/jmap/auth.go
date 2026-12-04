package jmap

import (
	"net/http"
	"strings"

	"hermex/internal/clientnet"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/serve"
)

type caller struct {
	email     string
	accountID string
	mailbox   string
	privs     directory.ServicePrivileges
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (caller, bool) {
	user, pass, ok := r.BasicAuth()
	if !ok || strings.TrimSpace(user) == "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="hermEX JMAP"`)
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return caller{}, false
	}
	remote := clientnet.Key(serve.ClientAddr(r))
	if s.Limiter != nil && !s.Limiter.Allowed(remote, user) {
		http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
		return caller{}, false
	}
	mbox, authOK := directory.AuthenticateClient(s.auth, user, pass)
	if !authOK {
		if s.Limiter != nil {
			s.Limiter.Fail(remote, user)
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="hermEX JMAP"`)
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return caller{}, false
	}
	privs, found := s.auth.Privileges(user)
	if !found || !privs.JMAP {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return caller{}, false
	}
	if s.Limiter != nil {
		s.Limiter.Succeed(remote, user)
	}
	return s.buildCaller(user, mbox, privs), true
}

func (s *Server) buildCaller(user, mbox string, privs directory.ServicePrivileges) caller {
	canon := strings.ToLower(strings.TrimSpace(user))
	if res, ok := s.auth.(directory.CanonicalResolver); ok {
		if c, ok := res.CanonicalLogin(user); ok && c != "" {
			canon = strings.ToLower(c)
		}
	}
	return caller{
		email:     canon,
		accountID: AccountIDFor(canon),
		mailbox:   mbox,
		privs:     privs,
	}
}

func (s *Server) openStoreForAccount(c caller, reqAccountID string) (*objectstore.Store, *SetError) {
	if reqAccountID != "" && reqAccountID != c.accountID {
		return nil, &SetError{Type: "accountNotFound", Description: "unknown or unauthorized accountId"}
	}
	st, err := objectstore.OpenExisting(c.mailbox)
	if err != nil {
		s.Logger.Emit(logging.Event{
			Level:     logging.LevelError,
			Subsystem: logging.JMAP,
			Name:      "store.open",
			User:      c.email,
			Err:       err.Error(),
		})
		return nil, &SetError{Type: "serverFail", Description: "mailbox unavailable"}
	}
	return st, nil
}
