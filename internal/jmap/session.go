package jmap

import (
	"net/http"

	"hermex/internal/sieve"
)

func (s *Server) handleWellKnown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	http.Redirect(w, r, "/jmap/session", http.StatusTemporaryRedirect)
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	c, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	sess := s.buildSession(c)
	s.writeJSONStatus(w, http.StatusOK, sess)
}

func (s *Server) buildSession(c caller) Session {
	jcfg := s.liveJMAPSettings()
	scfg := s.liveSieveSettings()
	coreCap := map[string]any{
		"maxSizeUpload":         jcfg.MaxUploadBytes,
		"maxConcurrentUpload":   4,
		"maxSizeRequest":        jcfg.MaxRequestBytes,
		"maxConcurrentRequests": jcfg.MaxConcurrentRequests,
		"maxCallsInRequest":     jcfg.MaxCallsInRequest,
		"maxObjectsInGet":       jcfg.MaxObjectsInGet,
		"maxObjectsInSet":       jcfg.MaxObjectsInSet,
		"collationAlgorithms": []string{
			"i;unicode-casemap",
			"i;ascii-casemap",
			"i;octet",
		},
	}
	acctCaps := map[string]any{
		CapCore: map[string]any{},
		CapMail: map[string]any{
			"maxMailboxesPerEmail":       nil,
			"maxMailboxDepth":            nil,
			"maxSizeMailboxName":         255,
			"maxSizeAttachmentsPerEmail": jcfg.MaxUploadBytes,
			"emailQuerySortOptions":      []string{"receivedAt", "size", "from", "to", "subject"},
			"mayCreateTopLevelMailbox":   true,
		},
		CapSubmission: map[string]any{
			"maxDelayedSend":       0,
			"submissionExtensions": map[string][]string{},
		},
		CapVacationResponse: map[string]any{},
		CapQuota:            map[string]any{},
	}
	if c.privs.Sieve {
		acctCaps[CapSieve] = map[string]any{
			"implementation":     "hermEX Sieve",
			"maxSizeScript":      scfg.MaxScriptBytes,
			"maxNumberScripts":   scfg.MaxScripts,
			"maxNumberActions":   scfg.MaxActions,
			"maxNumberRedirects": scfg.MaxRedirects,
			"sieveExtensions":    sieve.Capabilities,
		}
	}
	accounts := map[string]Account{
		c.accountID: {
			Name:                c.email,
			IsPersonal:          true,
			IsReadOnly:          false,
			AccountCapabilities: acctCaps,
		},
	}
	if c.archiveAccountID != "" {
		accounts[c.archiveAccountID] = Account{
			Name:                c.archiveName,
			IsPersonal:          true,
			IsReadOnly:          false,
			AccountCapabilities: archiveAccountCapabilities(acctCaps),
		}
	}
	return Session{
		Capabilities: map[string]any{
			CapCore:             coreCap,
			CapMail:             map[string]any{},
			CapSubmission:       map[string]any{},
			CapVacationResponse: map[string]any{},
			CapSieve:            map[string]any{},
			CapQuota:            map[string]any{},
		},
		Accounts: accounts,
		PrimaryAccounts: map[string]string{
			CapCore:             c.accountID,
			CapMail:             c.accountID,
			CapSubmission:       c.accountID,
			CapVacationResponse: c.accountID,
			CapSieve:            c.accountID,
			CapQuota:            c.accountID,
		},
		Username:       c.email,
		APIURL:         "/jmap/api",
		DownloadURL:    "/jmap/download/{accountId}/{blobId}/{name}",
		UploadURL:      "/jmap/upload/{accountId}",
		EventSourceURL: "/jmap/eventsource?types={types}&closeafter={closeafter}&ping={ping}",
		State:          s.sessionStateFor(c),
	}
}
