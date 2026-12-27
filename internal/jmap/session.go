package jmap

import (
	"net/http"

	"hermex/internal/directory"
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
	acctCaps := buildPrimaryAccountCaps(c, jcfg, scfg)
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
	for id, sh := range c.shared {
		shCaps := sharedAccountCapabilities(sh, acctCaps)
		shCaps[CapPrincipalsOwner] = map[string]any{
			"accountIdForPrincipal": c.accountID,
			"principalId":           PrincipalIDFor(sh.email),
		}
		accounts[id] = Account{
			Name:                sh.name,
			IsPersonal:          sh.isPersonal,
			IsReadOnly:          sh.isReadOnly,
			AccountCapabilities: shCaps,
		}
	}
	serverCaps := map[string]any{
		CapCore:             coreCap,
		CapMail:             map[string]any{},
		CapSubmission:       map[string]any{},
		CapVacationResponse: map[string]any{},
		CapSieve:            map[string]any{},
		CapQuota:            map[string]any{},
		CapMDN:              map[string]any{},
		CapBlob: map[string]any{
			"maxSizeBlobSet":            jcfg.MaxSizeBlobSet,
			"maxDataSources":            16,
			"supportedTypeNames":        []string{"Email", "ContactCard", "CalendarEvent", "Task"},
			"supportedDigestAlgorithms": []string{"sha", "sha-256"},
		},
		CapContacts:   map[string]any{},
		CapCalendars:  map[string]any{},
		CapPrincipals: map[string]any{},
		CapTasks:      map[string]any{},
		CapTasksParse: map[string]any{},
	}
	if jcfg.WebSocketEnabled {
		serverCaps[CapWebSocket] = map[string]any{
			"url":          "/jmap/ws",
			"supportsPush": jcfg.PushEnabled,
		}
	}
	maskedEnabled := s.maskedEmailsEnabled()
	if maskedEnabled {
		serverCaps[CapMaskedEmail] = map[string]any{}
		acctCaps[CapMaskedEmail] = map[string]any{}
	}
	primary := map[string]string{
		CapCore:             c.accountID,
		CapMail:             c.accountID,
		CapSubmission:       c.accountID,
		CapVacationResponse: c.accountID,
		CapSieve:            c.accountID,
		CapQuota:            c.accountID,
		CapMDN:              c.accountID,
		CapBlob:             c.accountID,
		CapContacts:         c.accountID,
		CapCalendars:        c.accountID,
		CapPrincipals:       c.accountID,
		CapTasks:            c.accountID,
		CapTasksParse:       c.accountID,
	}
	if maskedEnabled {
		primary[CapMaskedEmail] = c.accountID
	}
	return Session{
		Capabilities:    serverCaps,
		Accounts:        accounts,
		PrimaryAccounts: primary,
		Username:        c.email,
		APIURL:          "/jmap/api",
		DownloadURL:     "/jmap/download/{accountId}/{blobId}/{name}",
		UploadURL:       "/jmap/upload/{accountId}",
		EventSourceURL:  "/jmap/eventsource?types={types}&closeafter={closeafter}&ping={ping}",
		State:           s.sessionStateFor(c),
	}
}

func buildPrimaryAccountCaps(c caller, jcfg directory.JMAPSettings, scfg directory.SieveSettings) map[string]any {
	acctCaps := map[string]any{
		CapCore: map[string]any{},
		CapMail: map[string]any{
			"maxMailboxesPerEmail":       nil,
			"maxMailboxDepth":            nil,
			"maxSizeMailboxName":         255,
			"maxSizeAttachmentsPerEmail": jcfg.MaxUploadBytes,
			"emailQuerySortOptions":      []string{"receivedAt", "sentAt", "size", "from", "to", "subject", "hasKeyword"},
			"mayCreateTopLevelMailbox":   true,
		},
		CapSubmission: map[string]any{
			"maxDelayedSend":       0,
			"submissionExtensions": map[string][]string{},
		},
		CapVacationResponse: map[string]any{},
		CapQuota:            map[string]any{},
		CapMDN:              map[string]any{},
		CapBlob: map[string]any{
			"maxSizeBlobSet":            jcfg.MaxSizeBlobSet,
			"maxDataSources":            16,
			"supportedTypeNames":        []string{"Email", "ContactCard", "CalendarEvent", "Task"},
			"supportedDigestAlgorithms": []string{"sha", "sha-256"},
		},
		CapContacts: map[string]any{
			"maxAddressBooksPerCard": nil,
			"mayCreateAddressBook":   true,
		},
		CapCalendars: map[string]any{
			"maxCalendarsPerEvent":    1,
			"mayCreateCalendar":       true,
			"maxParticipantsPerEvent": 200,
			"maxSizeEventDescription": 65536,
		},
		CapPrincipals: map[string]any{
			"currentUserPrincipalId": PrincipalIDFor(c.email),
		},
		CapPrincipalsOwner: map[string]any{
			"accountIdForPrincipal": c.accountID,
			"principalId":           PrincipalIDFor(c.email),
		},
		CapTasks: map[string]any{
			"maxTaskListsPerTask":      1,
			"minDateTime":              "1970-01-01T00:00:00Z",
			"maxDateTime":              "2099-12-31T23:59:59Z",
			"maxExpandedQueryDuration": "P365D",
			"mayCreateTaskList":        true,
		},
		CapTasksParse: map[string]any{},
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
	return acctCaps
}
