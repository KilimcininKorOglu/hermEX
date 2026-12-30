package webmailapi

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"hermex/internal/authlimit"
	"hermex/internal/directory"
	"hermex/internal/federation"
	"hermex/internal/ipdefense"
	"hermex/internal/logging"
	"hermex/internal/mailprivacy"
	"hermex/internal/mapi"
	"hermex/internal/oauth2auth"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/publicfolder"
	"hermex/internal/relay"
	"hermex/internal/serve"
	"hermex/internal/smime"
	"hermex/internal/sso"
)

// Authenticator validates webmail credentials and returns the caller's mailbox
// store path. SQLDirectory satisfies it.
type Authenticator interface {
	Authenticate(user, password string) (mailboxPath string, ok bool)
}

const (
	sessionCookie = "hermex_session"
	sessionTTL    = 12 * time.Hour
)

// Server hosts the webmail SPA and its /api/v1 JSON API.
type Server struct {
	auth     Authenticator
	accounts directory.Accounts // recipient resolution for outbound delivery
	spool    *relay.Spool       // external-recipient relay queue the MTA drains
	hostname string             // for outgoing Message-ID
	secret   []byte
	dist     http.Handler       // serves the built SPA with index.html fallback (nil if unset)
	secure   bool               // mark the session cookie Secure (served behind HTTPS)
	limiter  *authlimit.Limiter // failed-login throttle keyed by account

	// Pub serves per-domain public folders; nil disables the feature (the
	// endpoints then return an empty set). Set by the cmd after NewServer.
	Pub *publicfolder.Service

	// Bridge forwards cross-pod mailbox/public-folder RPCs when target lives on another node.
	Bridge *podbridge.Client

	// DigestSecret verifies quarantine-digest release tokens (the MTA mints them
	// with the same secret); empty disables the release page. Set after NewServer.
	DigestSecret []byte

	// Web-push delivery. pushHTTP is the SSRF-guarded client built once on first
	// use; pushAllowInternal disables the address-range block, which only a test
	// pointing at a loopback stub needs (a real push service is public).
	pushOnce          sync.Once
	pushHTTP          *http.Client
	pushAllowInternal bool

	// unsubHTTP and unsubAllowInternal override outbound RFC 8058 POST transport in tests.
	unsubHTTP          *http.Client
	unsubAllowInternal bool

	// Privacy image proxy cache and test overrides.
	privacyCache         *mailprivacy.ProxyCache
	privacyHTTP          *http.Client
	privacyAllowInternal bool

	// settingsLocks serializes the read-modify-write of each mailbox's shared
	// settings blob (PrWebmailSettings), keyed by mailbox path. Two concurrent PUTs
	// on different keys would otherwise each read the same starting blob and the
	// last writer would drop the other's change; the per-mailbox lock makes the
	// read-modify-write atomic within this process.
	settingsLocks sync.Map // mailbox path -> *sync.Mutex

	nodeID        int
	undoQueue     *undoSendQueue
	undoStore     UndoSendStore
	undoWorkerID  string
	oauthSrv      *oauth2auth.Server
	oauthVerifier *oauth2auth.Verifier
	ssoMgr        *sso.Manager
	ssoDir        ssoDirectory
	Revocation    *smime.RevocationChecker
	SMIMECipher   func() string
	smimeLife     SMIMELifecycleDirectory
	expGrants     ExpiringGrantsStore
	Federation    *federation.Service

	apiMux              *http.ServeMux
	mobileConfigTLSCert string
	mobileConfigTLSKey  string
	userMCPLimiter      *userMCPRateLimiter
	userMCPMu           sync.Mutex
	userMCPCachedCfg    directory.UserMCPSettings
	userMCPCachedSet    bool
	userMCPCachedUntil  time.Time
}

// SetFederation wires the cross-organization Free/Busy federation engine.
func (s *Server) SetFederation(f *federation.Service) {
	s.Federation = f
}

// SetOAuthServer wires the built-in OAuth2 Authorization Server and Bearer verifier.
func (s *Server) SetOAuthServer(srv *oauth2auth.Server, v *oauth2auth.Verifier) {
	s.oauthSrv = srv
	s.oauthVerifier = v
}

// SetNodeID restricts the background push poller to mailboxes assigned to nodeID.
func (s *Server) SetNodeID(id int) {
	s.nodeID = id
}

// SetBridge configures the cross-pod RPC client for remote mailbox operations.
func (s *Server) SetBridge(b *podbridge.Client) {
	s.Bridge = b
}

// SetUndoStore installs the shared MariaDB-backed UndoSendStore for durable multi-pod execution.
func (s *Server) SetUndoStore(store UndoSendStore) {
	s.undoStore = store
}

func (s *Server) remoteUserNode(email string) (int, bool) {
	if s == nil || s.Bridge == nil {
		return 0, false
	}
	return s.Bridge.ResolveUserRemote(email)
}

func (s *Server) remoteDomainNode(domain string) (int, bool) {
	if s == nil || s.Bridge == nil {
		return 0, false
	}
	return s.Bridge.ResolveDomainRemote(domain)
}

// NewServer builds the API server. accounts and spool back outbound mail
// (oxcmail.Export → DeliverAndRelay); distDir, when set, is the filesystem path to
// the built SPA served for all non-API routes; secure marks the session cookie
// Secure (set when the front door is HTTPS).
func NewServer(auth Authenticator, accounts directory.Accounts, spool *relay.Spool, hostname string, secret []byte, distDir string, secure bool) *Server {
	s := &Server{
		auth:           auth,
		accounts:       accounts,
		spool:          spool,
		hostname:       hostname,
		secret:         secret,
		secure:         secure,
		limiter:        authlimit.New(0, 0, 0),
		undoQueue:      newUndoSendQueue(),
		undoWorkerID:   newUndoWorkerID(),
		privacyCache:   mailprivacy.NewProxyCache(256, 32<<20),
		userMCPLimiter: newUserMCPRateLimiter(),
	}
	if us, ok := accounts.(UndoSendStore); ok {
		s.undoStore = us
	} else if us, ok := auth.(UndoSendStore); ok {
		s.undoStore = us
	}
	if distDir != "" {
		s.dist = spaHandler(distDir)
	}
	return s
}

// Limiter exposes the failed-login limiter so the daemon can apply the operator's
// stored lockout tuning to it without a restart.
func (s *Server) Limiter() *authlimit.Limiter { return s.limiter }

// Handler routes the JSON API under /api/v1 and serves the SPA for everything
// else. Endpoints not yet implemented fall through to a benign stub so the SPA
// keeps rendering while the backend is built out.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/v1/auth/me", s.handleMe)
	mux.HandleFunc("GET /api/v1/auth/sso/providers", s.handleSSOProviders)
	mux.HandleFunc("GET /api/v1/auth/sso/{slug}/login", s.handleSSOLogin)
	mux.HandleFunc("GET /api/v1/auth/sso/{slug}/callback", s.handleSSOCallback)
	mux.HandleFunc("POST /api/v1/auth/sso/{slug}/acs", s.handleSSOACS)
	mux.HandleFunc("GET /api/v1/auth/sso/{slug}/metadata", s.handleSSOMetadata)
	mux.HandleFunc("GET /api/v1/auth/sso/{slug}/slo", s.handleSSOSLO)
	mux.HandleFunc("POST /api/v1/auth/sso/{slug}/slo", s.handleSSOSLO)
	mux.HandleFunc("POST /api/v1/auth/2fa/verify", s.handleSecondFactorVerify)
	mux.HandleFunc("POST /api/v1/auth/webauthn/login/begin", s.handleWebAuthnLoginBegin)
	mux.HandleFunc("POST /api/v1/auth/webauthn/login/finish", s.handleWebAuthnLoginFinish)
	mux.HandleFunc("POST /api/v1/auth/webauthn/2fa/begin", s.handleWebAuthn2FABegin)
	mux.HandleFunc("POST /api/v1/auth/webauthn/2fa/finish", s.handleWebAuthn2FAFinish)
	mux.HandleFunc("GET /api/v1/account/2fa", s.handleSecondFactorStatus)
	mux.HandleFunc("POST /api/v1/account/2fa/begin", s.handleSecondFactorBegin)
	mux.HandleFunc("POST /api/v1/account/2fa/activate", s.handleSecondFactorActivate)
	mux.HandleFunc("POST /api/v1/account/2fa/disable", s.handleSecondFactorDisable)
	mux.HandleFunc("POST /api/v1/account/2fa/recovery-codes", s.handleRegenerateRecoveryCodes)
	mux.HandleFunc("GET /api/v1/account/webauthn", s.handleWebAuthnList)
	mux.HandleFunc("POST /api/v1/account/webauthn/register/begin", s.handleWebAuthnRegisterBegin)
	mux.HandleFunc("POST /api/v1/account/webauthn/register/finish", s.handleWebAuthnRegisterFinish)
	mux.HandleFunc("PATCH /api/v1/account/webauthn/{id}", s.handleWebAuthnRename)
	mux.HandleFunc("DELETE /api/v1/account/webauthn/{id}", s.handleWebAuthnDelete)
	mux.HandleFunc("GET /api/v1/account/app-passwords", s.handleAppPasswordList)
	mux.HandleFunc("POST /api/v1/account/app-passwords", s.handleAppPasswordCreate)
	mux.HandleFunc("DELETE /api/v1/account/app-passwords/{id}", s.handleAppPasswordDelete)
	mux.HandleFunc("GET /api/v1/device-setup", s.handleGetDeviceSetup)
	mux.HandleFunc("GET /api/v1/device-setup/mobileconfig", s.handleDownloadMobileConfig)
	mux.HandleFunc("GET /api/v1/groups", s.handleGroups)
	mux.HandleFunc("GET /api/v1/groups/members", s.handleGroupMembers)
	mux.HandleFunc("PUT /api/v1/groups/members", s.handleGroupSetMembers)
	mux.HandleFunc("GET /api/v1/mail/message", s.handleMailMessage)
	mux.HandleFunc("GET /api/v1/irm/templates", s.handleIRMTemplates)
	mux.HandleFunc("GET /api/v1/sensitivity-labels", s.handleSensitivityLabels)
	mux.HandleFunc("POST /api/v1/sensitivity-labels/classify", s.handleClassifySensitivity)
	mux.HandleFunc("GET /api/v1/bimi/logo", s.handleBIMILogo)
	mux.HandleFunc("POST /api/v1/mail/send", s.handleMailSend)
	mux.HandleFunc("POST /api/v1/mail/send-raw", s.handleMailSendRaw)
	mux.HandleFunc("POST /api/v1/mail/undo-send", s.handleMailUndoSend)
	mux.HandleFunc("GET /api/v1/mail/undo-send/pending", s.handleListPendingUndoSend)
	mux.HandleFunc("POST /api/v1/mail/undo-send/send-now", s.handleMailUndoSendNow)
	mux.HandleFunc("POST /api/v1/mail/dlp-check", s.handleMailDLPCheck)
	mux.HandleFunc("POST /api/v1/mail/mailtips", s.handleMailTips)
	mux.HandleFunc("POST /api/v1/mail/build", s.handleMailBuild)
	mux.HandleFunc("POST /api/v1/mail/draft", s.handleMailDraft)
	mux.HandleFunc("POST /api/v1/mail/flag", s.handleMailFlag)
	mux.HandleFunc("POST /api/v1/mail/followup", s.handleMailFollowup)
	mux.HandleFunc("POST /api/v1/mail/move", s.handleMailMove)
	mux.HandleFunc("POST /api/v1/mail/copy", s.handleMailCopy)
	mux.HandleFunc("POST /api/v1/mail/recall", s.handleRecall)
	mux.HandleFunc("DELETE /api/v1/mail/delete", s.handleMailDelete)
	mux.HandleFunc("GET /api/v1/mail/attachment", s.handleAttachment)
	mux.HandleFunc("GET /api/v1/mail/attachment/preview", s.handleAttachmentPreview)
	mux.HandleFunc("GET /api/v1/mail/attachment/signed/{token}", s.handleSignedAttachmentFetch)
	mux.HandleFunc("GET /api/v1/mail/conversation-attachments", s.handleConversationAttachments)
	mux.HandleFunc("POST /api/v1/mail/conversation-attachments/zip", s.handleConversationAttachmentsZip)
	mux.HandleFunc("GET /api/v1/mail/export", s.handleExport)
	mux.HandleFunc("GET /api/v1/mail/export-zip", s.handleExportBulk)
	mux.HandleFunc("GET /api/v1/mail/export-archive", s.handleExportArchive)
	mux.HandleFunc("POST /api/v1/mail/import-archive", s.handleImportArchive)
	mux.HandleFunc("POST /api/v1/mail/recover", s.handleRecover)
	mux.HandleFunc("GET /api/v1/mail/recoverable", s.handleRecoverableList)
	mux.HandleFunc("POST /api/v1/mail/recoverable/recover", s.handleRecoverableRecover)
	mux.HandleFunc("POST /api/v1/mail/recoverable/purge", s.handleRecoverablePurge)
	mux.HandleFunc("POST /api/v1/mail/labels", s.handleLabels)
	mux.HandleFunc("POST /api/v1/mail/move-to-archive", s.handleMoveToArchive)
	mux.HandleFunc("POST /api/v1/mail/restore-from-archive", s.handleRestoreFromArchive)
	mux.HandleFunc("GET /api/v1/archive/status", s.handleArchiveStatus)
	mux.HandleFunc("GET /api/v1/storage/overview", s.handleStorageOverview)
	mux.HandleFunc("GET /api/v1/storage/largest-messages", s.handleStorageLargestMessages)
	mux.HandleFunc("GET /api/v1/storage/largest-attachments", s.handleStorageLargestAttachments)
	mux.HandleFunc("GET /api/v1/storage/oldest-conversations", s.handleStorageOldestConversations)
	mux.HandleFunc("POST /api/v1/storage/cleanup", s.handleStorageCleanup)
	mux.HandleFunc("GET /api/v1/retention/tags", s.handleGetRetentionTags)
	mux.HandleFunc("PUT /api/v1/folders/{folder}/retention", s.handleSetFolderRetention)
	mux.HandleFunc("PUT /api/v1/mail/retention", s.handleSetMessageRetention)
	mux.HandleFunc("PUT /api/v1/mail/{id}/retention", s.handleSetMessageRetention)
	mux.HandleFunc("POST /api/v1/mail/mark-all-read", s.handleMarkAllRead)
	mux.HandleFunc("POST /api/v1/mail/read-receipt", s.handleMailReadReceipt)
	mux.HandleFunc("GET /api/v1/mail/source", s.handleSource)
	mux.HandleFunc("GET /api/v1/mail/headers", s.handleHeaders)
	mux.HandleFunc("GET /api/v1/mail/attachments-zip", s.handleAttachmentsZip)
	mux.HandleFunc("POST /api/v1/mail/import", s.handleImport)

	// Quarantine-digest release link (unauthenticated; the signed token is the
	// credential). GET confirms, POST releases, defeating email link prefetch.
	mux.HandleFunc("GET /quarantine/release", s.handleQuarantineForm)
	mux.HandleFunc("POST /quarantine/release", s.handleQuarantineRelease)
	// Phishing simulation landing and training pages (unauthenticated; opaque 64-hex token).
	mux.HandleFunc("GET /phishsim/{token}", s.handlePhishSimLanding)
	mux.HandleFunc("POST /phishsim/{token}/submit", s.handlePhishSimSubmit)
	mux.HandleFunc("GET /api/v1/quarantine/summary", s.handleQuarantineSummary)
	mux.HandleFunc("GET /api/v1/quarantine/spam", s.handleQuarantineSpamList)
	mux.HandleFunc("POST /api/v1/quarantine/spam/release", s.handleQuarantineSpamRelease)
	mux.HandleFunc("POST /api/v1/quarantine/spam/delete", s.handleQuarantineSpamDelete)
	mux.HandleFunc("GET /api/v1/quarantine/av", s.handleQuarantineAVList)
	mux.HandleFunc("POST /api/v1/quarantine/av/{id}/request-release", s.handleQuarantineAVRequestRelease)
	mux.HandleFunc("POST /api/v1/mail/report-phishing", s.handleReportPhishing)
	mux.HandleFunc("POST /api/v1/mail/report-spam", s.handleReportSpam)
	mux.HandleFunc("POST /api/v1/mail/report-not-spam", s.handleReportNotSpam)
	mux.HandleFunc("GET /api/v1/mail/diagnostics", s.handleDiagnostics)
	mux.HandleFunc("GET /api/v1/mail/invite", s.handleInvite)
	mux.HandleFunc("GET /api/v1/mail/export-ics", s.handleExportICS)
	mux.HandleFunc("POST /api/v1/mail/rsvp", s.handleRSVP)
	mux.HandleFunc("POST /api/v1/mail/vote", s.handleMailVote)
	mux.HandleFunc("GET /api/v1/mail/voting-summary", s.handleGetVotingSummary)
	mux.HandleFunc("GET /api/v1/voting/policy", s.handleGetVotingPolicy)
	mux.HandleFunc("POST /api/v1/mail/remove-from-calendar", s.handleRemoveFromCalendar)
	mux.HandleFunc("POST /api/v1/mail/sender-macro", s.handleSenderMacro)
	mux.HandleFunc("GET /api/v1/mail/{folder}", s.handleMailFolder)

	// Search & threads.
	mux.HandleFunc("GET /api/v1/search", s.handleSearch)
	mux.HandleFunc("GET /api/v1/threads", s.handleThreads)

	// RFC 8058 newsletter subscriptions & one-click unsubscribe manager.
	mux.HandleFunc("GET /api/v1/subscriptions", s.handleListMailSubscriptions)
	mux.HandleFunc("POST /api/v1/subscriptions/unsubscribe", s.handleSubscriptionUnsubscribe)
	mux.HandleFunc("POST /api/v1/subscriptions/bulk-action", s.handleSubscriptionBulkAction)

	// SSRF-guarded RSS/Atom feed folders.
	mux.HandleFunc("GET /api/v1/rss/settings", s.handleGetRSSSettingsWebmail)
	mux.HandleFunc("GET /api/v1/rss/feeds", s.handleListRSSFeeds)
	mux.HandleFunc("POST /api/v1/rss/feeds", s.handleCreateRSSFeed)
	mux.HandleFunc("PUT /api/v1/rss/feeds/{id}", s.handleUpdateRSSFeed)
	mux.HandleFunc("DELETE /api/v1/rss/feeds/{id}", s.handleDeleteRSSFeed)
	mux.HandleFunc("POST /api/v1/rss/feeds/{id}/refresh", s.handleRefreshRSSFeed)
	mux.HandleFunc("POST /api/v1/rss/refresh-all", s.handleRefreshAllRSSFeeds)
	mux.HandleFunc("GET /api/v1/team-ooo/settings", s.handleGetTeamOOOSettingsWebmail)
	mux.HandleFunc("GET /api/v1/team-ooo/sources", s.handleGetTeamOOOSources)
	mux.HandleFunc("GET /api/v1/team-ooo/board", s.handleGetTeamOOOBoard)
	mux.HandleFunc("GET /api/v1/team-ooo/requests", s.handleListLeaveRequestsWebmail)
	mux.HandleFunc("POST /api/v1/team-ooo/requests", s.handleCreateLeaveRequestWebmail)
	mux.HandleFunc("POST /api/v1/team-ooo/requests/{id}/decide", s.handleDecideLeaveRequestWebmail)
	mux.HandleFunc("POST /api/v1/team-ooo/requests/{id}/cancel", s.handleCancelLeaveRequestWebmail)
	mux.HandleFunc("GET /api/v1/kanban/settings", s.handleGetKanbanSettingsWebmail)
	mux.HandleFunc("GET /api/v1/kanban/board", s.handleGetKanbanBoard)
	mux.HandleFunc("POST /api/v1/kanban/move", s.handleMoveKanbanCard)

	// Privacy remote image proxy.
	mux.HandleFunc("GET /api/v1/privacy/image-proxy", s.handlePrivacyImageProxy)

	// Disposable masked email aliases.
	mux.HandleFunc("GET /api/v1/masked-emails", s.handleListMaskedEmails)
	mux.HandleFunc("POST /api/v1/masked-emails", s.handleCreateMaskedEmail)
	mux.HandleFunc("PUT /api/v1/masked-emails/{id}", s.handleUpdateMaskedEmail)
	mux.HandleFunc("DELETE /api/v1/masked-emails/{id}", s.handleDeleteMaskedEmail)

	// Self-service alias requests routed through DomainAdmin/SystemAdmin approval.
	mux.HandleFunc("GET /api/v1/alias-requests", s.handleListAliasRequests)
	mux.HandleFunc("POST /api/v1/alias-requests", s.handleCreateAliasRequest)
	mux.HandleFunc("DELETE /api/v1/alias-requests/{id}", s.handleCancelAliasRequest)

	// Central signatures preview and Mail Merge batch jobs.
	mux.HandleFunc("GET /api/v1/signatures/central-preview", s.handleCentralSignaturePreview)
	mux.HandleFunc("GET /api/v1/mail-merge/settings", s.handleMailMergeSettings)
	mux.HandleFunc("GET /api/v1/mail-merge/sources", s.handleMailMergeSources)
	mux.HandleFunc("POST /api/v1/mail-merge/preview", s.handleMailMergePreview)
	mux.HandleFunc("POST /api/v1/mail-merge/jobs", s.handleCreateMailMergeJob)
	mux.HandleFunc("GET /api/v1/mail-merge/jobs", s.handleListMailMergeJobs)
	mux.HandleFunc("GET /api/v1/mail-merge/jobs/{id}", s.handleGetMailMergeJob)
	mux.HandleFunc("POST /api/v1/mail-merge/jobs/{id}/cancel", s.handleCancelMailMergeJob)

	// Recurring scheduled emails and fail-closed draft approval.
	mux.HandleFunc("GET /api/v1/recurring-mail/settings", s.handleRecurringMailSettings)
	mux.HandleFunc("POST /api/v1/recurring-mail/preview", s.handleRecurringMailPreview)
	mux.HandleFunc("GET /api/v1/recurring-mail/rules", s.handleListRecurringMailRules)
	mux.HandleFunc("POST /api/v1/recurring-mail/rules", s.handleCreateRecurringMailRule)
	mux.HandleFunc("GET /api/v1/recurring-mail/rules/{id}", s.handleGetRecurringMailRule)
	mux.HandleFunc("PUT /api/v1/recurring-mail/rules/{id}", s.handleUpdateRecurringMailRule)
	mux.HandleFunc("DELETE /api/v1/recurring-mail/rules/{id}", s.handleDeleteRecurringMailRule)
	mux.HandleFunc("POST /api/v1/recurring-mail/rules/{id}/pause", s.handlePauseRecurringMailRule)
	mux.HandleFunc("POST /api/v1/recurring-mail/rules/{id}/resume", s.handleResumeRecurringMailRule)
	mux.HandleFunc("POST /api/v1/recurring-mail/rules/{id}/run-now", s.handleRunNowRecurringMailRule)
	mux.HandleFunc("GET /api/v1/recurring-mail/runs", s.handleListRecurringMailRuns)
	mux.HandleFunc("POST /api/v1/recurring-mail/runs/{id}/approve", s.handleApproveRecurringMailRun)
	mux.HandleFunc("POST /api/v1/recurring-mail/runs/{id}/skip", s.handleSkipRecurringMailRun)

	// Settings, profile, preferences, signatures, templates, categories.
	mux.HandleFunc("GET /api/v1/profile", s.handleGetProfile)
	mux.HandleFunc("PUT /api/v1/profile", s.handlePutProfile)
	mux.HandleFunc("PUT /api/v1/account/prefs", s.handlePutPrefs)
	mux.HandleFunc("POST /api/v1/account/password", s.handleChangePassword)
	mux.HandleFunc("GET /api/v1/preferences", s.handleGetPreferences)
	mux.HandleFunc("PUT /api/v1/preferences", s.handlePutPreferences)
	mux.HandleFunc("GET /api/v1/settings/meeting", s.handleGetMeetingSettings)
	mux.HandleFunc("PUT /api/v1/settings/meeting", s.handlePutMeetingSettings)
	mux.HandleFunc("GET /api/v1/settings/read-receipts", s.handleGetReadReceiptSettings)
	mux.HandleFunc("PUT /api/v1/settings/read-receipts", s.handlePutReadReceiptSettings)
	mux.HandleFunc("GET /api/v1/settings/undo-send", s.handleGetUndoSendSettings)
	mux.HandleFunc("PUT /api/v1/settings/undo-send", s.handlePutUndoSendSettings)
	mux.HandleFunc("GET /api/v1/settings/forward", s.handleGetForwardSettings)
	mux.HandleFunc("PUT /api/v1/settings/forward", s.handlePutForwardSettings)
	mux.HandleFunc("GET /api/v1/categories", s.handleGetCategories)
	mux.HandleFunc("PUT /api/v1/categories", s.handlePutCategories)
	mux.HandleFunc("GET /api/v1/quick-steps", s.handleGetQuickSteps)
	mux.HandleFunc("POST /api/v1/quick-steps", s.handlePostQuickStep)
	mux.HandleFunc("PUT /api/v1/quick-steps/{id}", s.handlePutQuickStep)
	mux.HandleFunc("DELETE /api/v1/quick-steps/{id}", s.handleDeleteQuickStep)
	mux.HandleFunc("POST /api/v1/quick-steps/{id}/run", s.handleRunQuickStep)
	mux.HandleFunc("GET /api/v1/safe-senders", s.handleGetSafeSenders)
	mux.HandleFunc("PUT /api/v1/safe-senders", s.handlePutSafeSenders)
	mux.HandleFunc("GET /api/v1/recipient-rules", s.handleGetRecipientRules)
	mux.HandleFunc("POST /api/v1/recipient-rules", s.handlePostRecipientRule)
	mux.HandleFunc("DELETE /api/v1/recipient-rules", s.handleDeleteRecipientRule)
	mux.HandleFunc("GET /api/v1/signatures", s.handleGetSignatures)
	mux.HandleFunc("POST /api/v1/signatures", s.handlePostSignature)
	mux.HandleFunc("DELETE /api/v1/signatures", s.handleDeleteSignature)
	mux.HandleFunc("GET /api/v1/signature", s.handleGetSignature)
	mux.HandleFunc("PUT /api/v1/signature", s.handlePostSignature)
	mux.HandleFunc("GET /api/v1/templates", s.handleGetTemplates)
	mux.HandleFunc("POST /api/v1/templates", s.handlePostTemplate)
	mux.HandleFunc("DELETE /api/v1/templates", s.handleDeleteTemplate)
	mux.HandleFunc("POST /api/v1/templates/{id}/attachments", s.handleUploadTemplateAttachment)
	mux.HandleFunc("GET /api/v1/templates/{id}/attachments/{attID}", s.handleDownloadTemplateAttachment)
	mux.HandleFunc("DELETE /api/v1/templates/{id}/attachments/{attID}", s.handleDeleteTemplateAttachment)
	mux.HandleFunc("GET /api/v1/mailboxes", s.handleGetMailboxes)
	mux.HandleFunc("GET /api/v1/mailboxes/shared", s.handleGetSharedMailboxes)
	mux.HandleFunc("GET /api/v1/mailboxes/shared-as-owner", s.handleGetSharedAsOwner)
	mux.HandleFunc("GET /api/v1/workspaces", s.handleListWorkspaces)
	mux.HandleFunc("GET /api/v1/workspaces/{id}", s.handleGetWorkspace)
	mux.HandleFunc("PUT /api/v1/workspaces/{id}/members", s.handleSetWorkspaceMembers)
	mux.HandleFunc("PUT /api/v1/workspaces/{id}/settings", s.handleUpdateWorkspaceSettings)
	mux.HandleFunc("GET /api/v1/identities", s.handleGetIdentities)
	mux.HandleFunc("GET /api/v1/mailboxes/{owner}/{mailbox}/acl", s.handleGetACL)
	mux.HandleFunc("POST /api/v1/mailboxes/{owner}/{mailbox}/acl", s.handleSetACL)
	mux.HandleFunc("DELETE /api/v1/mailboxes/{owner}/{mailbox}/acl/{grantee}", s.handleDeleteACL)

	// Vacation / out-of-office.
	mux.HandleFunc("GET /api/v1/vacation", s.handleGetVacation)
	mux.HandleFunc("PUT /api/v1/vacation", s.handlePutVacation)
	mux.HandleFunc("DELETE /api/v1/vacation", s.handleDeleteVacation)

	// Directory (GAL autocomplete and Hierarchical Address Book).
	mux.HandleFunc("GET /api/v1/directory", s.handleDirectory)
	mux.HandleFunc("GET /api/v1/directory/hab", s.handleDirectoryHAB)

	// Folders.
	mux.HandleFunc("POST /api/v1/folders", s.handleCreateFolder)
	mux.HandleFunc("PUT /api/v1/folders/{current}", s.handleRenameFolder)
	mux.HandleFunc("DELETE /api/v1/folders/{name}", s.handleDeleteFolder)
	mux.HandleFunc("POST /api/v1/folders/{name}/empty", s.handleEmptyFolder)
	mux.HandleFunc("GET /api/v1/favorites", s.handleGetFavorites)
	mux.HandleFunc("POST /api/v1/favorites/toggle", s.handleToggleFavorite)

	// Contacts.
	mux.HandleFunc("GET /api/v1/contacts", s.handleGetContacts)
	mux.HandleFunc("GET /api/v1/contacts/export", s.handleExportContacts)
	mux.HandleFunc("POST /api/v1/contacts/import", s.handleImportContacts)
	mux.HandleFunc("POST /api/v1/contacts", s.handleCreateContact)
	mux.HandleFunc("PUT /api/v1/contacts/{id}", s.handleUpdateContact)
	mux.HandleFunc("DELETE /api/v1/contacts/{id}", s.handleDeleteContact)
	mux.HandleFunc("GET /api/v1/contacts/{id}/photo", s.handleGetContactPhoto)
	mux.HandleFunc("PUT /api/v1/contacts/{id}/photo", s.handleSetContactPhoto)
	mux.HandleFunc("DELETE /api/v1/contacts/{id}/photo", s.handleDeleteContactPhoto)
	mux.HandleFunc("GET /api/v1/contacts/{id}/vcard", s.handleExportContact)
	mux.HandleFunc("GET /api/v1/contacts/{id}/expand", s.handleExpandDistList)
	mux.HandleFunc("GET /api/v1/contacts/{id}/revisions", s.handleListContactRevisions)
	mux.HandleFunc("GET /api/v1/contacts/{id}/revisions/{revId}", s.handleGetContactRevision)
	mux.HandleFunc("POST /api/v1/contacts/{id}/revisions/{revId}/restore", s.handleRestoreContactRevision)
	mux.HandleFunc("GET /api/v1/contacts/dedup/settings", s.handleGetContactDedupSettings)
	mux.HandleFunc("POST /api/v1/contacts/dedup/scan", s.handleScanContactDuplicates)
	mux.HandleFunc("POST /api/v1/contacts/dedup/merge", s.handleMergeContactDuplicates)
	mux.HandleFunc("POST /api/v1/contacts/dedup/batch-merge", s.handleBatchMergeContactDuplicates)
	mux.HandleFunc("GET /api/v1/contacts/dedup/history", s.handleListContactMergeHistory)
	mux.HandleFunc("POST /api/v1/contacts/dedup/undo/{id}", s.handleUndoContactMerge)
	mux.HandleFunc("POST /api/v1/contacts/enrich/scan", s.handleScanContactEnrichment)
	mux.HandleFunc("POST /api/v1/contacts/enrich/apply", s.handleApplyContactEnrichment)

	// Calendar.
	mux.HandleFunc("GET /api/v1/calendar/events", s.handleGetEvents)
	mux.HandleFunc("POST /api/v1/calendar/events", s.handleCreateEvent)
	mux.HandleFunc("PUT /api/v1/calendar/events/{uid}", s.handleUpdateEvent)
	mux.HandleFunc("DELETE /api/v1/calendar/events/{uid}", s.handleDeleteEvent)
	mux.HandleFunc("GET /api/v1/calendar/events/{uid}/ics", s.handleExportEvent)
	mux.HandleFunc("GET /api/v1/calendar/events/{uid}/revisions", s.handleListEventRevisions)
	mux.HandleFunc("GET /api/v1/calendar/events/{uid}/revisions/{revId}", s.handleGetEventRevision)
	mux.HandleFunc("POST /api/v1/calendar/events/{uid}/revisions/{revId}/restore", s.handleRestoreEventRevision)
	mux.HandleFunc("PUT /api/v1/calendar/events/{uid}/occurrence", s.handleMoveOccurrence)
	mux.HandleFunc("DELETE /api/v1/calendar/events/{uid}/occurrence", s.handleDeleteOccurrence)
	mux.HandleFunc("GET /api/v1/calendar/events/{uid}/attachments", s.handleListCalendarAttachments)
	mux.HandleFunc("POST /api/v1/calendar/events/{uid}/attachments", s.handleUploadCalendarAttachment)
	mux.HandleFunc("GET /api/v1/calendar/events/{uid}/attachments/{managedId}", s.handleDownloadCalendarAttachment)
	mux.HandleFunc("DELETE /api/v1/calendar/events/{uid}/attachments/{managedId}", s.handleDeleteCalendarAttachment)
	mux.HandleFunc("GET /api/v1/calendar/calendars", s.handleGetCalendars)
	mux.HandleFunc("POST /api/v1/calendar/calendars", s.handleCreateCalendar)
	mux.HandleFunc("PATCH /api/v1/calendar/calendars/{id}", s.handleUpdateCalendar)
	mux.HandleFunc("DELETE /api/v1/calendar/calendars/{id}", s.handleDeleteCalendar)
	mux.HandleFunc("GET /api/v1/calendar/calendars/{id}/ics", s.handleExportCalendarICS)
	mux.HandleFunc("POST /api/v1/calendar/import", s.handleImportCalendar)
	mux.HandleFunc("GET /api/v1/calendar/freebusy", s.handleFreeBusy)
	mux.HandleFunc("GET /api/v1/calendar/find-time", s.handleFindTime)
	mux.HandleFunc("POST /api/v1/calendar/series-conflicts", s.handleSeriesConflicts)
	mux.HandleFunc("POST /api/v1/calendar/timezone-preview", s.handleTimezonePreview)
	mux.HandleFunc("GET /api/v1/meeting-polls", s.handleListMeetingPolls)
	mux.HandleFunc("POST /api/v1/meeting-polls", s.handleCreateMeetingPoll)
	mux.HandleFunc("GET /api/v1/meeting-polls/{id}", s.handleGetMeetingPoll)
	mux.HandleFunc("POST /api/v1/meeting-polls/{id}/slots", s.handleAddMeetingPollSlot)
	mux.HandleFunc("POST /api/v1/meeting-polls/{id}/finalize", s.handleFinalizeMeetingPoll)
	mux.HandleFunc("POST /api/v1/meeting-polls/{id}/cancel", s.handleCancelMeetingPoll)
	mux.HandleFunc("DELETE /api/v1/meeting-polls/{id}", s.handleDeleteMeetingPoll)
	mux.HandleFunc("GET /api/v1/public/polls/{token}", s.handleGetPublicPoll)
	mux.HandleFunc("POST /api/v1/public/polls/{token}/vote", s.handleSubmitPublicPollVote)
	mux.HandleFunc("GET /api/v1/calendar/subscriptions", s.handleListSubscriptions)
	mux.HandleFunc("POST /api/v1/calendar/subscriptions", s.handleCreateSubscription)
	mux.HandleFunc("PUT /api/v1/calendar/subscriptions/{id}", s.handleUpdateSubscription)
	mux.HandleFunc("DELETE /api/v1/calendar/subscriptions/{id}", s.handleDeleteSubscription)
	mux.HandleFunc("POST /api/v1/calendar/subscriptions/{id}/sync", s.handleSyncSubscription)
	mux.HandleFunc("GET /api/v1/calendar/holidays/packs", s.handleListHolidayPacks)
	mux.HandleFunc("PUT /api/v1/calendar/holidays/subscriptions", s.handleSetHolidaySubscription)
	mux.HandleFunc("GET /api/v1/calendar/holidays/packs/{code}/ics", s.handleDownloadHolidayPackICS)
	mux.HandleFunc("GET /api/v1/calendar/public-links", s.handleListPublicLinks)
	mux.HandleFunc("POST /api/v1/calendar/public-links", s.handleCreatePublicLink)
	mux.HandleFunc("PUT /api/v1/calendar/public-links/{id}", s.handleUpdatePublicLink)
	mux.HandleFunc("DELETE /api/v1/calendar/public-links/{id}", s.handleDeletePublicLink)
	mux.HandleFunc("POST /api/v1/calendar/public-links/{id}/rotate", s.handleRotatePublicLink)
	mux.HandleFunc("GET /api/v1/public/calendar/{token}", s.handleGetPublicCalendarJSON)
	mux.HandleFunc("GET /api/v1/public/calendar/{token}/ics", s.handleGetPublicCalendarICS)
	mux.HandleFunc("GET /cal/public/{file}", s.handlePublicCalendarWebOrICS)
	mux.HandleFunc("GET /api/v1/calendar/settings", s.handleGetCalendarSettings)
	mux.HandleFunc("PUT /api/v1/calendar/settings", s.handlePutCalendarSettings)
	mux.HandleFunc("GET /api/v1/settings/appearance", s.handleGetAppearanceSettings)
	mux.HandleFunc("PUT /api/v1/settings/appearance", s.handlePutAppearanceSettings)
	mux.HandleFunc("POST /api/v1/settings/reset", s.handleResetSettings)
	mux.HandleFunc("GET /api/v1/rooms", s.handleRooms)
	mux.HandleFunc("GET /api/v1/rooms/catering-catalog", s.handleListCateringCatalog)
	mux.HandleFunc("GET /api/v1/rooms/service-requests", s.handleListMyRoomServiceRequests)
	mux.HandleFunc("POST /api/v1/rooms/service-requests", s.handleCreateRoomServiceRequest)
	mux.HandleFunc("POST /api/v1/rooms/service-requests/{id}/cancel", s.handleCancelRoomServiceRequest)
	mux.HandleFunc("POST /api/v1/rooms/check-in", s.handleUserRoomCheckIn)
	mux.HandleFunc("POST /api/v1/public/rooms/{slug}/session", s.handlePublicRoomSession)
	mux.HandleFunc("GET /api/v1/public/rooms/{slug}/display", s.handlePublicRoomDisplay)
	mux.HandleFunc("POST /api/v1/public/rooms/{slug}/book-now", s.handlePublicRoomBookNow)
	mux.HandleFunc("POST /api/v1/public/rooms/{slug}/check-in", s.handlePublicRoomCheckIn)
	mux.HandleFunc("POST /api/v1/public/rooms/{slug}/end-early", s.handlePublicRoomEndEarly)
	mux.HandleFunc("POST /api/v1/public/rooms/{slug}/service-requests", s.handlePublicRoomServiceRequest)
	mux.HandleFunc("GET /api/v1/push/vapid-public-key", s.handlePushVapidKey)
	mux.HandleFunc("POST /api/v1/push/subscribe", s.handlePushSubscribe)
	mux.HandleFunc("DELETE /api/v1/push/unsubscribe", s.handlePushUnsubscribe)
	mux.HandleFunc("GET /api/v1/push/subscriptions", s.handlePushSubscriptions)
	mux.HandleFunc("GET /api/v1/mobile-push/status", s.handleMobilePushStatus)
	mux.HandleFunc("GET /api/v1/mobile-push/devices", s.handleListMobilePushDevices)
	mux.HandleFunc("POST /api/v1/mobile-push/devices", s.handleRegisterMobilePushDevice)
	mux.HandleFunc("DELETE /api/v1/mobile-push/devices/{id}", s.handleDeleteMobilePushDevice)
	mux.HandleFunc("POST /api/v1/mobile-push/devices/{id}/test", s.handleTestMobilePushDevice)

	// Tasks & notes.
	mux.HandleFunc("GET /api/v1/tasks", s.handleGetTasks)
	mux.HandleFunc("POST /api/v1/tasks", s.handleCreateTask)
	mux.HandleFunc("PUT /api/v1/tasks/{uid}", s.handleUpdateTask)
	mux.HandleFunc("DELETE /api/v1/tasks/{uid}", s.handleDeleteTask)
	mux.HandleFunc("GET /api/v1/tasks/{uid}/revisions", s.handleListTaskRevisions)
	mux.HandleFunc("GET /api/v1/tasks/{uid}/revisions/{revId}", s.handleGetTaskRevision)
	mux.HandleFunc("POST /api/v1/tasks/{uid}/revisions/{revId}/restore", s.handleRestoreTaskRevision)
	mux.HandleFunc("GET /api/v1/reminders", s.handleGetReminders)
	mux.HandleFunc("GET /api/v1/today", s.handleGetToday)
	mux.HandleFunc("POST /api/v1/reminders/{id}/dismiss", s.handleDismissReminder)
	mux.HandleFunc("POST /api/v1/reminders/{id}/snooze", s.handleSnoozeReminder)
	mux.HandleFunc("GET /api/v1/notes", s.handleGetNotes)
	mux.HandleFunc("GET /api/v1/mail/notes", s.handleGetMailNotes)
	mux.HandleFunc("POST /api/v1/mail/notes", s.handleCreateMailNote)
	mux.HandleFunc("POST /api/v1/notes", s.handleCreateNote)
	mux.HandleFunc("PUT /api/v1/notes/{id}", s.handleUpdateNote)
	mux.HandleFunc("DELETE /api/v1/notes/{id}", s.handleDeleteNote)

	// Account-level reads (empty/default until backed).
	mux.HandleFunc("GET /api/v1/sessions", s.handleSessions)
	mux.HandleFunc("DELETE /api/v1/sessions/{id}", s.handleSessionRevoke)
	mux.HandleFunc("GET /api/v1/account/security", s.handleGetSecurityCenter)
	mux.HandleFunc("PUT /api/v1/account/security/prefs", s.handlePutSecurityPrefs)
	mux.HandleFunc("POST /api/v1/account/security/alerts/dismiss", s.handleDismissSecurityAlerts)
	mux.HandleFunc("POST /api/v1/account/security/revoke-all", s.handleRevokeAllAccess)
	mux.HandleFunc("GET /api/v1/account/login-history", s.handleGetLoginHistory)
	mux.HandleFunc("GET /api/v1/delegations", s.handleGetDelegations)
	mux.HandleFunc("POST /api/v1/delegations", s.handlePostDelegation)
	mux.HandleFunc("PUT /api/v1/delegations/settings", s.handlePutDelegateSettings)
	mux.HandleFunc("DELETE /api/v1/delegations/{id}", s.handleDeleteDelegation)
	mux.HandleFunc("GET /api/v1/account/sent-copy", s.handleGetSentCopy)
	mux.HandleFunc("PUT /api/v1/account/sent-copy", s.handlePutSentCopy)
	mux.HandleFunc("GET /api/v1/scheduled", s.handleScheduled)
	mux.HandleFunc("POST /api/v1/scheduled/cancel", s.handleCancelScheduled)
	mux.HandleFunc("GET /api/v1/snoozed", s.handleListSnoozed)
	mux.HandleFunc("POST /api/v1/mail/snooze", s.handleMailSnooze)
	mux.HandleFunc("POST /api/v1/mail/unsnooze", s.handleMailUnsnooze)
	mux.HandleFunc("GET /api/v1/search-folders", s.handleGetSearchFolders)
	mux.HandleFunc("POST /api/v1/search-folders", s.handlePostSearchFolder)
	mux.HandleFunc("PUT /api/v1/search-folders/{id}", s.handlePutSearchFolder)
	mux.HandleFunc("DELETE /api/v1/search-folders/{id}", s.handleDeleteSearchFolder)
	mux.HandleFunc("GET /api/v1/search-folders/{id}/results", s.handleSearchFolderResults)

	// Public folders (per-domain hierarchy, posting, move/delete, subfolder & ACL).
	mux.HandleFunc("GET /api/v1/public-folders", s.handleGetPublicFolders)
	mux.HandleFunc("POST /api/v1/public-folders", s.handleCreatePublicFolder)
	mux.HandleFunc("PATCH /api/v1/public-folders/{fid}", s.handleRenamePublicFolder)
	mux.HandleFunc("DELETE /api/v1/public-folders/{fid}", s.handleDeletePublicFolder)
	mux.HandleFunc("GET /api/v1/public-folders/{fid}/messages", s.handlePublicFolderMessages)
	mux.HandleFunc("POST /api/v1/public-folders/{fid}/posts", s.handleCreatePublicPost)
	mux.HandleFunc("PUT /api/v1/public-folders/{fid}/messages/{uid}", s.handleUpdatePublicPost)
	mux.HandleFunc("GET /api/v1/public-folders/{fid}/messages/{uid}/revisions", s.handleListPublicPostRevisions)
	mux.HandleFunc("GET /api/v1/public-folders/{fid}/messages/{uid}/revisions/{revId}", s.handleGetPublicPostRevision)
	mux.HandleFunc("POST /api/v1/public-folders/{fid}/messages/{uid}/revisions/{revId}/restore", s.handleRestorePublicPostRevision)
	mux.HandleFunc("DELETE /api/v1/public-folders/{fid}/messages/{uid}", s.handleDeletePublicMessage)
	mux.HandleFunc("POST /api/v1/public-folders/{fid}/messages/{uid}/move", s.handleMovePublicMessage)
	mux.HandleFunc("POST /api/v1/public-folders/{fid}/messages/from-mailbox", s.handleCopyFromMailboxToPublic)
	mux.HandleFunc("GET /api/v1/public-folders/{fid}/messages/{uid}/attachment/{idx}", s.handlePublicAttachment)
	mux.HandleFunc("GET /api/v1/public-folders/{fid}/acl", s.handleGetPublicFolderACL)
	mux.HandleFunc("POST /api/v1/public-folders/{fid}/acl", s.handleSetPublicFolderACL)
	mux.HandleFunc("DELETE /api/v1/public-folders/{fid}/acl/{grantee}", s.handleDeletePublicFolderACL)
	mux.HandleFunc("GET /api/v1/public-message", s.handlePublicMessage)
	mux.HandleFunc("GET /api/v1/filters", s.handleGetFilters)
	mux.HandleFunc("POST /api/v1/filters", s.handlePostFilter)
	mux.HandleFunc("POST /api/v1/filters/to-sieve", s.handleFiltersToSieve)
	mux.HandleFunc("POST /api/v1/filters/reorder", s.handleReorderFilters)
	mux.HandleFunc("POST /api/v1/filters/run", s.handleRunFilters)
	mux.HandleFunc("POST /api/v1/filters/test", s.handleTestFilter)
	mux.HandleFunc("PUT /api/v1/filters/{id}", s.handlePutFilter)
	mux.HandleFunc("DELETE /api/v1/filters/{id}", s.handleDeleteFilter)
	mux.HandleFunc("GET /api/v1/sieve/scripts", s.handleListSieveScripts)
	mux.HandleFunc("GET /api/v1/sieve/global-scripts", s.handleListGlobalSieveScripts)
	mux.HandleFunc("GET /api/v1/sieve/scripts/{name}", s.handleGetSieveScript)
	mux.HandleFunc("PUT /api/v1/sieve/scripts/{name}", s.handlePutSieveScript)
	mux.HandleFunc("DELETE /api/v1/sieve/scripts/{name}", s.handleDeleteSieveScript)
	mux.HandleFunc("POST /api/v1/sieve/scripts/{name}/activate", s.handleActivateSieveScript)
	mux.HandleFunc("POST /api/v1/sieve/deactivate", s.handleDeactivateSieveScripts)
	mux.HandleFunc("POST /api/v1/sieve/validate", s.handleValidateSieveScript)
	mux.HandleFunc("POST /api/v1/sieve/test", s.handleTestSieveScript)
	mux.HandleFunc("POST /api/v1/sieve/to-filters", s.handleSieveToFilters)
	mux.HandleFunc("GET /api/v1/smime/certificate", s.handleGetSmimeCert)
	mux.HandleFunc("POST /api/v1/smime/certificate", s.handleUploadSmimeCert)
	mux.HandleFunc("DELETE /api/v1/smime/certificate", s.handleDeleteSmimeCert)
	mux.HandleFunc("GET /api/v1/smime/vault", s.handleGetSmimeVault)
	mux.HandleFunc("GET /api/v1/smime/recipient", s.handleRecipientCert)
	mux.HandleFunc("POST /api/v1/smime/verify-signer", s.handleVerifySmimeSigner)
	mux.HandleFunc("GET /api/v1/smime/lifecycle", s.handleGetSMIMELifecycle)
	mux.HandleFunc("POST /api/v1/smime/lifecycle/renew", s.handleRenewSMIMELifecycle)
	mux.HandleFunc("GET /api/v1/openpgp/key", s.handleGetOpenPGPKey)
	mux.HandleFunc("POST /api/v1/openpgp/key", s.handleUploadOpenPGPKey)
	mux.HandleFunc("DELETE /api/v1/openpgp/key", s.handleDeleteOpenPGPKey)
	mux.HandleFunc("POST /api/v1/openpgp/generate", s.handleGenerateOpenPGPKey)
	mux.HandleFunc("GET /api/v1/openpgp/vault", s.handleGetOpenPGPVault)
	mux.HandleFunc("GET /api/v1/openpgp/revocation", s.handleGetOpenPGPRevocation)
	mux.HandleFunc("GET /api/v1/openpgp/recipient", s.handleRecipientOpenPGP)
	mux.HandleFunc("POST /api/v1/openpgp/verify-signer", s.handleVerifyOpenPGPSigner)
	mux.HandleFunc("GET /api/v1/openpgp/keyring", s.handleListOpenPGPKeyring)
	mux.HandleFunc("POST /api/v1/openpgp/keyring", s.handlePutOpenPGPKeyring)
	mux.HandleFunc("DELETE /api/v1/openpgp/keyring", s.handleDeleteOpenPGPKeyring)
	mux.HandleFunc("PUT /api/v1/openpgp/autocrypt/settings", s.handleUpdateAutocryptSettings)
	mux.HandleFunc("GET /api/v1/openpgp/autocrypt/peers", s.handleListAutocryptPeers)
	mux.HandleFunc("DELETE /api/v1/openpgp/autocrypt/peers", s.handleDeleteAutocryptPeer)
	mux.HandleFunc("POST /api/v1/openpgp/autocrypt/recommend", s.handleRecommendAutocrypt)
	mux.HandleFunc("POST /api/v1/openpgp/autocrypt/gossip", s.handleIngestAutocryptGossip)
	mux.HandleFunc("GET /.well-known/openpgpkey/", s.handleWKD)
	mux.HandleFunc("GET /pks/lookup", s.handleHKPLookup)
	mux.HandleFunc("GET /.well-known/pks/lookup", s.handleHKPLookup)
	mux.HandleFunc("POST /pks/add", s.handleHKPAdd)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.handleOAuthMetadata)
	mux.HandleFunc("GET /.well-known/openid-configuration", s.handleOAuthMetadata)
	mux.HandleFunc("GET /.well-known/jwks.json", s.handleOAuthJWKS)
	mux.HandleFunc("GET /oauth2/authorize", s.handleOAuthAuthorize)
	mux.HandleFunc("POST /oauth2/token", s.handleOAuthToken)
	mux.HandleFunc("POST /oauth2/revoke", s.handleOAuthRevoke)
	mux.HandleFunc("GET /oauth2/userinfo", s.handleOAuthUserInfo)
	mux.HandleFunc("GET /api/v1/oauth/consent", s.handleOAuthConsentInfo)
	mux.HandleFunc("POST /api/v1/oauth/consent", s.handleOAuthConsentSubmit)
	mux.HandleFunc("GET /api/v1/account/oauth-grants", s.handleOAuthGrantList)
	mux.HandleFunc("DELETE /api/v1/account/oauth-grants/{id}", s.handleOAuthGrantRevoke)
	mux.HandleFunc("GET /api/v1/account/mcp/settings", s.handleUserMCPSettings)
	mux.HandleFunc("GET /api/v1/account/mcp/tokens", s.handleUserMCPTokenList)
	mux.HandleFunc("POST /api/v1/account/mcp/tokens", s.handleUserMCPTokenCreate)
	mux.HandleFunc("DELETE /api/v1/account/mcp/tokens/{id}", s.handleUserMCPTokenDelete)
	mux.HandleFunc("GET /api/v1/account/mcp/audit", s.handleUserMCPAuditList)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.handleOAuthProtectedResource)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp/user", s.handleOAuthProtectedResource)
	userMCPHandler := s.handleUserMCP()
	mux.Handle("POST /mcp/user", userMCPHandler)
	mux.Handle("GET /mcp/user", userMCPHandler)
	mux.Handle("DELETE /mcp/user", userMCPHandler)
	mux.HandleFunc("GET /api/v1/branding", s.handleBranding)
	mux.HandleFunc("GET /api/v1/branding/assets/{scope}/{id}/{kind}", s.handleBrandingAsset)
	mux.HandleFunc("GET /api/v1/status/banner", s.handleStatusBanner)
	mux.HandleFunc("GET /manifest.webmanifest", s.handleManifest)
	mux.HandleFunc("GET /api/v1/avatar", s.handleGetAvatar)
	mux.HandleFunc("PUT /api/v1/profile/avatar", s.handlePutAvatar)
	mux.HandleFunc("DELETE /api/v1/profile/avatar", s.handleDeleteAvatar)
	mux.HandleFunc("GET /api/v1/events", s.handleEvents)
	mux.HandleFunc("POST /api/v1/transactional/send", s.handleTransactionalSend)

	// Everything else under the API is not implemented yet: return a benign empty
	// body (logged) so the SPA degrades instead of hard-failing during the port.
	mux.HandleFunc("/api/v1/", s.handleStub)
	s.apiMux = mux
	if s.dist != nil {
		mux.Handle("/", s.dist)
	}
	// The second-factor gate runs OUTSIDE the forced-change one: a session that
	// has not finished logging in must not reach even the remediation endpoints.
	return securityHeaders(noStoreAPI(boundBody(s.gateSecondFactor(s.gateForcedPasswordChange(mux)))))
}

// noStoreAPI marks every API response uncacheable. Nearly all of them carry the
// caller's mail: a body, an attachment, a raw .eml, a header block, a zip. Without
// a directive the browser is free to keep any of that in its disk cache and its
// back/forward cache, so a later user of the same profile, or anyone recovering
// the disk, can read mail from a session that ended.
//
// It sets the header before the handler runs, so a handler with a deliberate
// caching policy (the avatar's short private cache) still overrides it, and it
// covers the API only: the SPA's own static assets keep the long-lived caching
// that makes them worth serving from a bundle.
func noStoreAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// securityHeaders stamps clickjacking and MIME-sniffing defences on every
// response. X-Frame-Options: DENY and the frame-ancestors CSP both forbid
// embedding the webmail (SPA or any endpoint) in an attacker's iframe: belt and
// braces, since older browsers honour only the former and modern ones only the
// latter. X-Content-Type-Options: nosniff stops a browser from second-guessing a
// declared Content-Type, which matters most for attachment downloads served from
// this same origin.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("Reporting-Endpoints", `hermex-csp="/_reports/csp"`)
		h.Set("Content-Security-Policy", "frame-ancestors 'none'; report-to hermex-csp")
		h.Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

// forcedChangeAllowed reports whether a path stays reachable while the session user
// must change their password: the auth probes and the change endpoint itself, so
// the user can log in, read their state, change the password, and log out.
func forcedChangeAllowed(path string) bool {
	if strings.HasPrefix(path, "/api/v1/auth/sso/") ||
		strings.HasPrefix(path, "/api/v1/public/") ||
		strings.HasPrefix(path, "/api/v1/branding/assets/") ||
		path == "/api/v1/branding" ||
		path == "/api/v1/status/banner" {
		return true
	}
	switch path {
	case "/api/v1/auth/login", "/api/v1/auth/logout", "/api/v1/auth/me", "/api/v1/account/password":
		return true
	}
	return false
}

// mustChangePassword reports whether the session user is flagged for a forced
// password change. A directory without the GetUser capability has no such flag
// and never gates. A directory that has it but fails to answer returns the
// error, so the gate refuses: answering "not flagged" would admit a flagged
// session while the directory is down.
func (s *Server) mustChangePassword(email string) (bool, error) {
	rd, ok := s.auth.(userLocaleReader)
	if !ok {
		return false, nil
	}
	u, found, err := rd.GetUser(email)
	if err != nil {
		return false, err
	}
	return found && u.MustChangePassword, nil
}

// gateForcedPasswordChange refuses every API call except the remediation allowlist
// while the session user must change their password. Without it the SPA's redirect
// to the forced-change screen would be cosmetic: a flagged session could call the
// data API directly with its cookie and bypass the change. Unauthenticated and
// non-API requests pass through untouched (the handlers enforce their own auth).
func (s *Server) gateForcedPasswordChange(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/") && !forcedChangeAllowed(r.URL.Path) {
			if c, ok := s.session(r); ok {
				must, err := s.mustChangePassword(c.Email)
				if err != nil {
					logError("forced-change-lookup", err, logging.Fields{"user": c.Email})
					writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "account state unavailable"})
					return
				}
				if must {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "password change required"})
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// webLoginAllowed reports whether the account may sign in to webmail, from the
// web service privilege the admin panel exposes per user. Every other transport
// already honours its own privilege (IMAP/POP3, SMTP submission, ActiveSync,
// DAV), so without this the panel's Web switch was the one that did nothing.
// A directory that does not expose privileges admits the login, matching
// passwordChangeAllowed.
func (s *Server) webLoginAllowed(user string) bool {
	pr, ok := s.auth.(interface {
		Privileges(string) (directory.ServicePrivileges, bool)
	})
	if !ok {
		return true
	}
	privs, known := pr.Privileges(user)
	return known && privs.Web
}

// authenticateForChange verifies credentials for the webmail remediation flow
// (login + current-password check), admitting an account that must change its
// password so it can reach the forced-change screen. It falls back to the strict
// Authenticate when the directory does not expose the lenient capability.
func (s *Server) authenticateForChange(user, password string) (string, bool) {
	if a, ok := s.auth.(interface {
		AuthenticateAllowingPasswordChange(user, password string) (string, bool)
	}); ok {
		return a.AuthenticateAllowingPasswordChange(user, password)
	}
	return s.auth.Authenticate(user, password)
}

// decodeJSON decodes the request body into v.
func decodeJSON(r *http.Request, v any) error {
	return json.NewDecoder(r.Body).Decode(v)
}

// openStore authenticates the request and opens the caller's mailbox store,
// writing the error response and reporting false on failure. The caller closes
// the returned store.
func (s *Server) openStore(w http.ResponseWriter, r *http.Request) (*objectstore.Store, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return nil, false
	}
	return openSessionStore(w, c)
}

// openStoreSession is openStore for a handler that also needs the caller's
// session claims.
func (s *Server) openStoreSession(w http.ResponseWriter, r *http.Request) (*objectstore.Store, sessionClaims, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return nil, sessionClaims{}, false
	}
	st, ok := openSessionStore(w, c)
	return st, c, ok
}

// openSessionStore opens the mailbox of an authenticated session, answering the
// client itself when it cannot.
func openSessionStore(w http.ResponseWriter, c sessionClaims) (*objectstore.Store, bool) {
	st, err := objectstore.OpenExisting(c.Mailbox)
	if err != nil {
		logError("open-store", err, logging.Fields{"user": c.Email})
		// The client is told only that the mailbox is unavailable, so this line is
		// the operator's only trace of why. A store that will not open is an
		// infrastructure fault (a corrupt database, a failing disk, a held lock),
		// exactly the class that cannot be diagnosed from the status alone.
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "mailbox unavailable"})
		return nil, false
	}
	return st, true
}

// session reads and verifies the session cookie, or returns the authenticated
// identity injected by an in-process /mcp/user dispatch.
func (s *Server) session(r *http.Request) (sessionClaims, bool) {
	if ic, ok := r.Context().Value(userMCPInternalKey{}).(sessionClaims); ok && ic.Email != "" {
		serve.SetUser(r, ic.Email)
		return ic, true
	}
	ck, err := r.Cookie(sessionCookie)
	if err != nil {
		return sessionClaims{}, false
	}
	c, err := verifyToken(s.secret, ck.Value, time.Now())
	if err != nil {
		return sessionClaims{}, false
	}
	if !s.sessionActive(c) {
		return sessionClaims{}, false
	}
	// Webmail authenticates with a cookie, so the access log has no Basic header to
	// read; report the account here, where every authenticated handler passes.
	serve.SetUser(r, c.Email)
	return c, true
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	// A login carries no session yet, so the access log would otherwise record the
	// one request that matters most to an auditor, a failed sign-in, with no account
	// at all. Reported from the claimed address, before it is verified.
	serve.SetUser(r, req.Email)
	// Throttle online guessing on both axes. The account axis blunts
	// credential-stuffing against one mailbox; the address axis blunts one host
	// spraying a password across the whole directory, which an account axis alone
	// never sees. The address is the forwarded client, not the raw connection:
	// behind the gateway every request otherwise carries the same proxy address.
	addr := serve.ClientAddr(r)
	if !s.limiter.Allowed(addr, req.Email) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts, try again later"})
		return
	}
	if dis, err := s.isWebmailPasswordDisabled(req.Email); err == nil && dis {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "password login is disabled; sign in with SSO"})
		return
	}
	// Login admits an account that must change its password so it can reach the
	// forced-change screen; the per-request gate then confines it to the
	// remediation allowlist until the change clears the flag.
	mbox, ok := s.authenticateForChange(req.Email, req.Password)
	if !ok {
		s.recordWebmailLogin(r, req.Email, "password", directory.LoginOutcomeFailure)
		s.limiter.Fail(addr, req.Email)
		s.noteWebUserEnum(addr, req.Email)
		ipdefense.Tarpit("webmail", directory.IPDefenseKindAuthFail, addr)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	s.limiter.Succeed(addr, req.Email)
	loginUser := s.canonicalLoginUser(req.Email)
	// The credentials are right; the account may still be barred from this service.
	// Checked here, after the throttle is cleared, so a correct password is never
	// counted as a guess, and before any token is minted or session recorded, so a
	// barred account leaves nothing behind. 403 rather than 401: the identity is
	// established, the authorization is not.
	s.finishWebmailPasswordLogin(w, r, addr, loginUser, mbox)
}

func (s *Server) noteWebUserEnum(addr, email string) {
	lookup, ok := s.auth.(interface {
		UserID(string) (int64, bool, error)
	})
	if !ok {
		return
	}
	if _, found, err := lookup.UserID(email); err == nil && !found {
		ipdefense.RecordFailure(directory.IPDefenseKindWebUserEnum, "webmail", addr, email)
	}
}

func (s *Server) finishWebmailPasswordLogin(w http.ResponseWriter, r *http.Request, addr, loginUser, mbox string) {
	if !s.webLoginAllowed(loginUser) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "webmail access is disabled for this account"})
		return
	}
	caDec := directory.CheckConditionalAccess(s.auth, directory.ConditionalAccessInput{
		User: loginUser, Protocol: "webmail", AuthMethod: "password", ClientIP: addr, Stage: "password_precheck",
	})
	if !caDec.Allowed {
		s.recordWebmailLogin(r, loginUser, "password", directory.LoginOutcomeFailure)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "access denied by conditional access policy", "reason": caDec.Reason})
		return
	}
	enrolled, err := s.secondFactorEnabled(loginUser)
	if err != nil {
		logError("second-factor-check", err, logging.Fields{"user": loginUser})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if enrolled || caDec.RequireStepUp != "" {
		s.issuePendingSession(w, r, loginUser, mbox)
		return
	}
	s.issueSession(w, r, loginUser, mbox)
}

func (s *Server) canonicalLoginUser(raw string) string {
	type canonicalAccountResolver interface {
		CanonicalAccount(login string) (string, bool)
	}
	if r, ok := s.auth.(canonicalAccountResolver); ok {
		if canon, found := r.CanonicalAccount(raw); found && canon != "" {
			return canon
		}
	}
	return raw
}

// setSessionCookie writes the session cookie for a minted token.
func (s *Server) setSessionCookie(w http.ResponseWriter, tok string, exp time.Time) {
	// #nosec G124 -- Secure tracks the deployment: set whenever the server serves TLS, cleared only for a plain-HTTP dev run
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secure,
		SameSite: http.SameSiteLaxMode,
		Expires:  exp,
	})
}

// issuePendingSession answers a password that was right for an account that also
// carries a second factor. The cookie authenticates nothing but the code prompt.
func (s *Server) issuePendingSession(w http.ResponseWriter, r *http.Request, email, mbox string) {
	exp := time.Now().Add(pendingTTL)
	tok, err := mintToken(s.secret, sessionClaims{Email: email, Mailbox: mbox, Pending: true, Exp: exp.Unix()})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	hasTOTP, hasWebAuthn, otherRP, err := s.resolveWebAuthnFlags(r, email)
	if err != nil {
		hasTOTP, hasWebAuthn, otherRP = true, false, false
	}
	s.setSessionCookie(w, tok, exp)
	writeJSON(w, http.StatusOK, map[string]any{
		"secondFactorRequired": true,
		"expiresIn":            int(pendingTTL.Seconds()),
		"hasTotp":              hasTOTP,
		"hasWebauthn":          hasWebAuthn,
		"otherRpWebauthn":      otherRP,
	})
}

// issueSession mints the full session cookie and records the session. It is the
// one place a session begins, so the login path and the second-factor path
// cannot drift in what they set.
func (s *Server) issueSession(w http.ResponseWriter, r *http.Request, email, mbox string) {
	s.issueSessionMethod(w, r, email, mbox, "password")
}

func (s *Server) issueSessionMethod(w http.ResponseWriter, r *http.Request, email, mbox, authMethod string) {
	now := time.Now()
	exp := now.Add(sessionTTL)
	jti, err := newJTI()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	tok, err := mintToken(s.secret, sessionClaims{Email: email, Mailbox: mbox, Jti: jti, Exp: exp.Unix()})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	// Record the session so the user can list and revoke it; best-effort, so a store
	// error is logged but never fails the login (the token still authenticates).
	if err := s.recordLoginSession(r, email, jti, now, exp); err != nil {
		logError("record-login-session", err, logging.Fields{"user": email})
	}
	s.recordWebmailLogin(r, email, authMethod, directory.LoginOutcomeSuccess)
	s.setSessionCookie(w, tok, exp)
	writeJSON(w, http.StatusOK, map[string]any{"expiresIn": int(sessionTTL.Seconds())})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	logoutURL := ""
	// Revoke the server-side session so the cleared token cannot be replayed.
	if c, ok := s.session(r); ok {
		logoutURL = s.resolveSSOLogoutURL(r, c.Jti)
		s.revokeCurrentSession(c)
	}
	s.clearBrowserSessionCookies(w)
	out := map[string]any{"ok": true}
	if logoutURL != "" {
		out["logout_url"] = logoutURL
	}
	writeJSON(w, http.StatusOK, out)
}

// handleMe is the always-200 session probe the SPA calls on load.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
		return
	}
	// A pending session has cleared the password only. It is told so and nothing
	// else, because the mailbox it would describe is exactly what the second
	// factor is still standing in front of.
	if c.Pending {
		hasTOTP, hasWebAuthn, otherRP, sfErr := s.resolveWebAuthnFlags(r, c.Email)
		if sfErr != nil {
			hasTOTP, hasWebAuthn, otherRP = true, false, false
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated":          true,
			"email":                  c.Email,
			"second_factor_required": true,
			"has_totp":               hasTOTP,
			"has_webauthn":           hasWebAuthn,
			"other_rp_webauthn":      otherRP,
		})
		return
	}
	hasAvatar, onboarded := false, false
	if st, err := objectstore.OpenExisting(c.Mailbox); err == nil {
		photo, err := st.UserPhoto()
		if err != nil {
			logError("avatar-read", err, logging.Fields{})
		}
		hasAvatar = photo != nil
		onboarded = onboardedFlag(st)
		closeStore(st)
	}
	// Timezone + locale come from the directory so the SPA restores the chosen
	// zone on reload instead of clearing it; empty means follow-the-device.
	// must_change_password gates the SPA into a forced password-change screen.
	timezone, locale, mustChange := "", "", false
	if rd, ok := s.auth.(userLocaleReader); ok {
		if u, found, err := rd.GetUser(c.Email); err == nil && found {
			timezone, locale, mustChange = u.Timezone, u.Lang, u.MustChangePassword
		}
	}
	me := map[string]any{
		"authenticated":        true,
		"email":                c.Email,
		"isAdmin":              false,
		"has_avatar":           hasAvatar,
		"onboarded":            onboarded,
		"timezone":             timezone,
		"locale":               locale,
		"must_change_password": mustChange,
	}
	// The theme and the welcome banner are the preferences the admin panel shares;
	// a directory that cannot answer leaves them out and the SPA keeps its cookies.
	if p, ok := s.callerPrefs(c.Email); ok {
		me["theme"], me["show_welcome_banner"], me["high_contrast"] = p.Theme, p.ShowWelcome, p.HighContrast
	}
	writeJSON(w, http.StatusOK, me)
}

// mailJSON is the SPA's Mail shape (camelCase) for a folder-listing row.
type mailJSON struct {
	ID             string   `json:"id"`
	From           string   `json:"from"`
	FromName       string   `json:"fromName"`
	Subject        string   `json:"subject"`
	Preview        string   `json:"preview"`
	Snippet        string   `json:"snippet,omitempty"`
	HighlightTerms []string `json:"highlightTerms,omitempty"`
	Date           string   `json:"date"`
	Read           bool     `json:"read"`
	Starred        bool     `json:"starred"`
	Folder         string   `json:"folder"`
	HasAttachments bool     `json:"hasAttachments"`
	Size           int      `json:"size"`
	Labels         []string `json:"labels,omitempty"`
	Creator        string   `json:"creator,omitempty"`
	MessageClass   string   `json:"messageClass,omitempty"`
	CanEdit        bool     `json:"canEdit,omitempty"`
	CanDelete      bool     `json:"canDelete,omitempty"`
	PolicyTag      string   `json:"policyTag,omitempty"`
	RetentionDays  int32    `json:"retentionDays,omitempty"`
	RetentionDate  string   `json:"retentionDate,omitempty"`
	ArchiveTag     string   `json:"archiveTag,omitempty"`
	ArchiveDate    string   `json:"archiveDate,omitempty"`
	External       bool     `json:"external,omitempty"`
	BECAlert       string   `json:"becAlert,omitempty"`
	BECReason      string   `json:"becReason,omitempty"`
	ETag           string   `json:"etag,omitempty"`
	ChangeKey      string   `json:"changeKey,omitempty"`
}

// folderFID maps the SPA's folder slugs to well-known private folder ids.
func folderFID(slug string) (int64, bool) {
	switch slug {
	case "inbox":
		return mapi.PrivateFIDInbox, true
	case "sent":
		return mapi.PrivateFIDSentItems, true
	case "drafts":
		return mapi.PrivateFIDDraft, true
	case "trash":
		return mapi.PrivateFIDDeletedItems, true
	case "spam", "junk":
		return mapi.PrivateFIDJunk, true
	case "archive":
		return mapi.PrivateFIDArchive, true
	case "snoozed":
		return mapi.PrivateFIDSnoozed, true
	default:
		return 0, false
	}
}

func (s *Server) handleMailFolder(w http.ResponseWriter, r *http.Request) {
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	fid, ok := resolveFolder(mb.st, r.PathValue("folder"))
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"emails": []mailJSON{}})
		return
	}
	folder := slugOf(fid)
	if !mb.readAllowed(fid) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	// Filter, sort and paginate in the query, so a page turn costs the page and
	// not the folder: reading every row and sorting it in memory made an inbox
	// request scale with how long the account had existed. The SPA receives one
	// already-ordered page plus the matching total (for the pager) and the
	// folder's unread count (for the badge).
	q := r.URL.Query()
	opt := objectstore.ListOptions{
		Unread:  q.Get("filter") == "unread",
		Flagged: q.Get("filter") == "starred",
		Sort:    objectstore.SortKey(q.Get("sort")),
		Desc:    q.Get("dir") != "asc",
	}
	// Pagination is opt-in: a caller that sends no pageSize (e.g. the sent/drafts
	// pages) still gets the whole sorted/filtered folder.
	if ps := q.Get("pageSize"); ps != "" {
		opt.Limit = atoiOr(ps, 50)
		if opt.Limit < 1 || opt.Limit > 200 {
			opt.Limit = 50
		}
		opt.Offset = max(atoiOr(q.Get("page"), 0), 0) * opt.Limit
	}
	page, err := mb.st.ListMessagesPage(fid, opt)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "list failed"})
		return
	}
	visible := mb.filterPrivateMessages(page.Messages)
	total := max(page.Total-(len(page.Messages)-len(visible)), 0)
	writeJSON(w, http.StatusOK, map[string]any{
		"emails": labelledRows(mb.st, folder, visible),
		"total":  total,
		"unread": page.Unread,
	})
}

// labelledRows projects a page of stored messages onto mail rows carrying their
// labels. The labels of the whole page come from one batch read. A failed read is
// recorded and the rows are served without labels, because a list the user cannot
// open is worse than one missing its labels.
func labelledRows(st *objectstore.Store, folder string, msgs []objectstore.MessageInfo) []mailJSON {
	ids := make([]int64, 0, len(msgs))
	for _, m := range msgs {
		ids = append(ids, m.ID)
	}
	labels, err := st.CategoriesOf(ids)
	if err != nil {
		st.LogSwallowedError("mail.list_labels", err)
	}
	secFlags, sErr := st.SecurityFlagsOf(ids)
	if sErr != nil {
		st.LogSwallowedError("mail.list_security_flags", sErr)
	}
	rows := make([]mailJSON, 0, len(msgs))
	for _, m := range msgs {
		row := mailRow(folder, m)
		row.Labels = labels[m.ID]
		if sf, ok := secFlags[m.ID]; ok {
			row.External = sf.External
			row.BECAlert = sf.BECAlert
			row.BECReason = sf.BECReason
		}
		applyRowRetention(&row, st, m.ID)
		rows = append(rows, row)
	}
	return rows
}

// mailRow projects a stored message onto the SPA's mail row shape.
func mailRow(folder string, m objectstore.MessageInfo) mailJSON {
	return mailJSON{
		ID:       messageID(folder, m.UID),
		From:     m.Sender,
		FromName: m.Sender,
		Subject:  m.Subject,
		// Both come off the index row, so a page of rows costs no message reads.
		Preview:        m.Preview,
		HasAttachments: m.HasAttachments,
		Date:           m.InternalDate.Format(time.RFC3339),
		Read:           m.Flags&objectstore.FlagSeen != 0,
		Starred:        m.Flags&objectstore.FlagFlagged != 0,
		Folder:         folder,
		Size:           int(m.Size),
	}
}

// atoiOr parses s as an int, returning def on any parse error.
func atoiOr(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}

// handleStub answers not-yet-implemented API calls with an empty body so the SPA
// degrades gracefully. The path is logged so the port can track what is still
// missing.
func (s *Server) handleStub(w http.ResponseWriter, r *http.Request) {
	// Both values go through logSafe, which drops every C0 character and DEL and
	// bounds the length. The scanner cannot follow a sanitizer that is not one of
	// the standard library's, so it is told here rather than by disabling the rule.
	// #nosec G706
	log.Printf("webmailapi: unimplemented %s %s", logSafe(r.Method), logSafe(r.URL.Path))
	writeJSON(w, http.StatusOK, map[string]any{})
}

// writeJSON writes v as a JSON response with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// The status is already sent, so an encode or write failure cannot be
	// answered; it is recorded.
	if err := json.NewEncoder(w).Encode(v); err != nil {
		logError("response-encode", err, logging.Fields{"status": status})
	}
}
