package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/doctor"
	"hermex/internal/serve"
)

// OperatorHooks provides direct store/maintenance callbacks for CLI-parity MCP
// tools that operate on disk mailboxes or directory schema outside HTTP routes.
type OperatorHooks struct {
	EnsureSchema       func() error
	ExportDKIM         func(domain string) (string, error)
	ProvisionMailboxes func() (int, error)
	CheckMailbox       func(target string, repair, recover bool) (string, error)
	SweepContent       func(email string) (string, error)
	PruneEML           func(target string, days int) (string, error)
	BackfillPreviews   func(target string) (string, error)
	BackfillSearch     func(target string, rebuild bool) (string, error)
	MoveMail           func(email, srcFolder, dstFolder string, uids []uint32, copyOnly bool) (string, error)
	BackupMail         func(target, destDir string) (string, error)
	BackupDB           func(includeLogs bool, output string) (string, error)
	RunMRM             func(actor string, dryRun *bool) (directory.MRMRun, error)
	Doctor             func(ctx context.Context, opts doctor.Options, dnsCheck doctor.DNSCheckFunc) (doctor.Report, error)
}

type mcpInternalKey struct{}
type mcpSessionKey struct{}
type mcpAPICalledKey struct{}

type mcpAPICalledMarker struct {
	called atomic.Bool
}

type mcpInternalCall struct {
	claims        claims
	readOnly      bool
	tokenID       int64
	tokenName     string
	remoteIP      string
	correlationID string
}

type mcpSession struct {
	srv           *Server
	auth          directory.MCPTokenAuth
	perms         []directory.Permission
	readOnly      bool
	remoteIP      string
	correlationID string
}

type accessTier int

const (
	tierAnyAdmin accessTier = iota
	tierDomainRead
	tierDomainWrite
	tierOrgOrDomainRead
	tierOrgOrDomainWrite
	tierSystemRead
	tierSystemWrite
	tierPurge
	tierResetPasswd
	tierDiscovery
	tierComplianceRead
	tierComplianceWrite
	tierComplianceSystemRead
	tierComplianceSystemWrite
	tierHoldRead
	tierHoldWrite
	tierAuditRead
	tierAuditVerify
	tierQueueRead
	tierQueueWrite
	tierQuarantineRead
	tierQuarantineSystemRead
	tierQuarantineWrite
	tierQuarantineSystemWrite
	tierBackupRead
	tierBackupWrite
	tierMessageTraceRead
	tierMessageTraceSystemRead
	tierZAPRead
	tierZAPWrite
	tierZAPSystemRead
	tierAntiBECRead
	tierAntiBECWrite
	tierUserSupportRead
)

func hasAnyDomainWrite(perms []directory.Permission) bool {
	if hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermDomainAdmin, "*") {
		return true
	}
	for _, p := range perms {
		if p.Name == directory.PermDomainAdmin {
			return true
		}
	}
	return false
}

func hasAnyDomainRead(perms []directory.Permission) bool {
	if hasAnyDomainWrite(perms) || hasPerm(perms, directory.PermSystemAdminRO, "") || hasPerm(perms, directory.PermDomainAdminRO, "*") {
		return true
	}
	for _, p := range perms {
		if p.Name == directory.PermDomainAdminRO {
			return true
		}
	}
	return false
}

var tierChecks = map[accessTier]func([]directory.Permission) bool{
	tierAnyAdmin:    hasPanelAccessInPerms,
	tierDomainRead:  hasAnyDomainRead,
	tierDomainWrite: hasAnyDomainWrite,
	tierOrgOrDomainRead: func(perms []directory.Permission) bool {
		return hasAnyDomainRead(perms) || hasPermNamed(perms, directory.PermOrgAdmin)
	},
	tierOrgOrDomainWrite: func(perms []directory.Permission) bool {
		return hasAnyDomainWrite(perms) || hasPermNamed(perms, directory.PermOrgAdmin)
	},
	tierSystemRead: func(perms []directory.Permission) bool {
		return hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermSystemAdminRO, "")
	},
	tierSystemWrite: func(perms []directory.Permission) bool {
		return hasPerm(perms, directory.PermSystemAdmin, "")
	},
	tierPurge: func(perms []directory.Permission) bool {
		return hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermDomainPurge, "")
	},
	tierResetPasswd: func(perms []directory.Permission) bool {
		return hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermResetPasswd, "") || hasAnyDomainWrite(perms)
	},
	tierDiscovery: func(perms []directory.Permission) bool {
		return hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermDiscoveryManagement, "")
	},
	tierComplianceRead: func(perms []directory.Permission) bool {
		return hasAnyDomainRead(perms) || hasPermNamed(perms, directory.PermOrgAdmin) || hasPerm(perms, directory.PermComplianceAdmin, "")
	},
	tierComplianceWrite: func(perms []directory.Permission) bool {
		return hasAnyDomainWrite(perms) || hasPermNamed(perms, directory.PermOrgAdmin) || hasPerm(perms, directory.PermComplianceAdmin, "")
	},
	tierComplianceSystemRead: func(perms []directory.Permission) bool {
		return hasSystemRead(perms) || hasPerm(perms, directory.PermComplianceAdmin, "")
	},
	tierComplianceSystemWrite: func(perms []directory.Permission) bool {
		return hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermComplianceAdmin, "")
	},
	tierHoldRead: func(perms []directory.Permission) bool {
		return hasAnyDomainRead(perms) || hasPermNamed(perms, directory.PermOrgAdmin) ||
			hasPerm(perms, directory.PermComplianceAdmin, "") || hasPerm(perms, directory.PermDiscoveryManagement, "")
	},
	tierHoldWrite: func(perms []directory.Permission) bool {
		return hasAnyDomainWrite(perms) || hasPermNamed(perms, directory.PermOrgAdmin) ||
			hasPerm(perms, directory.PermComplianceAdmin, "") || hasPerm(perms, directory.PermDiscoveryManagement, "")
	},
	tierAuditRead: func(perms []directory.Permission) bool {
		return hasAnyDomainRead(perms) || hasPermNamed(perms, directory.PermOrgAdmin) || hasPerm(perms, directory.PermAuditReader, "")
	},
	tierAuditVerify: func(perms []directory.Permission) bool {
		return hasSystemRead(perms) || hasPerm(perms, directory.PermAuditReader, "")
	},
	tierQueueRead: func(perms []directory.Permission) bool {
		return hasSystemRead(perms) || hasPerm(perms, directory.PermQueueOperator, "")
	},
	tierQueueWrite: func(perms []directory.Permission) bool {
		return hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermQueueOperator, "")
	},
	tierQuarantineRead: func(perms []directory.Permission) bool {
		return hasAnyDomainRead(perms) || hasPermNamed(perms, directory.PermOrgAdmin) || hasPerm(perms, directory.PermQuarantineOperator, "")
	},
	tierQuarantineSystemRead: func(perms []directory.Permission) bool {
		return hasSystemRead(perms) || hasPerm(perms, directory.PermQuarantineOperator, "")
	},
	tierQuarantineWrite: func(perms []directory.Permission) bool {
		return hasAnyDomainWrite(perms) || hasPerm(perms, directory.PermQuarantineOperator, "")
	},
	tierQuarantineSystemWrite: func(perms []directory.Permission) bool {
		return hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermQuarantineOperator, "")
	},
	tierBackupRead: func(perms []directory.Permission) bool {
		return hasSystemRead(perms) || hasPerm(perms, directory.PermBackupOperator, "")
	},
	tierBackupWrite: func(perms []directory.Permission) bool {
		return hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermBackupOperator, "")
	},
	tierMessageTraceRead: func(perms []directory.Permission) bool {
		return hasAnyDomainRead(perms) || hasPermNamed(perms, directory.PermOrgAdmin) ||
			hasPerm(perms, directory.PermQueueOperator, "") ||
			hasPerm(perms, directory.PermComplianceAdmin, "") ||
			hasPerm(perms, directory.PermAuditReader, "")
	},
	tierMessageTraceSystemRead: func(perms []directory.Permission) bool {
		return hasSystemRead(perms) ||
			hasPerm(perms, directory.PermQueueOperator, "") ||
			hasPerm(perms, directory.PermComplianceAdmin, "") ||
			hasPerm(perms, directory.PermAuditReader, "")
	},
	tierZAPRead: func(perms []directory.Permission) bool {
		return hasAnyDomainRead(perms) || hasPermNamed(perms, directory.PermOrgAdmin) ||
			hasPerm(perms, directory.PermQuarantineOperator, "") ||
			hasPerm(perms, directory.PermComplianceAdmin, "") ||
			hasPerm(perms, directory.PermAuditReader, "")
	},
	tierZAPWrite: func(perms []directory.Permission) bool {
		return hasAnyDomainWrite(perms) || hasPermNamed(perms, directory.PermOrgAdmin) ||
			hasPerm(perms, directory.PermQuarantineOperator, "")
	},
	tierZAPSystemRead: func(perms []directory.Permission) bool {
		return hasSystemRead(perms) ||
			hasPerm(perms, directory.PermQuarantineOperator, "") ||
			hasPerm(perms, directory.PermComplianceAdmin, "") ||
			hasPerm(perms, directory.PermAuditReader, "")
	},
	tierAntiBECRead: func(perms []directory.Permission) bool {
		return hasAnyDomainRead(perms) || hasPermNamed(perms, directory.PermOrgAdmin) ||
			hasPerm(perms, directory.PermComplianceAdmin, "") ||
			hasPerm(perms, directory.PermQuarantineOperator, "") ||
			hasPerm(perms, directory.PermAuditReader, "")
	},
	tierAntiBECWrite: func(perms []directory.Permission) bool {
		return hasAnyDomainWrite(perms) || hasPermNamed(perms, directory.PermOrgAdmin) ||
			hasPerm(perms, directory.PermComplianceAdmin, "")
	},
	tierUserSupportRead: func(perms []directory.Permission) bool {
		return hasAnyDomainRead(perms) || hasPerm(perms, directory.PermResetPasswd, "")
	},
}

func hasSystemRead(perms []directory.Permission) bool {
	return hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermSystemAdminRO, "")
}

func hasPermNamed(perms []directory.Permission, name string) bool {
	for i := range perms {
		if perms[i].Name == name {
			return true
		}
	}
	return false
}

func sessionAllows(sess mcpSession, tier accessTier, isWrite bool) bool {
	if sess.readOnly && isWrite {
		return false
	}
	check, ok := tierChecks[tier]
	if !ok {
		return false
	}
	return check(sess.perms)
}

func hasPanelAccessInPerms(perms []directory.Permission) bool {
	return slices.ContainsFunc(perms, isPanelPermission)
}

func extractBearerToken(r *http.Request) (string, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(hdr) < 7 || !strings.EqualFold(hdr[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(hdr[7:])
	return tok, tok != ""
}

func writeUnauthorizedBearer(w http.ResponseWriter, msg string) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, msg, http.StatusUnauthorized)
}

func (s *Server) handleMCP() http.Handler {
	streamable := mcp.NewStreamableHTTPHandler(s.mcpServerForRequest, &mcp.StreamableHTTPOptions{
		Stateless:                  true,
		DisableLocalhostProtection: true,
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		store, ok := s.mcpTokenStore()
		if !ok {
			http.Error(w, "mcp unsupported", http.StatusNotImplemented)
			return
		}
		rawToken, ok := extractBearerToken(r)
		if !ok {
			writeUnauthorizedBearer(w, "missing bearer token")
			return
		}
		auth, valid, err := store.AuthenticateMCPToken(rawToken)
		if err != nil {
			s.fail(w, "server error", err, http.StatusInternalServerError)
			return
		}
		if !valid {
			writeUnauthorizedBearer(w, "invalid or expired mcp token")
			return
		}
		perms := s.adminPerms(auth.UserID)
		if !hasPanelAccessInPerms(perms) {
			http.Error(w, "forbidden: account has no admin permissions", http.StatusForbidden)
			return
		}
		serve.SetUser(r, auth.Username)
		sess := mcpSession{
			srv:           s,
			auth:          auth,
			perms:         perms,
			readOnly:      auth.Scope != directory.MCPScopeReadWrite,
			remoteIP:      serve.ClientAddr(r),
			correlationID: newAuditCorrelationID(),
		}
		ctx := context.WithValue(r.Context(), mcpSessionKey{}, sess)
		streamable.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) callAPI(ctx context.Context, sess mcpSession, method, path string, body any) (int, []byte, error) {
	if m, ok := ctx.Value(mcpAPICalledKey{}).(*mcpAPICalledMarker); ok {
		m.called.Store(true)
	}
	var bodyReader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, bodyReader)
	if sess.remoteIP != "" {
		req.RemoteAddr = sess.remoteIP
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	ic := mcpInternalCall{
		claims:        claims{Login: sess.auth.Username, UserID: sess.auth.UserID},
		readOnly:      sess.readOnly,
		tokenID:       sess.auth.TokenID,
		tokenName:     sess.auth.TokenName,
		remoteIP:      sess.remoteIP,
		correlationID: sess.correlationID,
	}
	req = req.WithContext(context.WithValue(ctx, mcpInternalKey{}, ic))
	rec := httptest.NewRecorder()
	s.apiMux.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes(), nil
}
