package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/browserreport"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/serve"
	"hermex/internal/tlsech"
)

const (
	reportPathCSP = "/_reports/csp"
	reportPathNEL = "/_reports/nel"
)

type echKeySetter interface {
	SetECHKeys(keys []tls.EncryptedClientHelloKey)
}

type transportStore interface {
	GetTransportSecuritySettings() (directory.TransportSecuritySettings, bool, error)
	ListActiveECHKeys() ([]directory.ECHKey, error)
	RecordBrowserSecurityReport(r directory.BrowserSecurityReport) error
	PruneBrowserSecurityReports(cutoffMs int64) (int64, error)
	ListDomains() ([]directory.DomainInfo, error)
}

type transportSecurityController struct {
	store     transportStore
	tlsSrc    serve.TLSSource
	h3        *http3Manager
	hostname  string
	adminHost string
	altPort   string
	logger    *logging.Logger

	settings atomic.Pointer[directory.TransportSecuritySettings]
	hosts    atomic.Pointer[map[string]bool]
	lastPrn  time.Time
}

func newTransportSecurityController(store transportStore, tlsSrc serve.TLSSource, h3 *http3Manager, hostname, adminHost, addr string, logger *logging.Logger) *transportSecurityController {
	c := &transportSecurityController{
		store:     store,
		tlsSrc:    tlsSrc,
		h3:        h3,
		hostname:  normalizeHost(hostname),
		adminHost: normalizeHost(adminHost),
		altPort:   altSvcPort(addr),
		logger:    logger,
	}
	def := directory.DefaultTransportSecuritySettings()
	c.settings.Store(&def)
	allowed := map[string]bool{}
	if c.hostname != "" {
		allowed[c.hostname] = true
	}
	if c.adminHost != "" {
		allowed[c.adminHost] = true
	}
	c.hosts.Store(&allowed)
	return c
}

func (c *transportSecurityController) Run(ctx context.Context) {
	c.poll(true)
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			c.poll(false)
		}
	}
}

func (c *transportSecurityController) current() directory.TransportSecuritySettings {
	p := c.settings.Load()
	if p == nil {
		return directory.DefaultTransportSecuritySettings()
	}
	return *p
}

func (c *transportSecurityController) poll(forcePrune bool) {
	if c.store == nil {
		return
	}
	st, _, err := c.store.GetTransportSecuritySettings()
	if err != nil {
		c.warn("transport.settings.read", err)
		return
	}
	c.settings.Store(&st)
	if c.h3 != nil {
		c.h3.SetEnabled(st.HTTP3Enabled)
	}
	c.syncECHKeys(st.ECHEnabled)
	c.refreshAllowedHosts()
	if forcePrune || time.Since(c.lastPrn) >= time.Hour {
		c.lastPrn = time.Now()
		c.pruneReports(st.ReportRetentionDays)
	}
}

func (c *transportSecurityController) syncECHKeys(enabled bool) {
	setter, ok := c.tlsSrc.(echKeySetter)
	if !ok {
		return
	}
	if !enabled {
		setter.SetECHKeys(nil)
		return
	}
	rows, err := c.store.ListActiveECHKeys()
	if err != nil {
		c.warn("ech.keys.read", err)
		return
	}
	keys := make([]tls.EncryptedClientHelloKey, 0, len(rows))
	for i := range rows {
		tk, bErr := tlsech.BuildTLSKey(rows[i].ConfigListB64, rows[i].PrivateKeyB64, rows[i].SendAsRetry)
		if bErr != nil {
			c.warn("ech.key.decode", bErr)
			continue
		}
		keys = append(keys, tk)
	}
	setter.SetECHKeys(keys)
}

func (c *transportSecurityController) refreshAllowedHosts() {
	doms, err := c.store.ListDomains()
	if err != nil {
		return
	}
	allowed := map[string]bool{}
	if c.hostname != "" {
		allowed[c.hostname] = true
	}
	if c.adminHost != "" {
		allowed[c.adminHost] = true
	}
	for i := range doms {
		if doms[i].Status != 0 {
			continue
		}
		d := normalizeHost(doms[i].Name)
		if d != "" {
			allowed[d] = true
			allowed["mail."+d] = true
			allowed["autodiscover."+d] = true
			allowed["autoconfig."+d] = true
		}
	}
	c.hosts.Store(&allowed)
}

func (c *transportSecurityController) pruneReports(retentionDays int) {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	cutoff := time.Now().Add(-time.Duration(retentionDays) * 24 * time.Hour).UnixMilli()
	if _, err := c.store.PruneBrowserSecurityReports(cutoff); err != nil {
		c.warn("browser_reports.prune", err)
	}
}

func (c *transportSecurityController) isAllowedHost(rawHost string) bool {
	h := normalizeHost(rawHost)
	if h == "" {
		return false
	}
	p := c.hosts.Load()
	if p == nil {
		return false
	}
	return (*p)[h]
}

func (c *transportSecurityController) wrapHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case reportPathCSP:
			c.handleBrowserReport(w, r, browserreport.KindCSP)
			return
		case reportPathNEL:
			c.handleBrowserReport(w, r, browserreport.KindNEL)
			return
		}
		st := c.current()
		rw := &reportingResponseWriter{
			ResponseWriter: w,
			st:             st,
			altPort:        c.altPort,
		}
		next.ServeHTTP(rw, r)
	})
}

func (c *transportSecurityController) handleBrowserReport(w http.ResponseWriter, r *http.Request, kind string) {
	st := c.current()
	if (kind == browserreport.KindCSP && !st.CSPReportEnabled) || (kind == browserreport.KindNEL && !st.NELEnabled) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !c.isAllowedHost(r.Host) {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, browserreport.MaxBodyBytes))
	if err != nil {
		http.Error(w, "report payload too large", http.StatusRequestEntityTooLarge)
		return
	}
	reports, err := browserreport.Parse(kind, r.Header.Get("Content-Type"), body, r.Host, r.UserAgent(), serve.ClientAddr(r))
	if errors.Is(err, browserreport.ErrUnsupportedContentType) {
		http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)
		return
	}
	if err != nil {
		http.Error(w, "invalid report payload", http.StatusBadRequest)
		return
	}
	c.persistReports(reports)
	w.WriteHeader(http.StatusNoContent)
}

func (c *transportSecurityController) persistReports(reports []browserreport.ParsedReport) {
	if c.store == nil {
		return
	}
	for i := range reports {
		rec := reports[i]
		err := c.store.RecordBrowserSecurityReport(directory.BrowserSecurityReport{
			Kind:               rec.Kind,
			Host:               rec.Host,
			DocumentURI:        rec.DocumentURI,
			BlockedURI:         rec.BlockedURI,
			EffectiveDirective: rec.EffectiveDirective,
			Disposition:        rec.Disposition,
			NELType:            rec.NELType,
			StatusCode:         rec.StatusCode,
			UserAgent:          rec.UserAgent,
			ClientPrefix:       rec.ClientPrefix,
			RawJSON:            rec.RawJSON,
		})
		if err != nil {
			c.warn("browser_reports.store", err)
			return
		}
	}
}

func (c *transportSecurityController) warn(name string, err error) {
	if c.logger != nil {
		c.logger.Warn(logging.Gateway, name, logging.Fields{"error": err.Error()})
	}
}

type reportingResponseWriter struct {
	http.ResponseWriter
	st          directory.TransportSecuritySettings
	altPort     string
	wroteHeader bool
}

func (w *reportingResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		applyTransportHeaders(w.Header(), w.st, w.altPort)
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *reportingResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *reportingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func applyTransportHeaders(h http.Header, st directory.TransportSecuritySettings, altPort string) {
	if st.HTTP3Enabled {
		h.Set("Alt-Svc", `h3=":`+altPort+`"; ma=86400`)
	} else {
		h.Set("Alt-Svc", "clear")
	}
	var endpoints []string
	if st.CSPReportEnabled {
		endpoints = append(endpoints, `hermex-csp="`+reportPathCSP+`"`)
		appendReportToCSP(h)
	}
	if st.NELEnabled {
		endpoints = append(endpoints, `hermex-nel="`+reportPathNEL+`"`)
		rawNEL, err := json.Marshal(map[string]any{
			"report_to":        "hermex-nel",
			"max_age":          st.NELMaxAge,
			"success_fraction": st.NELSuccessFraction,
			"failure_fraction": st.NELFailureFraction,
		})
		if err == nil {
			h.Set("NEL", string(rawNEL))
		}
	} else {
		h.Del("NEL")
	}
	if len(endpoints) > 0 {
		h.Set("Reporting-Endpoints", strings.Join(endpoints, ", "))
	} else {
		h.Del("Reporting-Endpoints")
	}
}

func appendReportToCSP(h http.Header) {
	csp := strings.TrimSpace(h.Get("Content-Security-Policy"))
	if csp == "" {
		return
	}
	if strings.Contains(strings.ToLower(csp), "report-to ") {
		return
	}
	h.Set("Content-Security-Policy", strings.TrimSuffix(csp, ";")+"; report-to hermex-csp")
}
