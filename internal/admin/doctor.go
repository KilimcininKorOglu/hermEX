package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/doctor"
)

const (
	minDoctorTimeoutSec = 1
	maxDoctorTimeoutSec = 60
)

// DoctorDNSCheckFunc returns a doctor.DNSCheckFunc reusing the admin DNS checker
// and domain option builder so CLI and HTTP diagnostics report identical checks.
func DoctorDNSCheckFunc(dir Directory, paths Paths, r DNSResolver) doctor.DNSCheckFunc {
	s := &Server{dir: dir, paths: paths, resolver: r}
	return s.doctorDNSCheck
}

func (s *Server) doctorDNSCheck(ctx context.Context, domain string) ([]doctor.Check, error) {
	if s.dir == nil {
		return nil, nil
	}
	dd, ok, err := s.lookupDomainDetailByName(domain)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("domain %q not found", domain)
	}
	selector, err := s.dkimSelectorOf(dd.Name)
	if err != nil {
		return nil, err
	}
	opts := s.buildDomainCheckOpts(dd)
	rep := checkDomainDNSWithOptions(ctx, s.resolver, dd.Name, s.paths.ServerHostname(), selector, opts)
	return doctorChecksFromDNSReport(rep), nil
}

func (s *Server) lookupDomainDetailByName(name string) (directory.DomainDetail, bool, error) {
	doms, err := s.dir.ListDomains()
	if err != nil {
		return directory.DomainDetail{}, false, err
	}
	for i := range doms {
		if strings.EqualFold(doms[i].Name, name) {
			return s.dir.GetDomain(doms[i].ID)
		}
	}
	return directory.DomainDetail{}, false, nil
}

func doctorChecksFromDNSReport(rep DNSReport) []doctor.Check {
	out := make([]doctor.Check, 0, len(rep.Items))
	for i := range rep.Items {
		it := rep.Items[i]
		st := doctor.StatusPass
		if it.Failed {
			st = doctor.StatusWarn
		} else if !it.OK {
			st = dnsFailureStatus(it.Label)
		}
		out = append(out, doctor.Check{
			Name:     "dns:" + rep.Domain + ":" + it.Label,
			Category: "dns",
			Status:   st,
			Detail:   it.Detail,
		})
	}
	return out
}

func dnsFailureStatus(label string) string {
	low := strings.ToLower(label)
	if strings.Contains(low, "mx") || strings.Contains(low, "spf") || strings.Contains(low, "dmarc") || strings.Contains(low, "dkim") {
		return doctor.StatusFail
	}
	return doctor.StatusWarn
}

func parseDoctorQuery(q url.Values) (doctor.Options, error) {
	opts := doctor.Options{
		Domain:    strings.TrimSpace(q.Get("domain")),
		SkipDNS:   isTruthyParam(q.Get("skip_dns")),
		SkipNTP:   isTruthyParam(q.Get("skip_ntp")),
		NTPServer: strings.TrimSpace(q.Get("ntp_server")),
		Timeout:   doctor.DefaultTimeout,
	}
	if raw := strings.TrimSpace(q.Get("timeout")); raw != "" {
		sec, err := strconv.Atoi(raw)
		if err != nil || sec < minDoctorTimeoutSec || sec > maxDoctorTimeoutSec {
			return doctor.Options{}, fmt.Errorf("timeout must be between %d and %d seconds", minDoctorTimeoutSec, maxDoctorTimeoutSec)
		}
		opts.Timeout = time.Duration(sec) * time.Second
	}
	return opts, nil
}

func isTruthyParam(v string) bool {
	s := strings.ToLower(strings.TrimSpace(v))
	return s == "1" || s == "true" || s == "on" || s == "yes"
}

func (s *Server) runDoctor(ctx context.Context, opts doctor.Options) (doctor.Report, error) {
	if s.ops.Doctor != nil {
		return s.ops.Doctor(ctx, opts, s.doctorDNSCheck)
	}
	return doctor.Run(ctx, doctor.Deps{
		Dir:      s.dir,
		DNSCheck: s.doctorDNSCheck,
	}, opts), nil
}

func (s *Server) handleGetDoctor(w http.ResponseWriter, r *http.Request) {
	opts, err := parseDoctorQuery(r.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rep, err := s.runDoctor(r.Context(), opts)
	if err != nil {
		s.fail(w, "could not run system diagnostics", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rep)
}

func (s *Server) handleUIRunDoctor(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	opts := doctor.Options{
		Domain:  strings.TrimSpace(r.PostFormValue("domain")),
		SkipDNS: r.PostFormValue("skip_dns") != "",
		SkipNTP: r.PostFormValue("skip_ntp") != "",
		Timeout: doctor.DefaultTimeout,
	}
	rep, err := s.runDoctor(r.Context(), opts)
	if err != nil {
		s.render(w, r, "status-doctor", map[string]any{
			"CSRF":      csrfCookieValue(r),
			"DoctorErr": s.failNotice("status.doctorFailed", err).Text,
			"SkipDNS":   opts.SkipDNS,
			"SkipNTP":   opts.SkipNTP,
			"DoctorDom": opts.Domain,
		})
		return
	}
	s.render(w, r, "status-doctor", map[string]any{
		"CSRF":         csrfCookieValue(r),
		"DoctorReport": rep,
		"SkipDNS":      opts.SkipDNS,
		"SkipNTP":      opts.SkipNTP,
		"DoctorDom":    opts.Domain,
	})
}
