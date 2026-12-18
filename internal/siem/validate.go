package siem

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

// ValidateSinkConfig validates transport endpoints, SSRF rules, TLS PEM materials, and Splunk credentials.
func ValidateSinkConfig(s directory.SIEMSink) error {
	if strings.TrimSpace(s.Name) == "" {
		return errors.New("siem: sink name is required")
	}
	if !directory.ValidSIEMKind(s.Kind) {
		return fmt.Errorf("siem: unsupported kind %q", s.Kind)
	}
	if s.Format != "" && !directory.ValidSIEMFormat(s.Kind, s.Format) {
		return fmt.Errorf("siem: unsupported format %q for kind %q", s.Format, s.Kind)
	}
	if s.Framing != "" && !directory.ValidSIEMFraming(s.Framing) {
		return fmt.Errorf("siem: unsupported framing %q", s.Framing)
	}
	if s.Facility < 0 || s.Facility > 23 {
		return errors.New("siem: facility must be between 0 and 23")
	}
	if err := validateSinkEndpoint(s); err != nil {
		return err
	}
	return validateSinkTLSConfig(s)
}

func validateSinkEndpoint(s directory.SIEMSink) error {
	if s.Kind == directory.SIEMKindSplunkHEC {
		if err := ssrfguard.ValidateURL(s.Endpoint, s.AllowInternal); err != nil {
			return err
		}
		if strings.TrimSpace(s.HECToken) == "" && !s.HECTokenSet {
			return errors.New("siem: splunk_hec requires an hec_token")
		}
		return nil
	}
	return validateSyslogTLSEndpoint(s.Endpoint, s.AllowInternal)
}

func validateSyslogTLSEndpoint(raw string, allowInternal bool) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil || strings.TrimSpace(host) == "" {
		return errors.New("siem: syslog_tls endpoint must be host:port (e.g. siem.example.com:6514)")
	}
	port, pErr := strconv.Atoi(portStr)
	if pErr != nil || port < 1 || port > 65535 {
		return fmt.Errorf("siem: invalid syslog port %q", portStr)
	}
	return ssrfguard.ValidateURL("https://"+net.JoinHostPort(host, portStr), allowInternal)
}

func validateSinkTLSConfig(s directory.SIEMSink) error {
	if ca := strings.TrimSpace(s.CACertPEM); ca != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(ca)) {
			return errors.New("siem: invalid ca_cert_pem certificate")
		}
	}
	hasCert := strings.TrimSpace(s.ClientCertPEM) != ""
	hasKey := strings.TrimSpace(s.ClientKeyPEM) != ""
	if hasCert != hasKey && (!hasCert || !s.ClientCertSet) {
		return errors.New("siem: mTLS requires both client_cert_pem and client_key_pem")
	}
	if hasCert && hasKey {
		if _, err := tls.X509KeyPair([]byte(s.ClientCertPEM), []byte(s.ClientKeyPEM)); err != nil {
			return fmt.Errorf("siem: invalid mTLS client key pair: %w", err)
		}
	}
	return nil
}

func buildSinkTLSConfig(s directory.SIEMSink, serverName string) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         serverName,
		InsecureSkipVerify: s.InsecureSkipVerify, // #nosec G402 -- explicit SystemAdmin opt-in for lab/self-signed SIEM collectors
	}
	if ca := strings.TrimSpace(s.CACertPEM); ca != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(ca)) {
			return nil, errors.New("siem: invalid ca_cert_pem")
		}
		cfg.RootCAs = pool
	}
	if strings.TrimSpace(s.ClientCertPEM) != "" && strings.TrimSpace(s.ClientKeyPEM) != "" {
		pair, err := tls.X509KeyPair([]byte(s.ClientCertPEM), []byte(s.ClientKeyPEM))
		if err != nil {
			return nil, fmt.Errorf("siem: invalid mTLS client key pair: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}
