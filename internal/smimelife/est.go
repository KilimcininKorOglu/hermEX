package smimelife

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/smallstep/pkcs7"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

func parsePKCS7Certificates(der []byte) ([]*x509.Certificate, error) {
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return nil, fmt.Errorf("smimelife: parse PKCS#7 certs: %w", err)
	}
	return p7.Certificates, nil
}

func buildProfileHTTPClient(prof directory.SMIMEIssuerProfile) (*http.Client, error) {
	cli := ssrfguard.Client(prof.AllowInternal)
	cli.Timeout = 20 * time.Second
	tlsCfg, err := buildProfileTLSConfig(prof)
	if err != nil {
		return nil, err
	}
	if tlsCfg != nil {
		if tr, ok := cli.Transport.(*http.Transport); ok {
			clone := tr.Clone()
			clone.TLSClientConfig = tlsCfg
			cli.Transport = clone
		}
	}
	return cli, nil
}

func buildProfileTLSConfig(prof directory.SMIMEIssuerProfile) (*tls.Config, error) {
	hasRoot := strings.TrimSpace(prof.CARootPEM) != ""
	hasMTLS := prof.ESTAuthMode == directory.SMIMEESTAuthMTLS && strings.TrimSpace(prof.ESTClientCertPEM) != "" && strings.TrimSpace(prof.ESTClientKeyPEM) != ""
	if !hasRoot && !hasMTLS {
		return nil, nil
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if hasRoot {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(prof.CARootPEM)) {
			return nil, errors.New("smimelife: invalid ca_root_pem")
		}
		tc.RootCAs = pool
	}
	if hasMTLS {
		cert, err := tls.X509KeyPair([]byte(prof.ESTClientCertPEM), []byte(prof.ESTClientKeyPEM))
		if err != nil {
			return nil, fmt.Errorf("smimelife: invalid EST client cert/key: %w", err)
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	return tc, nil
}

// ESTEnroll requests a certificate via RFC 7030 /simpleenroll (or /simplereenroll when reenroll is true).
func ESTEnroll(ctx context.Context, prof directory.SMIMEIssuerProfile, csrDER []byte, reenroll bool) (*x509.Certificate, error) {
	op := "/simpleenroll"
	if reenroll {
		op = "/simplereenroll"
	}
	endpoint := strings.TrimRight(prof.EndpointURL, "/") + op
	if err := ssrfguard.ValidateURL(endpoint, prof.AllowInternal); err != nil {
		return nil, err
	}
	cli, err := buildProfileHTTPClient(prof)
	if err != nil {
		return nil, err
	}
	raw, err := postESTCSR(ctx, cli, prof, endpoint, op, csrDER)
	if err != nil {
		return nil, err
	}
	return ParseLeafCert(raw)
}

func postESTCSR(ctx context.Context, cli *http.Client, prof directory.SMIMEIssuerProfile, endpoint, op string, csrDER []byte) ([]byte, error) {
	body := []byte(base64.StdEncoding.EncodeToString(csrDER))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/pkcs10")
	req.Header.Set("Content-Transfer-Encoding", "base64")
	req.Header.Set("Accept", "application/pkcs7-mime, application/pkix-cert, application/pem-certificate-chain")
	if prof.ESTAuthMode == directory.SMIMEESTAuthBasic && prof.ESTUsername != "" {
		req.SetBasicAuth(prof.ESTUsername, prof.ESTPassword)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	closeErr := resp.Body.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("smimelife: EST %s HTTP %d: %s", op, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

// ESTFetchCACerts fetches the CA trust bundle from RFC 7030 /cacerts.
func ESTFetchCACerts(ctx context.Context, prof directory.SMIMEIssuerProfile) ([]*x509.Certificate, error) {
	endpoint := strings.TrimRight(prof.EndpointURL, "/") + "/cacerts"
	if err := ssrfguard.ValidateURL(endpoint, prof.AllowInternal); err != nil {
		return nil, err
	}
	cli, err := buildProfileHTTPClient(prof)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	closeErr := resp.Body.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("smimelife: EST /cacerts HTTP %d", resp.StatusCode)
	}
	trimmed := strings.TrimSpace(string(raw))
	der := raw
	if dec, derr := base64.StdEncoding.DecodeString(strings.ReplaceAll(trimmed, "\n", "")); derr == nil && len(dec) > 0 {
		der = dec
	}
	return parsePKCS7Certificates(der)
}
