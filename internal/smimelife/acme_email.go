package smimelife

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

type acmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
}

type acmeOrderResp struct {
	Status         string   `json:"status"`
	Authorizations []string `json:"authorizations"`
	Finalize       string   `json:"finalize"`
	Certificate    string   `json:"certificate"`
}

type acmeAuthzResp struct {
	Status     string          `json:"status"`
	Challenges []acmeChallenge `json:"challenges"`
}

type acmeChallenge struct {
	Type   string `json:"type"`
	URL    string `json:"url"`
	From   string `json:"from"`
	Token  string `json:"token"`
	Status string `json:"status"`
}

// ACMEStartResult stores pending RFC 8823 order data until the challenge email arrives.
type ACMEStartResult struct {
	OrderURL      string
	AuthzURL      string
	ChallengeURL  string
	ChallengeFrom string
	TokenPart2    string
	AccountKeyPEM string
}

type acmeSession struct {
	cli        *http.Client
	acctKey    *ecdsa.PrivateKey
	acctKeyPEM string
	acctURL    string
	nonce      string
}

func initACMESession(ctx context.Context, prof directory.SMIMEIssuerProfile) (acmeSession, acmeDirectory, error) {
	cli, err := buildProfileHTTPClient(prof)
	if err != nil {
		return acmeSession{}, acmeDirectory{}, err
	}
	dir, err := fetchACMEDirectory(ctx, cli, prof)
	if err != nil {
		return acmeSession{}, acmeDirectory{}, err
	}
	acctKey, acctKeyPEM, err := loadOrCreateACMEAccountKey(prof.ACMEAccountKeyPEM)
	if err != nil {
		return acmeSession{}, acmeDirectory{}, err
	}
	nonce, err := fetchACMENonce(ctx, cli, prof, dir.NewNonce)
	if err != nil {
		return acmeSession{}, acmeDirectory{}, err
	}
	acctURL, nextNonce, err := registerACMEAccount(ctx, cli, prof, dir, acctKey, nonce)
	if err != nil {
		return acmeSession{}, acmeDirectory{}, err
	}
	return acmeSession{cli: cli, acctKey: acctKey, acctKeyPEM: acctKeyPEM, acctURL: acctURL, nonce: nextNonce}, dir, nil
}

// ACMEStartEmailOrder initiates an RFC 8823 email-reply-00 order for email.
func ACMEStartEmailOrder(ctx context.Context, prof directory.SMIMEIssuerProfile, email string) (ACMEStartResult, error) {
	sess, dir, err := initACMESession(ctx, prof)
	if err != nil {
		return ACMEStartResult{}, err
	}
	orderBody := map[string]any{"identifiers": []map[string]string{{"type": "email", "value": strings.ToLower(strings.TrimSpace(email))}}}
	orderResp, orderURL, nextNonce, err := postACMEJWS(ctx, sess.cli, prof, dir.NewOrder, sess.acctURL, sess.nonce, sess.acctKey, orderBody)
	if err != nil {
		return ACMEStartResult{}, err
	}
	var order acmeOrderResp
	if uerr := json.Unmarshal(orderResp, &order); uerr != nil || len(order.Authorizations) == 0 {
		return ACMEStartResult{}, errors.New("smimelife: ACME order missing authorizations")
	}
	authzBytes, _, _, err := postACMEJWS(ctx, sess.cli, prof, order.Authorizations[0], sess.acctURL, nextNonce, sess.acctKey, nil)
	if err != nil {
		return ACMEStartResult{}, err
	}
	ch, err := findEmailReplyChallenge(authzBytes)
	if err != nil {
		return ACMEStartResult{}, err
	}
	return ACMEStartResult{
		OrderURL:      orderURL,
		AuthzURL:      order.Authorizations[0],
		ChallengeURL:  ch.URL,
		ChallengeFrom: strings.ToLower(strings.TrimSpace(ch.From)),
		TokenPart2:    strings.TrimSpace(ch.Token),
		AccountKeyPEM: sess.acctKeyPEM,
	}, nil
}

// ACMECompleteEmailOrder answers the challenge URL, polls, finalizes the CSR, and downloads the cert.
func ACMECompleteEmailOrder(ctx context.Context, prof directory.SMIMEIssuerProfile, pending directory.SMIMEUserCert, csrDER []byte) (*x509.Certificate, error) {
	sess, _, err := initACMESession(ctx, prof)
	if err != nil {
		return nil, err
	}
	if _, _, sess.nonce, err = postACMEJWS(ctx, sess.cli, prof, pending.PendingChallengeURL, sess.acctURL, sess.nonce, sess.acctKey, map[string]any{}); err != nil {
		return nil, err
	}
	finURL, nextNonce, err := fetchACMEFinalizeURL(ctx, sess, prof, pending.PendingOrderURL)
	if err != nil {
		return nil, err
	}
	certURL, nextNonce, err := finalizeACMEOrder(ctx, sess, prof, finURL, nextNonce, csrDER)
	if err != nil {
		return nil, err
	}
	certBytes, _, _, err := postACMEJWS(ctx, sess.cli, prof, certURL, sess.acctURL, nextNonce, sess.acctKey, nil)
	if err != nil {
		return nil, err
	}
	return ParseLeafCert(certBytes)
}

func fetchACMEFinalizeURL(ctx context.Context, sess acmeSession, prof directory.SMIMEIssuerProfile, orderURL string) (string, string, error) {
	orderBytes, _, nonce, err := postACMEJWS(ctx, sess.cli, prof, orderURL, sess.acctURL, sess.nonce, sess.acctKey, nil)
	if err != nil {
		return "", "", err
	}
	var order acmeOrderResp
	if uerr := json.Unmarshal(orderBytes, &order); uerr != nil || order.Finalize == "" {
		return "", "", errors.New("smimelife: ACME order missing finalize URL")
	}
	return order.Finalize, nonce, nil
}

func finalizeACMEOrder(ctx context.Context, sess acmeSession, prof directory.SMIMEIssuerProfile, finURL, nonce string, csrDER []byte) (string, string, error) {
	finBytes, _, nextNonce, err := postACMEJWS(ctx, sess.cli, prof, finURL, sess.acctURL, nonce, sess.acctKey, map[string]any{
		"csr": base64.RawURLEncoding.EncodeToString(csrDER),
	})
	if err != nil {
		return "", "", err
	}
	var finOrder acmeOrderResp
	if uerr := json.Unmarshal(finBytes, &finOrder); uerr != nil || finOrder.Certificate == "" {
		return "", "", errors.New("smimelife: ACME finalize returned no certificate URL")
	}
	return finOrder.Certificate, nextNonce, nil
}

// ParseACMEChallengeEmail extracts RFC 8823 token-part1, From, Reply-To, and Message-ID.
func ParseACMEChallengeEmail(raw []byte) (tokenPart1, fromAddr, replyTo, msgID string, ok bool) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", "", "", "", false
	}
	autoSub := strings.ToLower(strings.TrimSpace(msg.Header.Get("Auto-Submitted")))
	if !strings.HasPrefix(autoSub, "auto-generated") {
		return "", "", "", "", false
	}
	subj := strings.TrimSpace(msg.Header.Get("Subject"))
	if strings.HasPrefix(strings.ToLower(subj), "re:") {
		return "", "", "", "", false
	}
	after, found := strings.CutPrefix(subj, "ACME:")
	if !found {
		return "", "", "", "", false
	}
	tok1 := strings.Join(strings.Fields(after), "")
	if decoded, derr := base64.RawURLEncoding.DecodeString(strings.TrimRight(tok1, "=")); derr != nil || len(decoded) < 16 {
		return "", "", "", "", false
	}
	fromAddr = extractBareEmail(msg.Header.Get("From"))
	replyTo = extractBareEmail(msg.Header.Get("Reply-To"))
	if replyTo == "" {
		replyTo = fromAddr
	}
	return tok1, fromAddr, replyTo, strings.TrimSpace(msg.Header.Get("Message-ID")), fromAddr != ""
}

// ComputeACMEKeyAuthDigest returns base64url(SHA-256(tokenPart1+tokenPart2 + "." + jwkThumbprint)).
func ComputeACMEKeyAuthDigest(tokenPart1, tokenPart2, accountKeyPEM string) (string, error) {
	key, _, err := loadOrCreateACMEAccountKey(accountKeyPEM)
	if err != nil {
		return "", err
	}
	tp, err := ecJWKThumbprint(key)
	if err != nil {
		return "", err
	}
	keyAuth := strings.TrimSpace(tokenPart1) + strings.TrimSpace(tokenPart2) + "." + tp
	sum := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// BuildACMEResponseEmail formats an RFC 8823 section 3.2 response message.
func BuildACMEResponseEmail(from, to, inReplyTo, tokenPart1, digest string) []byte {
	lines := []string{
		"From: " + from,
		"To: " + to,
		"Subject: Re: ACME: " + tokenPart1,
	}
	if inReplyTo != "" {
		lines = append(lines, "In-Reply-To: "+inReplyTo)
	}
	lines = append(lines,
		"Date: "+time.Now().UTC().Format(time.RFC1123Z),
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=US-ASCII",
		"",
		"-----BEGIN ACME RESPONSE-----",
		strings.TrimSpace(digest),
		"-----END ACME RESPONSE-----",
		"",
	)
	return []byte(strings.Join(lines, "\r\n"))
}

func fetchACMEDirectory(ctx context.Context, cli *http.Client, prof directory.SMIMEIssuerProfile) (acmeDirectory, error) {
	if err := ssrfguard.ValidateURL(prof.EndpointURL, prof.AllowInternal); err != nil {
		return acmeDirectory{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, prof.EndpointURL, nil)
	if err != nil {
		return acmeDirectory{}, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return acmeDirectory{}, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	closeErr := resp.Body.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return acmeDirectory{}, err
	}
	var dir acmeDirectory
	if err := json.Unmarshal(raw, &dir); err != nil || dir.NewOrder == "" || dir.NewNonce == "" {
		return acmeDirectory{}, errors.New("smimelife: invalid ACME directory response")
	}
	return dir, nil
}

func fetchACMENonce(ctx context.Context, cli *http.Client, prof directory.SMIMEIssuerProfile, nonceURL string) (string, error) {
	if err := ssrfguard.ValidateURL(nonceURL, prof.AllowInternal); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, nonceURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	if cerr := resp.Body.Close(); cerr != nil {
		return "", cerr
	}
	return strings.TrimSpace(resp.Header.Get("Replay-Nonce")), nil
}

func registerACMEAccount(ctx context.Context, cli *http.Client, prof directory.SMIMEIssuerProfile, dir acmeDirectory, key *ecdsa.PrivateKey, nonce string) (string, string, error) {
	payload := map[string]any{"termsOfServiceAgreed": true}
	if prof.ACMEAccountEmail != "" {
		payload["contact"] = []string{"mailto:" + prof.ACMEAccountEmail}
	}
	if prof.ACMEEABKID != "" && prof.ACMEEABHMACKey != "" {
		eab, err := buildACMEEAB(dir.NewAccount, prof.ACMEEABKID, prof.ACMEEABHMACKey, key)
		if err != nil {
			return "", "", err
		}
		payload["externalAccountBinding"] = eab
	}
	_, loc, nextNonce, err := postACMEJWS(ctx, cli, prof, dir.NewAccount, "", nonce, key, payload)
	if err != nil {
		return "", "", err
	}
	return loc, nextNonce, nil
}

func buildACMEEAB(newAccountURL, kid, hmacB64 string, key *ecdsa.PrivateKey) (map[string]string, error) {
	macKey, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(hmacB64), "="))
	if err != nil {
		return nil, err
	}
	jwk := ecJWKMap(key)
	protB, err := json.Marshal(map[string]string{"alg": "HS256", "kid": kid, "url": newAccountURL})
	if err != nil {
		return nil, err
	}
	payB, err := json.Marshal(jwk)
	if err != nil {
		return nil, err
	}
	p64 := base64.RawURLEncoding.EncodeToString(protB)
	pl64 := base64.RawURLEncoding.EncodeToString(payB)
	m := hmac.New(sha256.New, macKey)
	if _, err := m.Write([]byte(p64 + "." + pl64)); err != nil {
		return nil, err
	}
	return map[string]string{"protected": p64, "payload": pl64, "signature": base64.RawURLEncoding.EncodeToString(m.Sum(nil))}, nil
}

func postACMEJWS(ctx context.Context, cli *http.Client, prof directory.SMIMEIssuerProfile, targetURL, kid, nonce string, key *ecdsa.PrivateKey, payload any) ([]byte, string, string, error) {
	if err := ssrfguard.ValidateURL(targetURL, prof.AllowInternal); err != nil {
		return nil, "", "", err
	}
	body, err := signACMEJWS(targetURL, kid, nonce, key, payload)
	if err != nil {
		return nil, "", "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return nil, "", "", err
	}
	req.Header.Set("Content-Type", "application/jose+json")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, "", "", err
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	closeErr := resp.Body.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, "", "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", "", fmt.Errorf("smimelife: ACME HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, strings.TrimSpace(resp.Header.Get("Location")), strings.TrimSpace(resp.Header.Get("Replay-Nonce")), nil
}

func signACMEJWS(targetURL, kid, nonce string, key *ecdsa.PrivateKey, payload any) ([]byte, error) {
	prot := map[string]any{"alg": "ES256", "nonce": nonce, "url": targetURL}
	if kid != "" {
		prot["kid"] = kid
	} else {
		prot["jwk"] = ecJWKMap(key)
	}
	protB, err := json.Marshal(prot)
	if err != nil {
		return nil, err
	}
	var payB []byte
	if payload != nil {
		payB, err = json.Marshal(payload)
		if err != nil {
			return nil, err
		}
	}
	p64 := base64.RawURLEncoding.EncodeToString(protB)
	pl64 := base64.RawURLEncoding.EncodeToString(payB)
	digest := sha256.Sum256([]byte(p64 + "." + pl64))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	var sig [64]byte
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return json.Marshal(map[string]string{
		"protected": p64,
		"payload":   pl64,
		"signature": base64.RawURLEncoding.EncodeToString(sig[:]),
	})
}

func findEmailReplyChallenge(authzBytes []byte) (acmeChallenge, error) {
	var authz acmeAuthzResp
	if err := json.Unmarshal(authzBytes, &authz); err != nil {
		return acmeChallenge{}, err
	}
	for i := range authz.Challenges {
		if authz.Challenges[i].Type == "email-reply-00" {
			return authz.Challenges[i], nil
		}
	}
	return acmeChallenge{}, errors.New("smimelife: ACME server did not offer email-reply-00 challenge")
}

func loadOrCreateACMEAccountKey(rawPEM string) (*ecdsa.PrivateKey, string, error) {
	if strings.TrimSpace(rawPEM) != "" {
		parsed, err := ParsePrivateKeyPEM(rawPEM)
		if err != nil {
			return nil, "", err
		}
		ec, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, "", errors.New("smimelife: ACME account key must be ECDSA P-256")
		}
		return ec, rawPEM, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	return key, encodePrivPEM(der), nil
}

func ecJWKMap(key *ecdsa.PrivateKey) map[string]string {
	raw, err := key.PublicKey.Bytes()
	if err != nil || len(raw) != 65 {
		return map[string]string{"crv": "P-256", "kty": "EC"}
	}
	return map[string]string{
		"crv": "P-256",
		"kty": "EC",
		"x":   base64.RawURLEncoding.EncodeToString(raw[1:33]),
		"y":   base64.RawURLEncoding.EncodeToString(raw[33:65]),
	}
}

func ecJWKThumbprint(key *ecdsa.PrivateKey) (string, error) {
	jwk := ecJWKMap(key)
	canon, err := json.Marshal(jwk)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func extractBareEmail(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if addr, err := mail.ParseAddress(trimmed); err == nil {
		return strings.ToLower(strings.TrimSpace(addr.Address))
	}
	return strings.ToLower(trimmed)
}

func base64EncodeStd(der []byte) string {
	return base64.StdEncoding.EncodeToString(der)
}
