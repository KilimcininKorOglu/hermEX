package smimelife

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"hermex/internal/directory"
	hxpgp "hermex/internal/openpgp"
	"hermex/internal/smime"
)

// ErrGatewayKeyMissing signals that a require-policy rule could not encrypt due to missing recipient keys.
var ErrGatewayKeyMissing = errors.New("smimelife: required recipient encryption key not found")

// GatewayDirectory declares directory operations required by outbound gateway encryption.
type GatewayDirectory interface {
	MatchGatewayEncryptionRule(senderDomainID int64, recipient string) (directory.GatewayEncryptionRule, bool, error)
	ResolveGatewayPartnerKeys(senderDomainID int64, recipient, kind string) ([]directory.GatewayPartnerKey, error)
	RecordGatewayEncryptionEvent(ev directory.GatewayEncryptionEvent) error
}

// GatewayDeps carries collaborators for outbound gateway encryption and key discovery.
type GatewayDeps struct {
	Dir           GatewayDirectory
	Accounts      directory.Accounts
	WebmailSecret []byte
	Resolver      DNSRRResolver
	HTTPClient    func(allowInternal bool) *http.Client
	Now           func() time.Time
	OnEvent       func(ev directory.GatewayEncryptionEvent)
}

type gatewayMatch struct {
	rcpt string
	rule directory.GatewayEncryptionRule
}

// ApplyGatewayEncryption evaluates gateway encryption rules for recipients and returns
// the encrypted RFC 5322 message when a rule applies and keys are available.
func ApplyGatewayEncryption(ctx context.Context, deps GatewayDeps, sender string, senderDomainID int64, recipients []string, raw []byte) ([]byte, []directory.GatewayEncryptionEvent, error) {
	if deps.Dir == nil || len(recipients) == 0 {
		return raw, nil, nil
	}
	if smime.IsEncrypted(raw) || smime.IsOpenPGPEncrypted(raw) || hxpgp.IsEncrypted(raw) {
		ev := directory.GatewayEncryptionEvent{
			DomainID: senderDomainID, Sender: sender, Recipient: strings.Join(recipients, ","),
			Outcome: directory.GatewayEncOutcomeSkipped, KeySource: "already_encrypted",
		}
		emitGatewayEvent(deps, ev)
		return raw, []directory.GatewayEncryptionEvent{ev}, nil
	}
	matches, err := matchGatewayRules(deps.Dir, senderDomainID, recipients)
	if err != nil || len(matches) == 0 {
		return raw, nil, err
	}
	now := time.Now()
	if deps.Now != nil {
		now = deps.Now()
	}
	proto, required, autoSign, encryptSent, cipherName, primaryRule := summarizeRuleBatch(matches)
	return applyMatchedEncryption(ctx, deps, sender, senderDomainID, matches, primaryRule, proto, required, autoSign, encryptSent, cipherName, raw, now)
}

func matchGatewayRules(dir GatewayDirectory, senderDomainID int64, recipients []string) ([]gatewayMatch, error) {
	var out []gatewayMatch
	for _, rcpt := range recipients {
		rule, ok, err := dir.MatchGatewayEncryptionRule(senderDomainID, rcpt)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, gatewayMatch{rcpt: strings.ToLower(strings.TrimSpace(rcpt)), rule: rule})
		}
	}
	return out, nil
}

func summarizeRuleBatch(matches []gatewayMatch) (proto string, required, autoSign, encryptSent bool, cipherName string, primary directory.GatewayEncryptionRule) {
	primary = matches[0].rule
	proto = primary.Mode
	cipherName = primary.SMIMECipher
	for _, m := range matches {
		if m.rule.Policy == directory.GatewayEncPolicyRequire {
			required = true
		}
		if m.rule.AutoSign {
			autoSign = true
		}
		if m.rule.EncryptSentCopy {
			encryptSent = true
		}
		if m.rule.Mode != directory.GatewayEncModeAuto && proto == directory.GatewayEncModeAuto {
			proto = m.rule.Mode
		}
	}
	return proto, required, autoSign, encryptSent, cipherName, primary
}

func applyMatchedEncryption(ctx context.Context, deps GatewayDeps, sender string, senderDomainID int64, matches []gatewayMatch, rule directory.GatewayEncryptionRule, proto string, required, autoSign, encryptSent bool, cipherName string, raw []byte, now time.Time) ([]byte, []directory.GatewayEncryptionEvent, error) {
	if proto == directory.GatewayEncModeSMIME || proto == directory.GatewayEncModeAuto {
		out, evs, ok, err := trySMIMEEncryptBatch(ctx, deps, sender, senderDomainID, matches, rule, autoSign, encryptSent, cipherName, raw, now)
		if ok || err != nil {
			return out, evs, err
		}
		if proto == directory.GatewayEncModeSMIME {
			return handleMissingKeys(deps, sender, senderDomainID, matches, rule, directory.GatewayEncModeSMIME, required, raw)
		}
	}
	if proto == directory.GatewayEncModeOpenPGP || proto == directory.GatewayEncModeAuto {
		out, evs, ok, err := tryPGPEncryptBatch(ctx, deps, sender, senderDomainID, matches, rule, autoSign, encryptSent, raw)
		if ok || err != nil {
			return out, evs, err
		}
	}
	return handleMissingKeys(deps, sender, senderDomainID, matches, rule, proto, required, raw)
}

func trySMIMEEncryptBatch(ctx context.Context, deps GatewayDeps, sender string, senderDomainID int64, matches []gatewayMatch, rule directory.GatewayEncryptionRule, autoSign, encryptSent bool, cipherName string, raw []byte, now time.Time) ([]byte, []directory.GatewayEncryptionEvent, bool, error) {
	certs, sources, ok := collectSMIMECerts(ctx, deps, senderDomainID, matches, now)
	if !ok {
		return raw, nil, false, nil
	}
	outer, inner := splitMIMEHeaders(raw)
	inner, signed, serr := signSMIMEIfEnabled(deps, sender, inner, autoSign)
	if serr != nil {
		return raw, nil, false, serr
	}
	if encryptSent && deps.Accounts != nil {
		if found, lok := discoverSMIMELocalUser(deps, sender, now); lok {
			certs = append(certs, found.Cert)
		}
	}
	encEntity, err := smime.EncryptWithCipher(inner, certs, cipherName)
	if err != nil {
		return raw, nil, false, err
	}
	evs := recordBatchEvents(deps, sender, senderDomainID, matches, rule, directory.GatewayEncModeSMIME, signed, directory.GatewayEncOutcomeEncrypted, sources, "")
	return joinMIMEHeaders(outer, encEntity), evs, true, nil
}

func collectSMIMECerts(ctx context.Context, deps GatewayDeps, senderDomainID int64, matches []gatewayMatch, now time.Time) ([]*x509.Certificate, []string, bool) {
	var certs []*x509.Certificate
	var sources []string
	for _, m := range matches {
		found, ok := DiscoverSMIMECert(ctx, deps, senderDomainID, m.rcpt, m.rule, now)
		if !ok {
			return nil, nil, false
		}
		certs = append(certs, found.Cert)
		sources = append(sources, found.Source)
	}
	return certs, sources, true
}

func signSMIMEIfEnabled(deps GatewayDeps, sender string, inner []byte, autoSign bool) ([]byte, bool, error) {
	if !autoSign || len(deps.WebmailSecret) == 0 || deps.Accounts == nil {
		return inner, false, nil
	}
	maildir, ok := deps.Accounts.Resolve(sender)
	if !ok {
		return inner, false, nil
	}
	sk, sc, uok := UnlockServerIdentity(maildir, deps.WebmailSecret)
	if !uok {
		return inner, false, nil
	}
	sEntity, serr := smime.Sign(inner, sc, sk)
	if serr != nil {
		return inner, false, fmt.Errorf("smimelife: auto-sign S/MIME: %w", serr)
	}
	return sEntity, true, nil
}

func tryPGPEncryptBatch(ctx context.Context, deps GatewayDeps, sender string, senderDomainID int64, matches []gatewayMatch, rule directory.GatewayEncryptionRule, autoSign, encryptSent bool, raw []byte) ([]byte, []directory.GatewayEncryptionEvent, bool, error) {
	var ents []*openpgp.Entity
	var sources []string
	for _, m := range matches {
		found, ok := DiscoverOpenPGPKey(ctx, deps, senderDomainID, m.rcpt, m.rule)
		if !ok {
			return raw, nil, false, nil
		}
		ents = append(ents, found.Entity)
		sources = append(sources, found.Source)
	}
	if encryptSent && deps.Accounts != nil {
		if found, ok := discoverPGPLocalUser(deps, sender); ok {
			ents = append(ents, found.Entity)
		}
	}
	outer, inner := splitMIMEHeaders(raw)
	encEntity, signed, err := encryptPGPEntity(deps, sender, inner, ents, autoSign)
	if err != nil {
		return raw, nil, false, err
	}
	evs := recordBatchEvents(deps, sender, senderDomainID, matches, rule, directory.GatewayEncModeOpenPGP, signed, directory.GatewayEncOutcomeEncrypted, sources, "")
	return joinMIMEHeaders(outer, encEntity), evs, true, nil
}

func encryptPGPEntity(deps GatewayDeps, sender string, inner []byte, ents []*openpgp.Entity, autoSign bool) ([]byte, bool, error) {
	if autoSign && len(deps.WebmailSecret) > 0 && deps.Accounts != nil {
		if maildir, ok := deps.Accounts.Resolve(sender); ok {
			if signer, uok := UnlockServerOpenPGP(maildir, deps.WebmailSecret); uok {
				out, err := hxpgp.SignAndEncrypt(inner, signer, ents)
				return out, true, err
			}
		}
	}
	out, err := hxpgp.Encrypt(inner, ents)
	return out, false, err
}

func handleMissingKeys(deps GatewayDeps, sender string, senderDomainID int64, matches []gatewayMatch, rule directory.GatewayEncryptionRule, proto string, required bool, raw []byte) ([]byte, []directory.GatewayEncryptionEvent, error) {
	sources := make([]string, len(matches))
	for i := range sources {
		sources[i] = "none"
	}
	if required {
		evs := recordBatchEvents(deps, sender, senderDomainID, matches, rule, proto, false, directory.GatewayEncOutcomeRejected, sources, "required recipient key not found")
		return raw, evs, fmt.Errorf("%w: rule %q requires %s encryption", ErrGatewayKeyMissing, rule.Name, proto)
	}
	evs := recordBatchEvents(deps, sender, senderDomainID, matches, rule, proto, false, directory.GatewayEncOutcomePlaintext, sources, "no recipient key found; sent plaintext")
	return raw, evs, nil
}

func recordBatchEvents(deps GatewayDeps, sender string, senderDomainID int64, matches []gatewayMatch, rule directory.GatewayEncryptionRule, proto string, signed bool, outcome string, sources []string, errMsg string) []directory.GatewayEncryptionEvent {
	evs := make([]directory.GatewayEncryptionEvent, 0, len(matches))
	for i, m := range matches {
		ev := directory.GatewayEncryptionEvent{
			DomainID: senderDomainID, RuleID: rule.ID, Sender: sender, Recipient: m.rcpt,
			Protocol: proto, Signed: signed, Outcome: outcome, KeySource: sources[i], ErrorMsg: errMsg,
		}
		emitGatewayEvent(deps, ev)
		evs = append(evs, ev)
	}
	return evs
}

func emitGatewayEvent(deps GatewayDeps, ev directory.GatewayEncryptionEvent) {
	if deps.Dir != nil {
		if err := deps.Dir.RecordGatewayEncryptionEvent(ev); err != nil {
			ev.ErrorMsg = err.Error()
		}
	}
	if deps.OnEvent != nil {
		deps.OnEvent(ev)
	}
}

func splitMIMEHeaders(raw []byte) (outerHeaders, innerEntity []byte) {
	canon := bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
	head, body, ok := bytes.Cut(canon, []byte("\r\n\r\n"))
	if !ok {
		return nil, append([]byte("Content-Type: text/plain; charset=UTF-8\r\n\r\n"), canon...)
	}
	outerLines, mimeLines := partitionHeaderLines(string(head))
	if len(mimeLines) == 0 {
		mimeLines = []string{"Content-Type: text/plain; charset=UTF-8"}
	}
	inner := strings.Join(mimeLines, "\r\n") + "\r\n\r\n" + string(body)
	return []byte(strings.Join(outerLines, "\r\n")), []byte(inner)
}

func partitionHeaderLines(head string) (outerLines, mimeLines []string) {
	unfolded := unfoldHeaders(head)
	for _, line := range unfolded {
		name, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(name))
		if low == "mime-version" || strings.HasPrefix(low, "content-") {
			mimeLines = append(mimeLines, line)
		} else {
			outerLines = append(outerLines, line)
		}
	}
	return outerLines, mimeLines
}

func unfoldHeaders(head string) []string {
	rawLines := strings.Split(head, "\r\n")
	var out []string
	for _, ln := range rawLines {
		if ln == "" {
			continue
		}
		if (ln[0] == ' ' || ln[0] == '\t') && len(out) > 0 {
			out[len(out)-1] += "\r\n" + ln
			continue
		}
		out = append(out, ln)
	}
	return out
}

func joinMIMEHeaders(outerHeaders, encEntity []byte) []byte {
	if len(outerHeaders) == 0 {
		return encEntity
	}
	out := make([]byte, 0, len(outerHeaders)+2+len(encEntity))
	out = append(out, outerHeaders...)
	out = append(out, "\r\n"...)
	return append(out, encEntity...)
}
