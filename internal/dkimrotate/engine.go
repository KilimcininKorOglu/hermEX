package dkimrotate

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dkimsign"
	"hermex/internal/logging"
)

// Store captures the directory operations required by the DKIM rotation engine.
type Store interface {
	ListDomains() ([]directory.DomainInfo, error)
	ListDKIMKeys(domain string) ([]directory.DKIMKeyInfo, error)
	EffectiveDKIMRotationPolicy(domain string) (directory.EffectiveDKIMRotationPolicy, error)
	StageDKIMKey(domain, selector, keyType string, privPEM []byte, publicTXT string) error
	MarkDKIMKeyDNSPublished(domain, selector string) error
	MarkDKIMKeyDNSVerified(domain, selector string, verifiedAtMs int64) error
	PromoteDKIMKey(domain, selector string, graceDays int, nowMs int64) error
	RetireDKIMKey(domain, selector string, nowMs int64) error
	UpdateDKIMRotationState(domain string, lastRotatedAtMs, lastCheckedAtMs int64, lastError string) error
	GetACMEDNSProvider(id int64) (directory.ACMEDNSProvider, bool, error)
	ResolveACMEDNSProviderForName(name string) (directory.ACMEDNSProvider, bool, error)
}

// ReconcileOutcome summarizes the action taken while reconciling a domain.
type ReconcileOutcome struct {
	Domain          string   `json:"domain"`
	StagedSelector  string   `json:"staged_selector,omitempty"`
	StagedSelectors []string `json:"staged_selectors,omitempty"`
	PromotedSelect  string   `json:"promoted_selector,omitempty"`
	PromotedSelects []string `json:"promoted_selectors,omitempty"`
	RetiredSelects  []string `json:"retired_selectors,omitempty"`
	AutoPublished   bool     `json:"auto_published,omitempty"`
	AwaitingDNS     string   `json:"awaiting_dns_selector,omitempty"`
	AwaitingDNSList []string `json:"awaiting_dns_selectors,omitempty"`
	CheckedAtMillis int64    `json:"checked_at"`
}

// Engine drives staged DKIM rotation, DNS verification, promotion, and retirement.
type Engine struct {
	Dir         Store
	LookupTXT   func(ctx context.Context, name string) ([]string, error)
	Publisher   DNSPublisher
	GenerateKey func(keyType string) ([]byte, string, error)
	Now         func() time.Time
	Logger      *logging.Logger
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) lookupTXT(ctx context.Context, name string) ([]string, error) {
	if e.LookupTXT != nil {
		return e.LookupTXT(ctx, name)
	}
	return net.DefaultResolver.LookupTXT(ctx, name)
}

func (e *Engine) generateKey(keyType string) ([]byte, string, error) {
	if e.GenerateKey != nil {
		return e.GenerateKey(keyType)
	}
	return dkimsign.GenerateKey(keyType)
}

func (e *Engine) publisher() DNSPublisher {
	if e.Publisher != nil {
		return e.Publisher
	}
	return NewLibDNSPublisher()
}

// RunPass reconciles DKIM rotation across every active domain.
func (e *Engine) RunPass(ctx context.Context) error {
	domains, err := e.Dir.ListDomains()
	if err != nil {
		return err
	}
	for i := range domains {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if domains[i].Status != 0 {
			continue
		}
		if _, rErr := e.ReconcileDomain(ctx, domains[i].Name, false); rErr != nil {
			e.warn("dkim_rotation.reconcile.fail", rErr, logging.Fields{"domain": domains[i].Name})
		}
	}
	return nil
}

// ReconcileDomain executes retirement, pending-DNS promotion, and optional key staging for domain.
func (e *Engine) ReconcileDomain(ctx context.Context, domain string, forceStage bool) (ReconcileOutcome, error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	now := e.now()
	nowMs := now.UnixMilli()
	out := ReconcileOutcome{Domain: dom, CheckedAtMillis: nowMs}

	pol, err := e.Dir.EffectiveDKIMRotationPolicy(dom)
	if err != nil {
		return out, err
	}
	keys, err := e.Dir.ListDKIMKeys(dom)
	if err != nil {
		return out, err
	}
	prov, hasProv := e.resolveDNSProvider(dom, pol)

	if err := e.retireExpiredKeys(ctx, dom, keys, pol, prov, hasProv, nowMs, &out); err != nil {
		e.recordState(dom, 0, nowMs, err.Error())
		return out, err
	}
	if err := e.processPendingKeys(ctx, dom, keys, pol, prov, hasProv, nowMs, &out); err != nil {
		e.recordState(dom, 0, nowMs, err.Error())
		return out, err
	}
	if refreshed, rErr := e.Dir.ListDKIMKeys(dom); rErr == nil {
		keys = refreshed
	}
	if err := e.maybeStageNextKey(ctx, dom, keys, pol, prov, hasProv, now, forceStage, &out); err != nil {
		e.recordState(dom, 0, nowMs, err.Error())
		return out, err
	}
	rotatedAt := int64(0)
	if out.PromotedSelect != "" {
		rotatedAt = nowMs
	}
	e.recordState(dom, rotatedAt, nowMs, "")
	return out, nil
}

// RetireSelectorNow finalizes retirement of a specific selector immediately (DNS cleanup/revoke + DB status).
func (e *Engine) RetireSelectorNow(ctx context.Context, domain, selector string) error {
	dom := strings.ToLower(strings.TrimSpace(domain))
	keys, err := e.Dir.ListDKIMKeys(dom)
	if err != nil {
		return err
	}
	pol, err := e.Dir.EffectiveDKIMRotationPolicy(dom)
	if err != nil {
		return err
	}
	prov, hasProv := e.resolveDNSProvider(dom, pol)
	for i := range keys {
		if keys[i].Selector != selector {
			continue
		}
		if keys[i].Status == directory.DKIMStatusActive && keys[i].Active {
			return fmt.Errorf("dkimrotate: cannot retire active selector %q; promote another key first", selector)
		}
		if err := e.cleanupRetiredDNS(ctx, dom, keys[i], pol, prov, hasProv); err != nil {
			return err
		}
		return e.Dir.RetireDKIMKey(dom, selector, e.now().UnixMilli())
	}
	return fmt.Errorf("dkimrotate: selector %q not found for %s", selector, dom)
}

func (e *Engine) resolveDNSProvider(domain string, pol directory.EffectiveDKIMRotationPolicy) (directory.ACMEDNSProvider, bool) {
	if !pol.AutoPublishDNS {
		return directory.ACMEDNSProvider{}, false
	}
	if pol.DNSProviderID != nil && *pol.DNSProviderID > 0 {
		p, ok, err := e.Dir.GetACMEDNSProvider(*pol.DNSProviderID)
		if err == nil && ok && isEligibleDKIMProvider(p) {
			return p, true
		}
	}
	p, ok, err := e.Dir.ResolveACMEDNSProviderForName(domain)
	if err == nil && ok && isEligibleDKIMProvider(p) {
		return p, true
	}
	return directory.ACMEDNSProvider{}, false
}

func isEligibleDKIMProvider(p directory.ACMEDNSProvider) bool {
	return p.Enabled && p.Provider != directory.ACMEDNSProviderAcmeDNS
}

func (e *Engine) retireExpiredKeys(
	ctx context.Context,
	domain string,
	keys []directory.DKIMKeyInfo,
	pol directory.EffectiveDKIMRotationPolicy,
	prov directory.ACMEDNSProvider,
	hasProv bool,
	nowMs int64,
	out *ReconcileOutcome,
) error {
	for i := range keys {
		k := keys[i]
		if k.Status != directory.DKIMStatusRetiring || k.RetireAfter <= 0 || nowMs < k.RetireAfter {
			continue
		}
		if err := e.cleanupRetiredDNS(ctx, domain, k, pol, prov, hasProv); err != nil {
			return err
		}
		if err := e.Dir.RetireDKIMKey(domain, k.Selector, nowMs); err != nil {
			return err
		}
		out.RetiredSelects = append(out.RetiredSelects, k.Selector)
		e.info("dkim_rotation.retired", logging.Fields{"domain": domain, "selector": k.Selector, "mode": pol.RevokeMode})
	}
	return nil
}

func (e *Engine) cleanupRetiredDNS(
	ctx context.Context,
	domain string,
	k directory.DKIMKeyInfo,
	pol directory.EffectiveDKIMRotationPolicy,
	prov directory.ACMEDNSProvider,
	hasProv bool,
) error {
	if !hasProv || !k.DNSPublished {
		return nil
	}
	if pol.RevokeMode == directory.DKIMRevokeEmptyP {
		return e.publisher().RevokeTXT(ctx, prov, domain, k.Selector, k.KeyType, k.PublicTXT)
	}
	return e.publisher().DeleteTXT(ctx, prov, domain, k.Selector, k.PublicTXT)
}

func (e *Engine) processPendingKeys(
	ctx context.Context,
	domain string,
	keys []directory.DKIMKeyInfo,
	pol directory.EffectiveDKIMRotationPolicy,
	prov directory.ACMEDNSProvider,
	hasProv bool,
	nowMs int64,
	out *ReconcileOutcome,
) error {
	isDual := isDualRotationPolicy(pol)
	for i := range keys {
		k := keys[i]
		if k.Status != directory.DKIMStatusPendingDNS || k.Active {
			continue
		}
		if err := e.processOnePendingKey(ctx, domain, &k, pol, prov, hasProv, nowMs, out); err != nil {
			return err
		}
		if !isDual {
			return nil
		}
	}
	return nil
}

func (e *Engine) processOnePendingKey(
	ctx context.Context,
	domain string,
	k *directory.DKIMKeyInfo,
	pol directory.EffectiveDKIMRotationPolicy,
	prov directory.ACMEDNSProvider,
	hasProv bool,
	nowMs int64,
	out *ReconcileOutcome,
) error {
	if err := e.ensurePublished(ctx, domain, k, hasProv, prov); err != nil {
		return err
	}
	recs, lErr := e.lookupTXT(ctx, k.Selector+"._domainkey."+domain)
	if lErr != nil || !VerifyPublishedDKIMTXT(recs, k.PublicTXT) {
		recordAwaiting(out, k.Selector)
		return nil
	}
	if err := e.Dir.MarkDKIMKeyDNSVerified(domain, k.Selector, nowMs); err != nil {
		return err
	}
	if err := e.Dir.PromoteDKIMKey(domain, k.Selector, pol.GracePeriodDays, nowMs); err != nil {
		return err
	}
	recordPromoted(out, k.Selector)
	e.info("dkim_rotation.promoted", logging.Fields{"domain": domain, "selector": k.Selector})
	return nil
}

func recordAwaiting(out *ReconcileOutcome, selector string) {
	if out.AwaitingDNS == "" {
		out.AwaitingDNS = selector
	}
	out.AwaitingDNSList = append(out.AwaitingDNSList, selector)
}

func recordPromoted(out *ReconcileOutcome, selector string) {
	if out.PromotedSelect == "" {
		out.PromotedSelect = selector
	}
	out.PromotedSelects = append(out.PromotedSelects, selector)
	if out.AwaitingDNS == selector {
		out.AwaitingDNS = ""
	}
}

func recordStaged(out *ReconcileOutcome, selector string) {
	if out.StagedSelector == "" {
		out.StagedSelector = selector
	}
	out.StagedSelectors = append(out.StagedSelectors, selector)
	recordAwaiting(out, selector)
}

func (e *Engine) ensurePublished(ctx context.Context, domain string, k *directory.DKIMKeyInfo, hasProv bool, prov directory.ACMEDNSProvider) error {
	if k.DNSPublished || !hasProv {
		return nil
	}
	if err := e.publisher().PublishTXT(ctx, prov, domain, k.Selector, k.PublicTXT); err != nil {
		return err
	}
	k.DNSPublished = true
	return e.Dir.MarkDKIMKeyDNSPublished(domain, k.Selector)
}

func (e *Engine) maybeStageNextKey(
	ctx context.Context,
	domain string,
	keys []directory.DKIMKeyInfo,
	pol directory.EffectiveDKIMRotationPolicy,
	prov directory.ACMEDNSProvider,
	hasProv bool,
	now time.Time,
	forceStage bool,
	out *ReconcileOutcome,
) error {
	if !isDualRotationPolicy(pol) {
		if hasPendingKey(keys) || out.PromotedSelect != "" {
			return nil
		}
		if !forceStage && (!pol.Enabled || !isRotationDue(pol, keys, now)) {
			return nil
		}
		sel := NextSelector(pol.SelectorPrefix, keys, now)
		return e.stageOneKey(ctx, domain, sel, pol.KeyType, prov, hasProv, out)
	}
	return e.maybeStageDualKeys(ctx, domain, keys, pol, prov, hasProv, now, forceStage, out)
}

func (e *Engine) maybeStageDualKeys(
	ctx context.Context,
	domain string,
	keys []directory.DKIMKeyInfo,
	pol directory.EffectiveDKIMRotationPolicy,
	prov directory.ACMEDNSProvider,
	hasProv bool,
	now time.Time,
	forceStage bool,
	out *ReconcileOutcome,
) error {
	promotedTypes := promotedKeyTypes(keys, out.PromotedSelects)
	tracked := append([]directory.DKIMKeyInfo(nil), keys...)
	for _, kt := range []string{dkimsign.KeyRSA, dkimsign.KeyEd25519} {
		if hasPendingKeyType(tracked, kt) || promotedTypes[kt] {
			continue
		}
		if !forceStage && (!pol.Enabled || !isRotationDueForKeyType(pol, tracked, kt, now)) {
			continue
		}
		sel := NextSelectorForKeyType(pol.SelectorPrefix, kt, tracked, now)
		if err := e.stageOneKey(ctx, domain, sel, kt, prov, hasProv, out); err != nil {
			return err
		}
		tracked = append(tracked, directory.DKIMKeyInfo{Selector: sel, KeyType: kt, Status: directory.DKIMStatusPendingDNS})
	}
	return nil
}

func (e *Engine) stageOneKey(
	ctx context.Context,
	domain, sel, keyType string,
	prov directory.ACMEDNSProvider,
	hasProv bool,
	out *ReconcileOutcome,
) error {
	privPEM, pubTXT, err := e.generateKey(keyType)
	if err != nil {
		return err
	}
	if err := e.Dir.StageDKIMKey(domain, sel, keyType, privPEM, pubTXT); err != nil {
		return err
	}
	recordStaged(out, sel)
	if err := e.publishStagedDKIM(ctx, domain, sel, pubTXT, prov, hasProv, out); err != nil {
		return err
	}
	e.info("dkim_rotation.staged", logging.Fields{"domain": domain, "selector": sel, "key_type": keyType, "auto_published": out.AutoPublished})
	return nil
}

func (e *Engine) publishStagedDKIM(
	ctx context.Context,
	domain, sel, pubTXT string,
	prov directory.ACMEDNSProvider,
	hasProv bool,
	out *ReconcileOutcome,
) error {
	if !hasProv {
		return nil
	}
	if err := e.publisher().PublishTXT(ctx, prov, domain, sel, pubTXT); err != nil {
		return err
	}
	if err := e.Dir.MarkDKIMKeyDNSPublished(domain, sel); err != nil {
		return err
	}
	out.AutoPublished = true
	return nil
}

func isDualRotationPolicy(pol directory.EffectiveDKIMRotationPolicy) bool {
	return strings.EqualFold(strings.TrimSpace(pol.KeyType), directory.DKIMKeyTypeDual)
}

func hasPendingKey(keys []directory.DKIMKeyInfo) bool {
	for i := range keys {
		if keys[i].Status == directory.DKIMStatusPendingDNS && !keys[i].Active {
			return true
		}
	}
	return false
}

func hasPendingKeyType(keys []directory.DKIMKeyInfo, keyType string) bool {
	for i := range keys {
		if keys[i].Status == directory.DKIMStatusPendingDNS && !keys[i].Active && normalizeKeyType(keys[i].KeyType) == keyType {
			return true
		}
	}
	return false
}

func promotedKeyTypes(keys []directory.DKIMKeyInfo, promoted []string) map[string]bool {
	out := map[string]bool{}
	for _, sel := range promoted {
		for i := range keys {
			if keys[i].Selector == sel {
				out[normalizeKeyType(keys[i].KeyType)] = true
			}
		}
	}
	return out
}

func normalizeKeyType(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == dkimsign.KeyEd25519 {
		return dkimsign.KeyEd25519
	}
	return dkimsign.KeyRSA
}

func isRotationDue(pol directory.EffectiveDKIMRotationPolicy, keys []directory.DKIMKeyInfo, now time.Time) bool {
	interval := time.Duration(pol.IntervalDays) * 24 * time.Hour
	var anchorMs int64
	for i := range keys {
		if keys[i].Active && keys[i].Status == directory.DKIMStatusActive {
			anchorMs = max(keys[i].ActivatedAt, keys[i].CreatedAt)
			break
		}
	}
	if anchorMs == 0 {
		anchorMs = pol.LastRotatedAt
	}
	if anchorMs == 0 {
		return len(keys) == 0
	}
	return now.Sub(time.UnixMilli(anchorMs)) >= interval
}

func isRotationDueForKeyType(pol directory.EffectiveDKIMRotationPolicy, keys []directory.DKIMKeyInfo, keyType string, now time.Time) bool {
	interval := time.Duration(pol.IntervalDays) * 24 * time.Hour
	var anchorMs int64
	for i := range keys {
		if keys[i].Active && keys[i].Status == directory.DKIMStatusActive && normalizeKeyType(keys[i].KeyType) == keyType {
			anchorMs = max(keys[i].ActivatedAt, keys[i].CreatedAt)
			break
		}
	}
	if anchorMs == 0 {
		return true
	}
	return now.Sub(time.UnixMilli(anchorMs)) >= interval
}

func (e *Engine) recordState(domain string, rotatedAtMs, checkedAtMs int64, lastErr string) {
	if err := e.Dir.UpdateDKIMRotationState(domain, rotatedAtMs, checkedAtMs, lastErr); err != nil {
		e.warn("dkim_rotation.state_update.fail", err, logging.Fields{"domain": domain})
	}
}

func (e *Engine) info(name string, fields logging.Fields) {
	if e.Logger != nil {
		e.Logger.Info(logging.Admin, name, fields)
	}
}

func (e *Engine) warn(name string, err error, fields logging.Fields) {
	if e.Logger != nil {
		e.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Admin, Name: name, Fields: fields, Err: err.Error()})
	}
}
