package mta

import (
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/irm"
	"hermex/internal/transportrule"
)

func irmProviderFromAccounts(accounts directory.Accounts) irm.Provider {
	p, ok := accounts.(irm.Provider)
	if !ok {
		return nil
	}
	return p
}

// applySubmissionIRM validates any client-supplied IRM template header, strips
// spoofable X-Hermex-IRM-* headers, stamps authoritative metadata, and enforces
// external_policy == block_external when any recipient is outside hosted domains.
func applySubmissionIRM(accounts directory.Accounts, from string, recipients []string, raw []byte, now time.Time) ([]byte, error) {
	meta := irm.ExtractFromHeaders(raw)
	if meta.TemplateUUID == "" {
		return irm.StripClientIRMHeaders(raw), nil
	}
	prov := irmProviderFromAccounts(accounts)
	if prov == nil {
		return irm.StripClientIRMHeaders(raw), nil
	}
	cfg, tpl, err := irm.ResolveEnabledTemplate(prov, meta.TemplateUUID)
	if err != nil {
		return irm.StripClientIRMHeaders(raw), err
	}
	if cfg.ExternalPolicy == directory.IRMExternalBlock && hasExternalRecipient(accounts, recipients) {
		return nil, irm.ErrIRMExternalBlocked
	}
	exp := meta.ExpiresAt
	if exp.IsZero() {
		exp = irm.ComputeExpiry(tpl, now)
	}
	return irm.StampMIMEHeaders(raw, tpl, from, exp), nil
}

func applyItemIRMTemplate(accounts directory.Accounts, from string, item transportrule.DeliveryItem, raw []byte, now time.Time) ([]byte, error) {
	tplID := strings.TrimSpace(item.IRMTemplateID)
	if tplID == "" {
		return raw, nil
	}
	prov := irmProviderFromAccounts(accounts)
	if prov == nil {
		return raw, nil
	}
	cfg, tpl, err := irm.ResolveEnabledTemplate(prov, tplID)
	if err != nil {
		return raw, nil
	}
	if cfg.ExternalPolicy == directory.IRMExternalBlock && hasExternalRecipient(accounts, []string{item.Target}) {
		return nil, irm.ErrIRMExternalBlocked
	}
	return irm.StampMIMEHeaders(raw, tpl, from, irm.ComputeExpiry(tpl, now)), nil
}

type domainChecker interface {
	HasDomain(domain string) bool
}

func hasExternalRecipient(accounts directory.Accounts, recipients []string) bool {
	if accounts == nil {
		return false
	}
	dc, hasDC := accounts.(domainChecker)
	for i := range recipients {
		addr := strings.TrimSpace(recipients[i])
		if addr == "" {
			continue
		}
		if _, local := accounts.Resolve(addr); local {
			continue
		}
		dom := domainPart(addr)
		if dom == "" || !hasDC || !dc.HasDomain(dom) {
			return true
		}
	}
	return false
}
