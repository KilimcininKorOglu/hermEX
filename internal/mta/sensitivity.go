package mta

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/irm"
	"hermex/internal/logging"
	"hermex/internal/observability"
	"hermex/internal/sensitivity"
	"hermex/internal/smimelife"
)

// SensitivityBlockedError signals a permanent policy rejection from sensitivity labels.
type SensitivityBlockedError struct {
	LabelName string
	Reason    string
}

func (e *SensitivityBlockedError) Error() string {
	if e.Reason != "" {
		return "5.7.1 " + e.Reason
	}
	return fmt.Sprintf("5.7.1 blocked by sensitivity label %q", e.LabelName)
}

// TerminalDelivery reports true so queued retries drop policy-blocked messages.
func (*SensitivityBlockedError) TerminalDelivery() bool { return true }

type sensitivityConfig struct {
	prov   sensitivity.Provider
	logger *logging.Logger
}

var sensitivityCtx atomic.Pointer[sensitivityConfig]

// EnableSensitivity installs the live sensitivity label policy engine across MTA paths.
func EnableSensitivity(prov sensitivity.Provider, logger *logging.Logger) {
	if prov == nil {
		sensitivityCtx.Store(nil)
		return
	}
	sensitivityCtx.Store(&sensitivityConfig{prov: prov, logger: logger})
}

func stripUntrustedSensitivityHeaders(raw []byte) []byte {
	return sensitivity.StripClientHeaders(raw, false)
}

func applySensitivityForRuleItem(accounts directory.Accounts, sender, rcpt, forcedLabelID string, forceEncrypt bool, raw []byte, received time.Time) ([]byte, error) {
	cfg := sensitivityCtx.Load()
	if cfg == nil || cfg.prov == nil {
		return raw, nil
	}
	sCfg, _, err := cfg.prov.GetSensitivityLabelSettings()
	if err != nil || !sCfg.Enabled {
		return raw, nil
	}
	existing := sensitivity.ExtractFromHeaders(raw)
	lbl, hasLbl, err := sensitivity.PickHighestLabel(cfg.prov, existing.LabelUUID, forcedLabelID)
	if err != nil || !hasLbl {
		if forceEncrypt {
			return encryptForSensitivity(cfg.logger, sender, []string{rcpt}, raw, directory.SensitivityEncryptRequired)
		}
		return raw, err
	}
	out := sensitivity.StampMIMEHeaders(raw, lbl, received)
	out, irmErr := applyLabelLinkedIRM(accounts, sender, rcpt, lbl, out, received)
	if irmErr != nil {
		return nil, irmErr
	}
	return enforceLabelExternalAndEncrypt(accounts, cfg, sCfg, sender, rcpt, lbl, forceEncrypt, out)
}

func applyLabelLinkedIRM(accounts directory.Accounts, sender, rcpt string, lbl directory.SensitivityLabel, raw []byte, received time.Time) ([]byte, error) {
	if lbl.IRMTemplateUUID == "" || strings.TrimSpace(irm.ExtractFromHeaders(raw).TemplateUUID) != "" {
		return raw, nil
	}
	prov, ok := accounts.(irm.Provider)
	if !ok {
		return raw, nil
	}
	irmCfg, tpl, err := irm.ResolveEnabledTemplate(prov, lbl.IRMTemplateUUID)
	if err != nil {
		return raw, nil
	}
	if irmCfg.ExternalPolicy == directory.IRMExternalBlock && isExternalAddr(accounts, rcpt) {
		return nil, &SensitivityBlockedError{LabelName: lbl.Name, Reason: "external delivery blocked by IRM template linked to sensitivity label"}
	}
	return irm.StampMIMEHeaders(raw, tpl, sender, irm.ComputeExpiry(tpl, received)), nil
}

func enforceLabelExternalAndEncrypt(
	accounts directory.Accounts,
	cfg *sensitivityConfig,
	sCfg directory.SensitivityLabelSettings,
	sender, rcpt string,
	lbl directory.SensitivityLabel,
	forceEncrypt bool,
	raw []byte,
) ([]byte, error) {
	isExt := isExternalAddr(accounts, rcpt)
	out, err := applyLabelExternalPolicy(cfg, sender, rcpt, isExt, lbl, raw)
	if err != nil {
		return nil, err
	}
	mode := effectiveSensitivityEncryptMode(lbl, isExt, forceEncrypt)
	if (!sCfg.AutoEncryptEnabled && !forceEncrypt) || mode == "" || mode == directory.SensitivityEncryptNone {
		return out, nil
	}
	return encryptForSensitivity(cfg.logger, sender, []string{rcpt}, out, mode)
}

func applyLabelExternalPolicy(cfg *sensitivityConfig, sender, rcpt string, isExt bool, lbl directory.SensitivityLabel, raw []byte) ([]byte, error) {
	if !isExt {
		return raw, nil
	}
	if lbl.ExternalPolicy == directory.SensitivityExternalBlock {
		logSensitivityEvent(cfg.logger, "sensitivity.external_blocked", sender, rcpt, lbl.Name)
		return nil, &SensitivityBlockedError{LabelName: lbl.Name, Reason: "external delivery blocked for sensitivity label " + lbl.Name}
	}
	if lbl.ExternalPolicy == directory.SensitivityExternalWarn {
		return sensitivity.AddWarningHeader(raw, "external-delivery:"+lbl.Name), nil
	}
	return raw, nil
}

func effectiveSensitivityEncryptMode(lbl directory.SensitivityLabel, isExt, forceEncrypt bool) string {
	if forceEncrypt || (isExt && lbl.ExternalPolicy == directory.SensitivityExternalRequireEncrypt) {
		return directory.SensitivityEncryptRequired
	}
	return lbl.AutoEncryptMode
}

func encryptForSensitivity(logger *logging.Logger, sender string, recipients []string, raw []byte, mode string) ([]byte, error) {
	gw := smimeGatewayCtx.Load()
	if gw == nil || len(recipients) == 0 {
		if mode == directory.SensitivityEncryptRequired {
			return nil, &SensitivityBlockedError{Reason: "encryption required by sensitivity policy but gateway encryption is unavailable"}
		}
		return raw, nil
	}
	domID := resolveSenderDomainID(gw.dir, sender)
	deps := smimelife.GatewayDeps{
		Dir:           gw.dir,
		Accounts:      gw.accounts,
		WebmailSecret: gw.webmailSecret,
		OnEvent: func(ev directory.GatewayEncryptionEvent) {
			observability.RecordGatewayEncryption(ev.Protocol, ev.Outcome)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, evs, err := smimelife.ApplyGatewayEncryption(ctx, deps, sender, domID, recipients, raw)
	if err != nil {
		if logger != nil {
			logger.Emit(logging.Event{
				Level:     logging.LevelWarn,
				Subsystem: logging.MTA,
				Name:      "sensitivity.encrypt_error",
				Fields:    logging.Fields{"from": sender, "err": err.Error()},
			})
		}
		if mode == directory.SensitivityEncryptRequired {
			return nil, &SensitivityBlockedError{Reason: "encryption required by sensitivity policy failed"}
		}
		return raw, nil
	}
	if mode == directory.SensitivityEncryptRequired && len(evs) == 0 {
		return nil, &SensitivityBlockedError{Reason: "required recipient encryption key not found for sensitivity policy"}
	}
	return out, nil
}

func checkSubmissionRequireLabel(raw []byte) error {
	cfg := sensitivityCtx.Load()
	if cfg == nil || cfg.prov == nil {
		return nil
	}
	sCfg, _, err := cfg.prov.GetSensitivityLabelSettings()
	if err != nil || !sCfg.Enabled || !sCfg.RequireLabel {
		return nil
	}
	if sensitivity.ExtractFromHeaders(raw).LabelUUID == "" {
		return &SensitivityBlockedError{Reason: "a sensitivity label is required before sending"}
	}
	return nil
}

type mtaAutoDomainResolver struct {
	accounts directory.Accounts
}

func (r mtaAutoDomainResolver) ResolveDomain(domain string) (int64, int64, bool, error) {
	if ds, ok := r.accounts.(interface {
		DomainScope(string) (int64, int64, bool, error)
	}); ok {
		return ds.DomainScope(domain)
	}
	if ld, ok := r.accounts.(directory.LocalDomains); ok {
		local, err := ld.IsLocalDomain(domain)
		return 0, 0, local, err
	}
	return 0, 0, false, nil
}

func applySubmissionAutoLabel(accounts directory.Accounts, sender string, recipients []string, raw []byte, received time.Time) []byte {
	return applyAutoLabelForDirection(accounts, sender, recipients, raw, "", received)
}

func applyInboundAutoLabel(accounts directory.Accounts, sender string, recipients []string, raw []byte, received time.Time) []byte {
	return applyAutoLabelForDirection(accounts, sender, recipients, raw, directory.RuleDirInbound, received)
}

func applyAutoLabelForDirection(accounts directory.Accounts, sender string, recipients []string, raw []byte, direction string, received time.Time) []byte {
	cfg := sensitivityCtx.Load()
	if cfg == nil || cfg.prov == nil || len(raw) == 0 {
		return raw
	}
	autoProv, ok := cfg.prov.(sensitivity.AutoLabelProvider)
	if !ok {
		return raw
	}
	existing := sensitivity.ExtractFromHeaders(raw)
	res, err := sensitivity.EvaluateAutoLabel(autoProv, sensitivity.AutoLabelInput{
		Sender:          sender,
		Recipients:      recipients,
		Raw:             raw,
		ManualLabelUUID: existing.LabelUUID,
		Direction:       direction,
		Resolver:        mtaAutoDomainResolver{accounts: accounts},
	})
	if err != nil {
		logging.SettingsReadFailed(cfg.logger, "mta", "sensitivity_auto_label", "auto-label evaluation failed, failing open", err)
		return raw
	}
	if res.AppliedLabel == nil || res.AppliedRule == nil {
		return raw
	}
	return stampMatchedAutoLabel(cfg.prov, raw, res.AppliedLabel.LabelUUID, res.AppliedRule.RuleName, received)
}

func stampMatchedAutoLabel(prov sensitivity.Provider, raw []byte, labelUUID, ruleName string, received time.Time) []byte {
	lbl, found, lErr := prov.GetSensitivityLabelByUUID(labelUUID)
	if lErr != nil || !found || !lbl.Enabled {
		return raw
	}
	stamped := sensitivity.StampMIMEHeaders(raw, lbl, received)
	return sensitivity.StampAutoHeader(stamped, ruleName, directory.AutoLabelModeApply)
}

func isExternalAddr(accounts directory.Accounts, addr string) bool {
	if accounts == nil {
		return false
	}
	ld, ok := accounts.(directory.LocalDomains)
	if !ok {
		return false
	}
	dom := strings.ToLower(domainPart(addr))
	if dom == "" {
		return false
	}
	local, err := ld.IsLocalDomain(dom)
	if err != nil {
		return false
	}
	return !local
}

func logSensitivityEvent(logger *logging.Logger, name, from, rcpt, label string) {
	if logger == nil {
		return
	}
	logger.Emit(logging.Event{
		Level:     logging.LevelWarn,
		Subsystem: logging.MTA,
		Name:      name,
		Fields:    logging.Fields{"from": from, "recipient": rcpt, "label": label},
	})
}

func asSensitivityBlocked(err error) (*SensitivityBlockedError, bool) {
	return errors.AsType[*SensitivityBlockedError](err)
}
