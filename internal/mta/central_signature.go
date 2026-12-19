package mta

import (
	"context"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/signature"
	"hermex/internal/transportrule"
)

// CentralSignatureDirectory declares the directory operations used by the MTA
// central signature and campaign banner injection hook.
type CentralSignatureDirectory interface {
	signature.Directory
	IsLocalDomain(domain string) (bool, error)
}

type centralSigConfig struct {
	dir    CentralSignatureDirectory
	logger *logging.Logger
}

var centralSigCtx atomic.Pointer[centralSigConfig]

// EnableCentralSignatures installs the package-level central signature and
// campaign banner engine across outgoing submission paths. A nil dir disables it.
func EnableCentralSignatures(dir CentralSignatureDirectory, logger *logging.Logger) {
	if dir == nil {
		centralSigCtx.Store(nil)
		return
	}
	centralSigCtx.Store(&centralSigConfig{dir: dir, logger: logger})
}

func applyCentralSignatures(accounts directory.Accounts, sender, direction string, raw []byte, now time.Time) ([]byte, error) {
	cfg := centralSigCtx.Load()
	if cfg == nil || strings.TrimSpace(sender) == "" {
		return raw, nil
	}
	match, err := signature.Resolve(cfg.dir, sender, direction, now)
	if err != nil {
		logging.SettingsReadFailed(cfg.logger, "mta", "central_signatures", "central signature lookup failed, failing open", err)
		return raw, nil
	}
	if match.Template == nil && len(match.Banners) == 0 {
		return raw, nil
	}
	photo := loadSenderPhoto(accounts, sender)
	res := signature.Apply(raw, sender, match, photo)
	if res.Outcome == signature.OutcomeRejected {
		return raw, &TransportRuleRejectedError{RuleName: "central_signature", Reason: res.Reason}
	}
	return res.Raw, nil
}

func loadSenderPhoto(accounts directory.Accounts, sender string) []byte {
	if accounts == nil {
		return nil
	}
	if rr, ok := accounts.(routeResolver); ok {
		maildir, nodeID, found := rr.ResolveRoute(sender)
		if !found {
			return nil
		}
		if nodeID > 0 {
			if bridge := podBridgeHook.Load(); bridge != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				raw, err := bridge.GetPhoto(ctx, nodeID, sender)
				if err == nil && len(raw) > 0 {
					return raw
				}
			}
		}
		return readLocalStorePhoto(maildir)
	}
	maildir, found := accounts.Resolve(sender)
	if !found || maildir == "" {
		return nil
	}
	return readLocalStorePhoto(maildir)
}

func readLocalStorePhoto(maildir string) []byte {
	if maildir == "" {
		return nil
	}
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return nil
	}
	defer func() {
		if cErr := closeMailbox(st); cErr != nil {
			logSentCopy(maildir, "central-sig-photo-close", cErr)
		}
	}()
	raw, err := st.UserPhoto()
	if err != nil {
		return nil
	}
	return raw
}

func directionForTarget(accounts directory.Accounts, targetAddr string) string {
	cfg := centralSigCtx.Load()
	if cfg == nil {
		return directory.SignatureDirectionExternal
	}
	dom := domainPart(targetAddr)
	if dom == "" {
		return directory.SignatureDirectionExternal
	}
	local, err := cfg.dir.IsLocalDomain(dom)
	if err != nil {
		return directory.SignatureDirectionExternal
	}
	if local {
		return directory.SignatureDirectionInternal
	}
	if accounts != nil {
		if mbox, ok := accounts.Resolve(targetAddr); ok && mbox != "" {
			return directory.SignatureDirectionInternal
		}
	}
	return directory.SignatureDirectionExternal
}

func applySessionCentralSignatures(accounts directory.Accounts, authUser, from string, sc *scoring, raw []byte, hasLocal, hasRelay bool, received time.Time) ([]byte, error) {
	if authUser == "" {
		return raw, nil
	}
	relayRaw := raw
	if hasLocal {
		nextLocal, err := applyCentralSignatures(accounts, from, directory.SignatureDirectionInternal, sc.raw, received)
		if err != nil {
			return raw, err
		}
		sc.raw = nextLocal
	}
	if hasRelay {
		nextRelay, err := applyCentralSignatures(accounts, from, directory.SignatureDirectionExternal, raw, received)
		if err != nil {
			return raw, err
		}
		relayRaw = nextRelay
	}
	return relayRaw, nil
}

func applyCentralSigPerDeliveryItem(accounts directory.Accounts, from string, baseRaw []byte, items []transportrule.DeliveryItem, received time.Time) (kept []transportrule.DeliveryItem, bases [][]byte, blocked []transportrule.BlockedItem) {
	if centralSigCtx.Load() == nil || strings.TrimSpace(from) == "" {
		bases = make([][]byte, len(items))
		for i := range items {
			bases[i] = baseRaw
		}
		return items, bases, nil
	}
	cache := map[string][]byte{}
	blockErr := map[string]error{}
	for i := range items {
		dir := directionForTarget(accounts, items[i].Target)
		if _, done := cache[dir]; !done {
			signed, err := applyCentralSignatures(accounts, from, dir, baseRaw, received)
			cache[dir] = signed
			blockErr[dir] = err
		}
		if err := blockErr[dir]; err != nil {
			blocked = append(blocked, transportrule.BlockedItem{
				Recipient: items[i].Target,
				RuleName:  "central_signature",
				Reason:    err.Error(),
			})
			continue
		}
		kept = append(kept, items[i])
		bases = append(bases, cache[dir])
	}
	return kept, bases, blocked
}

func applySubmissionCentralSignatures(accounts directory.Accounts, from string, leaves []string, localRaw, relayRaw []byte, received time.Time) (outLocal, outRelay []byte, err error) {
	hasLocal, hasExternal := classifyLeafDirections(accounts, leaves)
	outLocal = localRaw
	outRelay = relayRaw
	if hasLocal {
		outLocal, err = applyCentralSignatures(accounts, from, directory.SignatureDirectionInternal, localRaw, received)
		if err != nil {
			return localRaw, relayRaw, err
		}
	}
	if hasExternal {
		outRelay, err = applyCentralSignatures(accounts, from, directory.SignatureDirectionExternal, relayRaw, received)
		if err != nil {
			return localRaw, relayRaw, err
		}
	}
	return outLocal, outRelay, nil
}

func classifyLeafDirections(accounts directory.Accounts, leaves []string) (hasLocal, hasExternal bool) {
	for i := range leaves {
		if directionForTarget(accounts, leaves[i]) == directory.SignatureDirectionInternal {
			hasLocal = true
		} else {
			hasExternal = true
		}
	}
	return hasLocal, hasExternal
}
