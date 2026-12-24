package mta

import (
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	hxpgp "hermex/internal/openpgp"
)

func domainAutocryptEnabled(dir SMIMELifecycleDirectory, sender string) bool {
	dom := strings.ToLower(domainPart(sender))
	if dom == "" || dir == nil {
		return false
	}
	doms, err := dir.ListDomains()
	if err != nil {
		return false
	}
	for _, d := range doms {
		if d.Status == 0 && strings.EqualFold(d.Name, dom) {
			return d.AutocryptEnabled
		}
	}
	return false
}

// injectOutboundAutocrypt attaches an Autocrypt Level 1.1 header to outbound
// mail when the sender's domain enables autocrypt_enabled and the sender holds
// an active non-revoked OpenPGP identity with Autocrypt enabled. Failures fail
// open so mail delivery is never blocked by an optional header.
func injectOutboundAutocrypt(accounts directory.Accounts, from string, raw []byte) []byte {
	cfg := smimeGatewayCtx.Load()
	if cfg == nil || accounts == nil || hxpgp.HasHeader(raw, "Autocrypt") {
		return raw
	}
	if !domainAutocryptEnabled(cfg.dir, from) {
		return raw
	}
	maildir, ok := accounts.Resolve(from)
	if !ok || maildir == "" {
		return raw
	}
	hdrVal, ok := buildSenderAutocryptHeader(maildir, from)
	if !ok {
		return raw
	}
	return hxpgp.InjectHeader(raw, "Autocrypt", hdrVal)
}

func buildSenderAutocryptHeader(maildir, from string) (string, bool) {
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return "", false
	}
	defer func() {
		if cErr := closeMailbox(st); cErr != nil {
			logPassFailure("autocrypt-outbound-close", from, nil, cErr)
		}
	}()
	id, ok, err := st.GetOpenPGPIdentity()
	if err != nil || !ok {
		return "", false
	}
	return buildIdentityAutocryptHeader(id, from)
}

func buildIdentityAutocryptHeader(id objectstore.OpenPGPIdentity, from string) (string, bool) {
	if !id.IsAutocryptEnabled() || id.PublicKey == "" {
		return "", false
	}
	ent, info, err := hxpgp.ParsePublicKey(id.PublicKey)
	if err != nil || ent == nil || info.Revoked {
		return "", false
	}
	val, err := hxpgp.BuildAutocryptHeader(from, id.EffectivePreferEncrypt(), ent)
	if err != nil {
		return "", false
	}
	return val, true
}

// processInboundAutocrypt updates a local recipient's PrAutocryptPeers record
// from an accepted non-spam message per Autocrypt Level 1.1 §Updating Peer State.
// Spam/Junk deliveries and multipart/report messages are ignored.
func processInboundAutocrypt(accounts directory.Accounts, recipient, maildir string, raw []byte, received time.Time, isSpam bool, logger *logging.Logger) {
	if !inboundAutocryptAllowed(recipient, maildir, isSpam) {
		return
	}
	fromAddr, effDate, hdr, hasHdr, skip := hxpgp.ExtractValidAutocrypt(raw, received)
	if skip || fromAddr == "" {
		return
	}
	saveInboundAutocrypt(maildir, recipient, fromAddr, effDate, hdr, hasHdr, logger)
}

func inboundAutocryptAllowed(recipient, maildir string, isSpam bool) bool {
	if isSpam || maildir == "" {
		return false
	}
	cfg := smimeGatewayCtx.Load()
	return cfg == nil || domainAutocryptEnabled(cfg.dir, recipient)
}

func saveInboundAutocrypt(maildir, recipient, fromAddr string, effDate time.Time, hdr hxpgp.AutocryptHeader, hasHdr bool, logger *logging.Logger) {
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return
	}
	defer func() {
		if cErr := closeMailbox(st); cErr != nil && logger != nil {
			logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "autocrypt.close.fail", User: recipient, Err: cErr.Error()})
		}
	}()
	if err := applyAutocryptPeerUpdate(st, fromAddr, effDate, hdr, hasHdr); err != nil && logger != nil {
		logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "autocrypt.update.fail", User: recipient, Err: err.Error()})
	}
}

func applyAutocryptPeerUpdate(st *objectstore.Store, fromAddr string, effDate time.Time, hdr hxpgp.AutocryptHeader, hasHdr bool) error {
	cur, exists, err := st.GetAutocryptPeer(fromAddr)
	if err != nil {
		return err
	}
	ts := effDate.UTC().Unix()
	if exists && cur.AutocryptTimestamp > ts {
		return nil
	}
	cur.Addr = fromAddr
	changed := false
	if ts > cur.LastSeen {
		cur.LastSeen = ts
		changed = true
	}
	if hasHdr {
		cur.AutocryptTimestamp = ts
		cur.PublicKey = hdr.Armor
		cur.PreferEncrypt = hdr.PreferEncrypt
		changed = true
	}
	if !changed {
		return nil
	}
	return st.SetAutocryptPeer(cur)
}
