package mta

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/inboundroute"
	"hermex/internal/logging"
)

type inboundRouteStore interface {
	ListActiveInboundRoutesForDomain(domainName string) ([]directory.InboundRoute, error)
	EnqueueInboundRouteDelivery(deliv directory.InboundRouteDelivery) (int64, string, error)
	StoreInboundRouteAttachment(att directory.InboundRouteAttachment) error
	InboundAttachmentSigningKey() ([]byte, bool)
}

func newMTAInboundUID() (string, error) {
	var raw [16]byte
	n, err := rand.Read(raw[:])
	if err != nil {
		return "", err
	}
	if n != len(raw) {
		return "", errors.New("mta: short random read")
	}
	return "inb_" + hex.EncodeToString(raw[:]), nil
}

// routeVirtualInboundConsume accepts an unprovisioned recipient in a hosted domain
// when an active consume-mode inbound route matches it (e.g. support+ticket@, invoices@).
func (s *session) routeVirtualInboundConsume(to string) (bool, error) {
	store, ok := s.accounts.(inboundRouteStore)
	if !ok {
		return false, nil
	}
	dom := domainPart(to)
	if dom == "" {
		return false, nil
	}
	if external, err := isExternalDomain(s.accounts, to); err != nil {
		return true, s.tempRouteFailure(to, err)
	} else if external && !hasLocalParentDomain(s.accounts, dom) {
		return false, nil
	}
	routes, err := store.ListActiveInboundRoutesForDomain(dom)
	if err != nil {
		return true, s.tempRouteFailure(to, err)
	}
	if !inboundroute.MatchesConsumeRecipient(routes, to) {
		return false, nil
	}
	addr := strings.ToLower(strings.TrimSpace(to))
	s.appendInboundVirtual(addr)
	return true, nil
}

func hasLocalParentDomain(accounts directory.Accounts, dom string) bool {
	ld, ok := accounts.(directory.LocalDomains)
	if !ok {
		return false
	}
	cands := directory.CandidateParentDomains(dom)
	for i := 1; i < len(cands); i++ {
		if local, err := ld.IsLocalDomain(cands[i]); err == nil && local {
			return true
		}
	}
	return false
}

// evaluateInboundRoutes matches inbound routes for all local and virtual recipients,
// enqueues webhook deliveries best-effort (fail-open), and returns consumed addresses
// that must skip local mailbox filing.
func (s *session) evaluateInboundRoutes(sc scoring, raw []byte, received time.Time) map[string]bool {
	consumed := map[string]bool{}
	store, ok := s.accounts.(inboundRouteStore)
	if !ok {
		return consumed
	}
	rcpts := s.collectInboundRecipients()
	if len(rcpts) == 0 {
		return consumed
	}
	routeCache := map[string][]directory.InboundRoute{}
	for _, rcpt := range rcpts {
		if enqueueInboundForRecipient(store, routeCache, s.from, rcpt, raw, sc.verdict.Score, sc.verdict.Spam, received, s.logger) {
			consumed[rcpt] = true
		}
	}
	return consumed
}

func (s *session) collectInboundRecipients() []string {
	rcpts := make([]string, 0, len(s.targets)+len(s.inboundVirtual))
	seen := make(map[string]bool, len(s.targets)+len(s.inboundVirtual))
	for _, t := range s.targets {
		rcpts = appendUniqueLower(rcpts, seen, t.addr)
	}
	for _, addr := range s.inboundVirtual {
		rcpts = appendUniqueLower(rcpts, seen, addr)
	}
	return rcpts
}

func appendUniqueLower(out []string, seen map[string]bool, raw string) []string {
	addr := strings.ToLower(strings.TrimSpace(raw))
	if addr == "" || seen[addr] {
		return out
	}
	seen[addr] = true
	return append(out, addr)
}

// applySubmissionInboundRoutes evaluates inbound routes during DeliverAndRelay so local
// clients (Webmail, IMAP, JMAP, EWS, ActiveSync, MAPI) hit copy/consume rules identically.
// It returns remaining recipients that should still be delivered to mailboxes.
func applySubmissionInboundRoutes(accounts directory.Accounts, from string, recipients []string, raw []byte, received time.Time) []string {
	store, ok := accounts.(inboundRouteStore)
	if !ok || len(recipients) == 0 {
		return recipients
	}
	routeCache := map[string][]directory.InboundRoute{}
	kept := make([]string, 0, len(recipients))
	for _, rcpt := range recipients {
		consumed := enqueueInboundForRecipient(store, routeCache, from, rcpt, raw, 0, false, received, defaultLogger.Load())
		if !consumed {
			kept = append(kept, rcpt)
		}
	}
	return kept
}

func enqueueInboundForRecipient(
	store inboundRouteStore,
	routeCache map[string][]directory.InboundRoute,
	from, rcpt string,
	raw []byte,
	spamScore int,
	isSpam bool,
	received time.Time,
	logger *logging.Logger,
) bool {
	dom := domainPart(rcpt)
	if dom == "" {
		return false
	}
	routes, cached := routeCache[dom]
	if !cached {
		loaded, err := store.ListActiveInboundRoutesForDomain(dom)
		if err != nil {
			logInboundRouteErr(logger, rcpt, err)
			return false
		}
		routes = loaded
		routeCache[dom] = loaded
	}
	if len(routes) == 0 {
		return false
	}
	parsed, err := inboundroute.ParseMessage(raw, rcpt, from)
	if err != nil {
		logInboundRouteErr(logger, rcpt, err)
		return false
	}
	matched := inboundroute.MatchRoutes(routes, parsed, isSpam)
	consumed := false
	now := received.Unix()
	for i := range matched {
		if matched[i].DeliveryMode == directory.InboundDeliveryModeConsume {
			consumed = true
		}
		if eErr := enqueueOneInboundRoute(store, matched[i], parsed, spamScore, isSpam, now); eErr != nil {
			logInboundRouteErr(logger, rcpt, eErr)
		}
	}
	return consumed
}

func enqueueOneInboundRoute(
	store inboundRouteStore,
	route directory.InboundRoute,
	parsed inboundroute.ParsedMessage,
	spamScore int,
	isSpam bool,
	now int64,
) error {
	uid, err := newMTAInboundUID()
	if err != nil {
		return err
	}
	atts, err := inboundroute.PrepareAttachments(store, route, uid, parsed.Attachments, now)
	if err != nil {
		return err
	}
	payload, err := inboundroute.RenderPayload(route, uid, parsed, atts, spamScore, isSpam, now)
	if err != nil {
		return err
	}
	_, _, err = store.EnqueueInboundRouteDelivery(directory.InboundRouteDelivery{
		RouteID: route.ID, DeliveryUID: uid, DomainID: route.DomainID, DomainName: route.DomainName,
		EnvelopeFrom: parsed.EnvelopeFrom, Recipient: parsed.Recipient, MessageID: parsed.MessageID,
		Subject: parsed.Subject, Template: route.Template, DeliveryMode: route.DeliveryMode,
		PayloadJSON: string(payload), AttachmentCount: len(atts), MaxAttempts: route.MaxAttempts,
		OccurredAt: now,
	})
	return err
}

func logInboundRouteErr(logger *logging.Logger, rcpt string, err error) {
	if logger == nil {
		return
	}
	logger.Emit(logging.Event{
		Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "inbound_route.enqueue_fail",
		User: rcpt, Err: err.Error(),
	})
}
