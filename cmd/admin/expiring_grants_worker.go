package main

import (
	"bytes"
	"context"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/expgrants"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/relay"
)

const expiringGrantPollInterval = 60 * time.Second

func expiringGrantFromAddr(cfg *config.Config) string {
	host := strings.TrimSpace(cfg.ServerHostname())
	if host == "" {
		host = "localhost"
	}
	return "notifications@" + host
}

func resolveNotificationEnvelopeFrom(dir *directory.SQLDirectory, raw []byte, fallback string) string {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return fallback
	}
	parsed, err := mail.ParseAddress(strings.TrimSpace(msg.Header.Get("From")))
	if err != nil || parsed.Address == "" {
		return fallback
	}
	dom := directory.AddressDomain(parsed.Address)
	if local, lErr := dir.IsLocalDomain(dom); lErr == nil && local {
		return strings.ToLower(strings.TrimSpace(parsed.Address))
	}
	return fallback
}

func newExpiringGrantMailSender(dir *directory.SQLDirectory, cfg *config.Config) expgrants.MailFunc {
	fallbackFrom := expiringGrantFromAddr(cfg)
	return func(_ context.Context, to string, raw []byte) error {
		addr, err := mail.ParseAddress(strings.TrimSpace(to))
		if err != nil {
			return fmt.Errorf("invalid notification recipient %q: %w", to, err)
		}
		from := resolveNotificationEnvelopeFrom(dir, raw, fallbackFrom)
		var sp *relay.Spool
		if dsn := strings.TrimSpace(cfg.RelayDSN()); dsn != "" {
			opened, oErr := relay.OpenMariaDB(dsn)
			if oErr == nil {
				sp = opened
				defer closeLogged("expiring grant relay spool", sp)
			}
		}
		unresolved, dErr := mta.DeliverAndRelay(dir, sp, from, []string{addr.Address}, raw, time.Now())
		if dErr != nil {
			return dErr
		}
		if len(unresolved) > 0 {
			return fmt.Errorf("unresolved notification recipient %s", unresolved[0])
		}
		return nil
	}
}

func runExpiringGrantsWorker(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger) {
	ticker := time.NewTicker(expiringGrantPollInterval)
	defer ticker.Stop()
	for {
		runExpiringGrantsTick(ctx, srv, dir, logger, time.Now().UTC())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func runExpiringGrantsTick(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger, now time.Time) {
	release, ok, err := dir.TryLock(ctx, directory.LockExpiringGrants)
	if err != nil || !ok {
		return
	}
	defer release()
	if err := lifecycle.Contain(func() error {
		_, sErr := srv.RunExpiringGrantsSweep(ctx, now, 200)
		if _, aErr := dir.SweepExpiredAliases(now); aErr != nil && logger != nil {
			logger.Warn(logging.Admin, "alias_requests.sweep_failed", logging.Fields{"err": aErr.Error()})
		}
		return sErr
	}); err != nil && logger != nil {
		logger.Warn(logging.Admin, "expiring_grants.sweep_failed", logging.Fields{"err": err.Error()})
	}
}
