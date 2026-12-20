package roomkiosk

import (
	"context"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
)

// KioskStore defines the directory operations required by SweepLocalRooms.
type KioskStore interface {
	GetRoomKioskSettings() (directory.RoomKioskSettings, bool, error)
	ListRoomKioskConfigs() ([]directory.RoomKioskConfig, error)
	GetRoomMeetingCheckin(roomEmail, icalUID string, occStart int64) (directory.RoomMeetingCheckin, bool, error)
	TryClaimRoomAutoRelease(rec directory.RoomMeetingCheckin) (bool, error)
	AutoCancelRoomServiceRequestsForOccurrence(roomEmail, icalUID string, occStart int64) ([]directory.RoomServiceRequest, error)
}

// LocalRouteResolver locates a mailbox's store path and owning homeserver node ID.
type LocalRouteResolver interface {
	ResolveRoute(address string) (maildir string, homeserver int, ok bool)
}

// SweepLocalRooms inspects enabled rooms hosted on localNodeID and auto-releases
// any active occurrences whose check-in deadline expired without check-in.
func SweepLocalRooms(
	ctx context.Context,
	store KioskStore,
	resolver LocalRouteResolver,
	send MailSender,
	localNodeID int,
	now time.Time,
	logger *logging.Logger,
) (int, error) {
	if store == nil || resolver == nil {
		return 0, nil
	}
	policy, ok, err := loadEnabledKioskPolicy(store)
	if err != nil || !ok {
		return 0, err
	}
	configs, err := store.ListRoomKioskConfigs()
	if err != nil {
		return 0, err
	}
	released := 0
	for i := range configs {
		if ctx.Err() != nil {
			return released, ctx.Err()
		}
		if configs[i].KioskEnabled && configs[i].CheckinRequired {
			released += sweepOneRoom(store, resolver, send, policy, configs[i], localNodeID, now, logger)
		}
	}
	return released, nil
}

func loadEnabledKioskPolicy(store KioskStore) (directory.RoomKioskSettings, bool, error) {
	policy, found, err := store.GetRoomKioskSettings()
	if err != nil {
		return directory.RoomKioskSettings{}, false, err
	}
	if !found {
		policy = directory.DefaultRoomKioskSettings()
	}
	return policy, policy.Enabled, nil
}

func sweepOneRoom(
	store KioskStore,
	resolver LocalRouteResolver,
	send MailSender,
	policy directory.RoomKioskSettings,
	cfg directory.RoomKioskConfig,
	localNodeID int,
	now time.Time,
	logger *logging.Logger,
) int {
	maildir, hs, ok := resolver.ResolveRoute(cfg.RoomEmail)
	if !ok || hs != localNodeID || maildir == "" {
		return 0
	}
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		logSweepWarn(logger, "roomkiosk.sweep.open_failed", cfg.RoomEmail, err)
		return 0
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			logSweepWarn(logger, "roomkiosk.sweep.close_failed", cfg.RoomEmail, cErr)
		}
	}()
	relMin := directory.EffectiveAutoReleaseMinutes(cfg, policy)
	cands, err := FindReleaseCandidates(st, time.Duration(relMin)*time.Minute, now)
	if err != nil {
		logSweepWarn(logger, "roomkiosk.sweep.scan_failed", cfg.RoomEmail, err)
		return 0
	}
	released := 0
	for i := range cands {
		if releaseOneCandidate(st, store, send, policy, cfg, cands[i], now, logger) {
			released++
		}
	}
	return released
}

func releaseOneCandidate(
	st *objectstore.Store,
	store KioskStore,
	send MailSender,
	policy directory.RoomKioskSettings,
	cfg directory.RoomKioskConfig,
	cand ReleaseCandidate,
	now time.Time,
	logger *logging.Logger,
) bool {
	existing, hasCK, err := store.GetRoomMeetingCheckin(cfg.RoomEmail, cand.ICalUID, cand.Start.Unix())
	if err != nil {
		logSweepWarn(logger, "roomkiosk.sweep.checkin_read_failed", cfg.RoomEmail, err)
		return false
	}
	if hasCK && existing.Status != "" {
		return false
	}
	claimed, err := store.TryClaimRoomAutoRelease(directory.RoomMeetingCheckin{
		RoomEmail:       cfg.RoomEmail,
		ICalUID:         cand.ICalUID,
		OccurrenceStart: cand.Start.Unix(),
		OccurrenceEnd:   cand.End.Unix(),
		OrganizerEmail:  cand.OrganizerEmail,
		Subject:         cand.Subject,
	})
	if err != nil || !claimed {
		if err != nil {
			logSweepWarn(logger, "roomkiosk.sweep.claim_failed", cfg.RoomEmail, err)
		}
		return false
	}
	notifyOrg := policy.NotifyOrganizerOnRelease && cfg.NotifyOrganizerOnRelease
	res, relErr := ReleaseOccurrence(st, send, cfg.RoomEmail, cand.ICalUID, cand.Start, cand.OrganizerEmail, cand.Subject, notifyOrg, now)
	if relErr != nil {
		logSweepWarn(logger, "roomkiosk.sweep.release_failed", cfg.RoomEmail, relErr)
		return false
	}
	cancelBoundServices(store, send, policy, cfg, cand, now, logger)
	return res.Released
}

func cancelBoundServices(
	store KioskStore,
	send MailSender,
	policy directory.RoomKioskSettings,
	cfg directory.RoomKioskConfig,
	cand ReleaseCandidate,
	now time.Time,
	logger *logging.Logger,
) {
	cancelled, err := store.AutoCancelRoomServiceRequestsForOccurrence(cfg.RoomEmail, cand.ICalUID, cand.Start.Unix())
	if err != nil {
		logSweepWarn(logger, "roomkiosk.sweep.cancel_services_failed", cfg.RoomEmail, err)
		return
	}
	for i := range cancelled {
		req := cancelled[i]
		if req.RequestType == directory.RoomServiceTypeEquipment && req.EquipmentEmail != "" {
			if cErr := CancelEquipmentInvite(send, cfg.RoomEmail, req.EquipmentEmail, cfg.RoomEmail, cand.ICalUID, cand.Subject, cand.Start, cand.End, now); cErr != nil {
				logSweepWarn(logger, "roomkiosk.sweep.cancel_equip_failed", cfg.RoomEmail, cErr)
			}
			continue
		}
		notifyAddr := nonEmpty(req.NotifyEmail, nonEmpty(cfg.CateringNotifyEmail, policy.CateringNotifyEmail))
		if nErr := NotifyCatering(send, cfg.RoomEmail, notifyAddr, req, "auto_cancelled", now); nErr != nil {
			logSweepWarn(logger, "roomkiosk.sweep.notify_catering_failed", cfg.RoomEmail, nErr)
		}
	}
}

func logSweepWarn(logger *logging.Logger, event, room string, err error) {
	if logger == nil {
		return
	}
	logger.Warn(logging.System, event, logging.Fields{"room": room, "error": err.Error()})
}
