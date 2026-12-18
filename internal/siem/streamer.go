package siem

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"

	"hermex/internal/directory"
)

// Store provides due SIEM sinks, incremental audit events, and cursor/failure persistence.
type Store interface {
	ListDueSIEMSinks(now int64) ([]directory.SIEMSink, error)
	ListAuditEventsForSIEM(afterID int64, gapIDs []int64, limit int) ([]directory.AuditEvent, error)
	UpdateSIEMSinkSuccess(id, lastAuditID int64, pendingGaps map[int64]int64, sentDelta int64, now int64) error
	UpdateSIEMSinkFailure(id int64, errMsg string, nextAttemptAt int64, autoPauseThreshold int, now int64) (bool, error)
}

// StreamReport summarizes one StreamDue sweep across all due SIEM sinks.
type StreamReport struct {
	SinksProcessed int   `json:"sinks_processed"`
	EventsSent     int64 `json:"events_sent"`
	SinksFailed    int   `json:"sinks_failed"`
	SinksPaused    int   `json:"sinks_paused"`
}

var siemBackoffSchedule = []time.Duration{
	10 * time.Second,
	30 * time.Second,
	2 * time.Minute,
	10 * time.Minute,
	30 * time.Minute,
}

func siemRetryDelay(consecutiveFails int) time.Duration {
	idx := max(consecutiveFails, 0)
	if idx >= len(siemBackoffSchedule) {
		idx = len(siemBackoffSchedule) - 1
	}
	return siemBackoffSchedule[idx]
}

// StreamDue reads new audit events (including pending InnoDB commit-order gaps) for each due sink and delivers them.
func StreamDue(ctx context.Context, store Store, host string, now int64) (StreamReport, error) {
	if now <= 0 {
		now = time.Now().Unix()
	}
	sinks, err := store.ListDueSIEMSinks(now)
	if err != nil || len(sinks) == 0 {
		return StreamReport{}, err
	}
	var mu sync.Mutex
	var rep StreamReport
	var wg sync.WaitGroup
	for i := range sinks {
		sink := sinks[i]
		wg.Go(func() {
			sent, failed, paused := streamOneSink(ctx, store, sink, host, now)
			mu.Lock()
			rep.SinksProcessed++
			rep.EventsSent += sent
			if failed {
				rep.SinksFailed++
			}
			if paused {
				rep.SinksPaused++
			}
			mu.Unlock()
		})
	}
	wg.Wait()
	return rep, nil
}

func streamOneSink(ctx context.Context, store Store, sink directory.SIEMSink, host string, now int64) (sent int64, failed, paused bool) {
	gapIDs := sortedGapIDs(sink.PendingGaps)
	events, err := store.ListAuditEventsForSIEM(sink.LastSentAuditID, gapIDs, sink.BatchSize)
	if err != nil {
		return 0, true, false
	}
	nextCursor, nextGaps := advanceGapAwareCursor(sink.LastSentAuditID, sink.PendingGaps, events, now, directory.DefaultSIEMGapGraceSec)
	if len(events) == 0 {
		if !maps.Equal(nextGaps, sink.PendingGaps) {
			if uErr := store.UpdateSIEMSinkSuccess(sink.ID, nextCursor, nextGaps, 0, now); uErr != nil {
				return 0, true, false
			}
		}
		return 0, false, false
	}
	filtered := filterAuditEventsForSink(sink, events)
	if len(filtered) > 0 {
		if sErr := SendBatch(ctx, sink, host, filtered); sErr != nil {
			nextAt := now + int64(siemRetryDelay(sink.ConsecutiveFails).Seconds())
			didPause, fErr := store.UpdateSIEMSinkFailure(sink.ID, sErr.Error(), nextAt, directory.DefaultSIEMAutoPauseThreshold, now)
			return 0, true, fErr == nil && didPause
		}
	}
	if uErr := store.UpdateSIEMSinkSuccess(sink.ID, nextCursor, nextGaps, int64(len(filtered)), now); uErr != nil {
		return 0, true, false
	}
	return int64(len(filtered)), false, false
}

func sortedGapIDs(gaps map[int64]int64) []int64 {
	if len(gaps) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(gaps))
	for id := range gaps {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func filterAuditEventsForSink(sink directory.SIEMSink, events []directory.AuditEvent) []directory.AuditEvent {
	var out []directory.AuditEvent
	for i := range events {
		if directory.SIEMSinkMatchesAudit(sink, events[i]) {
			out = append(out, events[i])
		}
	}
	return out
}

// advanceGapAwareCursor computes the next watermark and pending gap map.
// Any missing IDs between lastCursor+1 and maxSeenID are tracked for graceSec seconds
// so concurrent InnoDB transactions that commit slightly out of AUTO_INCREMENT order
// are delivered on the next poll instead of being skipped forever.
func advanceGapAwareCursor(lastCursor int64, prevGaps map[int64]int64, events []directory.AuditEvent, now, graceSec int64) (int64, map[int64]int64) {
	nextGaps := make(map[int64]int64, len(prevGaps))
	for id, firstSeen := range prevGaps {
		if now-firstSeen < graceSec {
			nextGaps[id] = firstSeen
		}
	}
	seen := make(map[int64]bool, len(events))
	maxID := lastCursor
	for i := range events {
		id := events[i].ID
		seen[id] = true
		delete(nextGaps, id)
		if id > maxID {
			maxID = id
		}
	}
	// Cap gap tracking window per sweep to protect memory against huge ID jumps after DB restores/prunes.
	if maxID > lastCursor && maxID-lastCursor <= 512 {
		for id := lastCursor + 1; id < maxID; id++ {
			if !seen[id] {
				if _, exists := nextGaps[id]; !exists {
					nextGaps[id] = now
				}
			}
		}
	}
	return maxID, nextGaps
}
