package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/relay"
)

var mailqCommands = []command{
	{
		name:    "mailq",
		args:    "[--lane=high|normal|bulk|all]",
		note:    "list messages queued in outbound relay spool",
		minArgs: 1, maxArgs: 2,
		run: runMailq,
	},
	{
		name:    "flush-queue",
		args:    "[recipient-id]",
		note:    "flush outbound queue to retry immediately",
		minArgs: 1, maxArgs: 2,
		run: runFlushQueue,
	},
	{
		name:    "reprioritize-queue-item",
		args:    "<recipient-id> <priority>",
		note:    "change RFC 6710 MT-PRIORITY (-9..9) and lane for a queued message",
		minArgs: 3, maxArgs: 3,
		run: runReprioritizeQueueItem,
	},
	{
		name:    "delete-queue-item",
		args:    "<recipient-id|all>",
		note:    "delete a message or all messages from outbound relay spool",
		minArgs: 2, maxArgs: 2,
		run: runDeleteQueueItem,
	},
}

func init() {
	commands = append(commands, mailqCommands...)
}

func queueEntryStatus(e relay.QueueEntry) string {
	if e.Held {
		return "held"
	}
	if e.Interrupted {
		return "interrupted"
	}
	return fmt.Sprintf("try %d", e.Attempts)
}

func parseMailqLaneArg(args []string) (string, error) {
	if len(args) < 2 {
		return "", nil
	}
	raw, ok := strings.CutPrefix(args[1], "--lane=")
	if !ok {
		return "", fmt.Errorf("unknown option %q", args[1])
	}
	return relay.NormalizeLaneFilter(raw)
}

func runMailq(c *cmdContext) {
	lane, lErr := parseMailqLaneArg(c.args)
	if lErr != nil {
		log.Fatalf("hermex-admin: mailq: %v", lErr)
	}
	sp, err := relay.OpenMariaDB(c.cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-admin: mailq: open spool: %v", err)
	}
	defer closeLogged("the relay spool", sp)
	sum, serr := sp.QueueStats()
	if serr != nil {
		log.Fatalf("hermex-admin: mailq: stats: %v", serr)
	}
	outf("summary: high=%d normal=%d bulk=%d total=%d\n", sum.HighCount, sum.NormalCount, sum.BulkCount, sum.Total)
	entries, err := sp.ListFiltered(lane)
	if err != nil {
		log.Fatalf("hermex-admin: mailq: list queue: %v", err)
	}
	if len(entries) == 0 {
		outln("mail queue is empty")
		return
	}
	outf("%-8s %-10s %-25s %-25s %-12s %-18s %s\n", "ID", "LANE/PRI", "FROM", "TO", "STATUS", "NEXT ATTEMPT", "LAST ERROR")
	for idx := range entries {
		e := entries[idx]
		nextStr := e.NextAttempt.Format("15:04:05")
		entryLane := e.PriorityLane
		if entryLane == "" {
			entryLane = relay.LaneForPriority(e.MTPriority)
		}
		outf("%-8d %-10s %-25s %-25s %-12s %-18s %s\n", e.RecipientID, fmt.Sprintf("%s(%d)", entryLane, e.MTPriority), e.From, e.Recipient, queueEntryStatus(e), nextStr, e.LastError)
	}
}

func runReprioritizeQueueItem(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: reprioritize-queue-item: invalid recipient ID %q", c.args[1])
	}
	prio, err := strconv.Atoi(strings.TrimSpace(c.args[2]))
	if err != nil || !relay.ValidPriority(prio) {
		log.Fatalf("hermex-admin: reprioritize-queue-item: priority must be between -9 and 9")
	}
	sp, err := relay.OpenMariaDB(c.cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-admin: reprioritize-queue-item: open spool: %v", err)
	}
	defer closeLogged("the relay spool", sp)
	if err := sp.Reprioritize(id, prio); err != nil {
		log.Fatalf("hermex-admin: reprioritize-queue-item: %v", err)
	}
	outf("queue item %d priority set to %d (%s)\n", id, prio, relay.LaneForPriority(prio))
}

func runFlushQueue(c *cmdContext) {
	sp, err := relay.OpenMariaDB(c.cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-admin: flush-queue: open spool: %v", err)
	}
	defer closeLogged("the relay spool", sp)
	now := time.Now()
	if len(c.args) > 1 {
		flushSingleItem(sp, c.args[1], now)
		return
	}
	if err := flushAllItems(sp, now); err != nil {
		log.Fatalf("hermex-admin: flush-queue: %v", err)
	}
}

func flushSingleItem(sp *relay.Spool, idStr string, now time.Time) {
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: flush-queue: invalid recipient ID %q", idStr)
	}
	if err := sp.RetryNow(id, now); err != nil {
		log.Fatalf("hermex-admin: flush-queue: %v", err)
	}
	outf("queue item %d scheduled for immediate retry\n", id)
}

func flushAllItems(sp *relay.Spool, now time.Time) error {
	entries, err := sp.List()
	if err != nil {
		return fmt.Errorf("list: %w", err)
	}
	count, failed := 0, 0
	for idx := range entries {
		if err := sp.RetryNow(entries[idx].RecipientID, now); err != nil {
			log.Printf("hermex-admin: flush-queue item %d: %v", entries[idx].RecipientID, err)
			failed++
			continue
		}
		count++
	}
	outf("flushed %d queue items for immediate retry\n", count)
	if failed > 0 {
		return fmt.Errorf("%d queue item(s) failed to flush", failed)
	}
	return nil
}

func runDeleteQueueItem(c *cmdContext) {
	sp, err := relay.OpenMariaDB(c.cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-admin: delete-queue-item: open spool: %v", err)
	}
	defer closeLogged("the relay spool", sp)
	if c.args[1] == "all" {
		if err := deleteAllQueueItems(sp); err != nil {
			log.Fatalf("hermex-admin: delete-queue-item: %v", err)
		}
		return
	}
	deleteSingleQueueItem(sp, c.args[1])
}

func deleteSingleQueueItem(sp *relay.Spool, idStr string) {
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: delete-queue-item: invalid recipient ID %q", idStr)
	}
	if err := sp.Delete(id); err != nil {
		log.Fatalf("hermex-admin: delete-queue-item: %v", err)
	}
	outf("queue item %d deleted\n", id)
}

func deleteAllQueueItems(sp *relay.Spool) error {
	entries, err := sp.List()
	if err != nil {
		return fmt.Errorf("list: %w", err)
	}
	count, failed := 0, 0
	for idx := range entries {
		if err := sp.Delete(entries[idx].RecipientID); err != nil {
			log.Printf("hermex-admin: delete-queue-item %d: %v", entries[idx].RecipientID, err)
			failed++
			continue
		}
		count++
	}
	outf("deleted %d items from mail queue\n", count)
	if failed > 0 {
		return fmt.Errorf("%d queue item(s) failed to delete", failed)
	}
	return nil
}
