package main

import (
	"fmt"
	"log"
	"strconv"
	"time"

	"hermex/internal/relay"
)

var mailqCommands = []command{
	{
		name:    "mailq",
		note:    "list messages queued in outbound relay spool",
		minArgs: 0, maxArgs: 0,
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

func runMailq(c *cmdContext) {
	sp, err := relay.OpenMariaDB(c.cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-admin: mailq: open spool: %v", err)
	}
	defer closeLogged("the relay spool", sp)
	entries, err := sp.List()
	if err != nil {
		log.Fatalf("hermex-admin: mailq: list queue: %v", err)
	}
	if len(entries) == 0 {
		outln("mail queue is empty")
		return
	}
	outf("%-8s %-25s %-25s %-12s %-18s %s\n", "ID", "FROM", "TO", "STATUS", "NEXT ATTEMPT", "LAST ERROR")
	for idx := range entries {
		e := entries[idx]
		nextStr := e.NextAttempt.Format("15:04:05")
		outf("%-8d %-25s %-25s %-12s %-18s %s\n", e.RecipientID, e.From, e.Recipient, queueEntryStatus(e), nextStr, e.LastError)
	}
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
