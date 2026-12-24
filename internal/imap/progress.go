package imap

import (
	"strings"
	"time"
)

// defaultInProgressInterval is the RFC 9585 section 4 recommended cadence
// (10 to 15 seconds) for untagged INPROGRESS notifications.
const defaultInProgressInterval = 10 * time.Second

// progressReporter emits RFC 9585 untagged INPROGRESS responses during
// long-running IMAP commands when elapsed work crosses the configured cadence.
type progressReporter struct {
	c        *conn
	tag      string
	goal     int
	interval time.Duration
	lastEmit time.Time
}

func newProgressReporter(c *conn, tag string, goal int) *progressReporter {
	if c == nil || c.srv == nil || goal <= 0 {
		return nil
	}
	return &progressReporter{
		c:        c,
		tag:      formatInProgressTag(tag),
		goal:     goal,
		interval: c.srv.effectiveInProgressInterval(),
		lastEmit: time.Now(),
	}
}

// formatInProgressTag renders CMD-TAG for INPROGRESS per RFC 9585 section 4:
// if unavailable or containing ']', it MUST be emitted as NIL.
func formatInProgressTag(tag string) string {
	if tag == "" || strings.ContainsRune(tag, ']') {
		return "NIL"
	}
	return quoteString(tag)
}

// tick emits one untagged INPROGRESS reply if done items remain strictly below
// goal and at least one interval elapsed since start or the prior notification.
func (p *progressReporter) tick(done int) {
	if p == nil || done < 0 || done >= p.goal {
		return
	}
	now := time.Now()
	if now.Sub(p.lastEmit) < p.interval {
		return
	}
	p.lastEmit = now
	p.c.untagged("OK [INPROGRESS (%s %d %d)] Processing", p.tag, done, p.goal)
	p.c.flush()
}
