package podbridge

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

const (
	nonceTTL        = 120 * time.Second
	maxTrackedNonce = 16384
	minNonceLen     = 16
	maxNonceLen     = 128
)

type nonceCache struct {
	mu   sync.Mutex
	seen map[string]int64
}

func newNonceCache() *nonceCache {
	return &nonceCache{seen: make(map[string]int64)}
}

// Accept records nonce if unseen and well-formed, returning false on replays or invalid input.
func (c *nonceCache) Accept(nonce string, now time.Time) bool {
	tok := strings.TrimSpace(nonce)
	if len(tok) < minNonceLen || len(tok) > maxNonceLen {
		return false
	}
	nowUnix := now.Unix()
	cutoff := nowUnix - int64(nonceTTL/time.Second)

	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, ok := c.seen[tok]; ok && exp >= cutoff {
		return false
	}
	if len(c.seen) >= maxTrackedNonce {
		c.pruneExpiredLocked(cutoff)
	}
	if len(c.seen) >= maxTrackedNonce {
		return false
	}
	c.seen[tok] = nowUnix
	return true
}

func (c *nonceCache) pruneExpiredLocked(cutoff int64) {
	for k, ts := range c.seen {
		if ts < cutoff {
			delete(c.seen, k)
		}
	}
}

func newNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}
