package imap

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"

	"hermex/internal/objectstore"
)

func shortScopeHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func (c *conn) selectedMailboxID() string {
	if c == nil || c.sel == nil {
		return ""
	}
	if c.selRemotePub {
		return fmt.Sprintf("Fpub_%s_%d", shortScopeHash(c.remotePubDom), c.sel.id)
	}
	return storeMailboxID(c.curStore(), c.sel.id)
}

func storeMailboxID(st *objectstore.Store, fid int64) string {
	if st == nil || fid <= 0 {
		return ""
	}
	return st.MailboxObjectID(fid)
}

func emailIDOf(st *objectstore.Store, m objectstore.MessageInfo) string {
	if m.EmailID != "" {
		return m.EmailID
	}
	if st != nil {
		return st.EffectiveEmailID(m)
	}
	return "Mrem_" + strconv.FormatInt(m.ID, 10)
}

func loadThreadIDs(st *objectstore.Store, msgs []objectstore.MessageInfo) map[int64]string {
	if st == nil || len(msgs) == 0 {
		return nil
	}
	ids := make([]int64, len(msgs))
	for i := range msgs {
		ids[i] = msgs[i].ID
	}
	thMap, err := st.ConversationThreading(ids)
	if err != nil {
		return nil
	}
	out := make(map[int64]string, len(thMap))
	for id, th := range thMap {
		if len(th.ConversationID) > 0 {
			out[id] = "T" + hex.EncodeToString(th.ConversationID)
		}
	}
	return out
}
