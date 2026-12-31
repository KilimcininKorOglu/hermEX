package ldapserver

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"
)

const (
	// oidPagedResults is the RFC 2696 Simple Paged Results control OID.
	oidPagedResults = "1.2.840.113556.1.4.319"

	maxPagedSearchesPerConn = 8
	pagedSearchIdleTTL      = 2 * time.Minute
	pagedCookieBytes        = 16
)

type ldapControl struct {
	oid      string
	critical bool
	value    []byte
	hasValue bool
}

type pagedRequest struct {
	pageSize int64
	cookie   string
}

type pagedSearchState struct {
	baseDN    string
	scope     int64
	typesOnly bool
	filterKey string
	entries   []ldapObject
	offset    int
	total     int
	expiresAt time.Time
}

func parseLDAPControls(msg berNode) ([]ldapControl, error) {
	if len(msg.items) < 3 {
		return nil, nil
	}
	ctrlNode := msg.items[2]
	if ctrlNode.tag != 0xA0 {
		return nil, errBERType
	}
	out := make([]ldapControl, 0, len(ctrlNode.items))
	for _, item := range ctrlNode.items {
		ctrl, err := parseOneControl(item)
		if err != nil {
			return nil, err
		}
		out = append(out, ctrl)
	}
	return out, nil
}

func parseOneControl(node berNode) (ldapControl, error) {
	if node.tag != tagSequence || len(node.items) < 1 || len(node.items) > 3 {
		return ldapControl{}, errBERType
	}
	oid, err := node.items[0].asString()
	if err != nil || oid == "" {
		return ldapControl{}, errBERType
	}
	c := ldapControl{oid: oid}
	return parseControlTail(c, node.items[1:])
}

func parseControlTail(c ldapControl, tail []berNode) (ldapControl, error) {
	idx := 0
	if idx < len(tail) && tail[idx].tag == tagBoolean {
		b, bErr := tail[idx].asBool()
		if bErr != nil {
			return ldapControl{}, bErr
		}
		c.critical = b
		idx++
	}
	if idx < len(tail) {
		if tail[idx].tag != tagOctetStr {
			return ldapControl{}, errBERType
		}
		c.value = tail[idx].value
		c.hasValue = true
		idx++
	}
	if idx != len(tail) {
		return ldapControl{}, errBERType
	}
	return c, nil
}

func extractSearchControls(ctrls []ldapControl) (*pagedRequest, bool, error) {
	var paged *pagedRequest
	for _, c := range ctrls {
		if c.oid != oidPagedResults {
			if c.critical {
				return nil, true, nil
			}
			continue
		}
		if paged != nil {
			return nil, false, errors.New("ldapserver: duplicate pagedResults control")
		}
		req, err := decodePagedControl(c)
		if err != nil {
			return nil, false, err
		}
		paged = &req
	}
	return paged, false, nil
}

func decodePagedControl(c ldapControl) (pagedRequest, error) {
	if !c.hasValue || len(c.value) == 0 || c.value[0] != tagSequence {
		return pagedRequest{}, errBERType
	}
	length, consumed, err := readBERLengthSlice(c.value[1:])
	if err != nil || 1+consumed+length != len(c.value) {
		return pagedRequest{}, errBERTruncated
	}
	seq, err := decodeBERNode(tagSequence, c.value[1+consumed:], 0)
	if err != nil {
		return pagedRequest{}, errBERType
	}
	return decodePagedSeq(seq)
}

func decodePagedSeq(seq berNode) (pagedRequest, error) {
	if len(seq.items) != 2 {
		return pagedRequest{}, errBERType
	}
	size, err := seq.items[0].asInt()
	if err != nil || size < 0 {
		return pagedRequest{}, errBERType
	}
	cookie, err := seq.items[1].asString()
	if err != nil {
		return pagedRequest{}, errBERType
	}
	return pagedRequest{pageSize: size, cookie: cookie}, nil
}

func encodePagedResponseControl(totalEstimate int, cookie string) []byte {
	var inner []byte
	inner = append(inner, encodeBERInt(int64(totalEstimate))...)
	inner = append(inner, encodeBEROctet(cookie)...)
	val := encodeBER(tagSequence, inner)
	var ctrl []byte
	ctrl = append(ctrl, encodeBEROctet(oidPagedResults)...)
	ctrl = append(ctrl, encodeBER(tagOctetStr, val)...)
	return encodeBER(tagSequence, ctrl)
}

func (sess *session) pruneExpiredPaged(now time.Time) {
	for k, st := range sess.paged {
		if now.After(st.expiresAt) {
			delete(sess.paged, k)
		}
	}
}

func (sess *session) takePagedState(cookie string, p searchParams, now time.Time) (*pagedSearchState, bool) {
	sess.pruneExpiredPaged(now)
	st, ok := sess.paged[cookie]
	if !ok {
		return nil, false
	}
	delete(sess.paged, cookie)
	if !stringsEqualFoldTrim(st.baseDN, p.baseDN) || st.scope != p.scope || st.typesOnly != p.typesOnly || st.filterKey != p.filterKey {
		return nil, false
	}
	return st, true
}

func (sess *session) abandonPagedState(cookie string, now time.Time) bool {
	sess.pruneExpiredPaged(now)
	if _, ok := sess.paged[cookie]; !ok {
		return false
	}
	delete(sess.paged, cookie)
	return true
}

func (sess *session) storePagedState(st *pagedSearchState, now time.Time) (string, error) {
	sess.pruneExpiredPaged(now)
	if sess.paged == nil {
		sess.paged = make(map[string]*pagedSearchState)
	}
	if len(sess.paged) >= maxPagedSearchesPerConn {
		return "", errors.New("ldapserver: too many concurrent paged searches")
	}
	cookie, err := randomPagedCookie()
	if err != nil {
		return "", err
	}
	st.expiresAt = now.Add(pagedSearchIdleTTL)
	sess.paged[cookie] = st
	return cookie, nil
}

func randomPagedCookie() (string, error) {
	var raw [pagedCookieBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}
