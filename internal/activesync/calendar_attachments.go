package activesync

import (
	"encoding/base64"
	"strconv"
	"strings"

	"hermex/internal/easpolicy"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

// calFileRefPrefix distinguishes EAS 16.0/16.1 managed calendar attachment
// references from IMAP mail attachment references ("collID:uid:index").
const calFileRefPrefix = "cal:"

type calAttachAddOp struct {
	clientID    string
	name        string
	contentType string
	payload     []byte
}

type calAttachPlan struct {
	adds    []calAttachAddOp
	deletes []string
}

func calendarFileRef(collID string, objectID int64, managedID string) string {
	return calFileRefPrefix + collID + ":" + strconv.FormatInt(objectID, 10) + ":" + managedID
}

func parseCalendarFileRef(ref string) (collID string, folderID, objectID int64, managedID string, ok bool) {
	if !strings.HasPrefix(ref, calFileRefPrefix) {
		return "", 0, 0, "", false
	}
	parts := strings.SplitN(ref, ":", 4)
	if len(parts) != 4 || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return "", 0, 0, "", false
	}
	fid, ferr := strconv.ParseInt(parts[1], 10, 64)
	oid, oerr := strconv.ParseInt(parts[2], 10, 64)
	if ferr != nil || oerr != nil || oid <= 0 {
		return "", 0, 0, "", false
	}
	return parts[1], fid, oid, parts[3], true
}

func resolveCalendarAttachment(st *objectstore.Store, ref string) (data []byte, contentType string, ok bool) {
	_, folderID, objectID, managedID, parsed := parseCalendarFileRef(ref)
	if !parsed {
		return nil, "", false
	}
	parentID, err := st.MessageFolder(objectID)
	if err != nil || parentID != folderID {
		return nil, "", false
	}
	info, payload, deletedMsg, found, err := st.FindManagedAttachment(managedID)
	if err != nil || !found || deletedMsg || info.MessageID != objectID {
		return nil, "", false
	}
	ct := info.MimeType
	if ct == "" {
		ct = "application/octet-stream"
	}
	return payload, ct, true
}

func calendarAttachmentsNode(st *objectstore.Store, objectID int64, collID string) (*wbxml.Node, error) {
	items, err := st.ListCalendarAttachments(objectID)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, nil
	}
	nodes := make([]*wbxml.Node, 0, len(items))
	for _, it := range items {
		children := []*wbxml.Node{
			wbxml.Str(wbxml.ABAttDisplayName, it.Filename),
			wbxml.Str(wbxml.ABFileReference, calendarFileRef(collID, objectID, it.ManagedID)),
			wbxml.Str(wbxml.ABMethod, attachMethodNormal),
			wbxml.Str(wbxml.ABEstimatedDataSize, strconv.FormatInt(it.Size, 10)),
		}
		if it.MimeType != "" {
			children = append(children, wbxml.Str(wbxml.ABContentType, it.MimeType))
		}
		nodes = append(nodes, wbxml.Elem(wbxml.ABAttachment, children...))
	}
	return wbxml.Elem(wbxml.ABAttachments, nodes...), nil
}

func hasCalendarAttachmentOps(data *wbxml.Node) bool {
	if data == nil {
		return false
	}
	atts := data.Child(wbxml.ABAttachments)
	if atts == nil {
		return false
	}
	for _, ch := range atts.Children {
		if ch.Tag == wbxml.ABAdd || ch.Tag == wbxml.ABDelete {
			return true
		}
	}
	return false
}

func policyInt64(pol easpolicy.Policy, key string) (int64, bool) {
	if pol == nil {
		return 0, false
	}
	v, ok := pol[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case float64:
		return int64(n), true
	default:
		return 0, false
	}
}

func calendarAttachmentsAllowed(pol easpolicy.Policy) bool {
	if v, ok := policyInt64(pol, "AttachmentsEnabled"); ok && v == 0 {
		return false
	}
	return true
}

func calendarMaxAttachmentSize(pol easpolicy.Policy) int64 {
	if v, ok := policyInt64(pol, "MaxAttachmentSize"); ok && v > 0 {
		return v
	}
	return 0
}

func planCalendarAttachments(data *wbxml.Node, collID string, objectID int64, protocol string, pol easpolicy.Policy, allowDelete bool) (calAttachPlan, int) {
	var plan calAttachPlan
	if !hasCalendarAttachmentOps(data) {
		return plan, syncStatusOK
	}
	if protocol < "16.0" {
		return plan, syncStatusProtocolError
	}
	atts := data.Child(wbxml.ABAttachments)
	for _, ch := range atts.Children {
		if status := appendCalendarAttachOp(&plan, ch, collID, objectID, pol, allowDelete); status != syncStatusOK {
			return calAttachPlan{}, status
		}
	}
	return plan, syncStatusOK
}

func appendCalendarAttachOp(plan *calAttachPlan, ch *wbxml.Node, collID string, objectID int64, pol easpolicy.Policy, allowDelete bool) int {
	switch ch.Tag {
	case wbxml.ABAdd:
		op, status := parseCalendarAttachAdd(ch, pol)
		if status != syncStatusOK {
			return status
		}
		plan.adds = append(plan.adds, op)
	case wbxml.ABDelete:
		managedID, status := parseCalendarAttachDelete(ch, collID, objectID, allowDelete)
		if status != syncStatusOK {
			return status
		}
		plan.deletes = append(plan.deletes, managedID)
	}
	return syncStatusOK
}

func parseCalendarAttachAdd(ch *wbxml.Node, pol easpolicy.Policy) (calAttachAddOp, int) {
	if !calendarAttachmentsAllowed(pol) {
		return calAttachAddOp{}, syncStatusProtocolError
	}
	clientID := strings.TrimSpace(ch.ChildText(wbxml.ABClientId))
	name := strings.TrimSpace(ch.ChildText(wbxml.ABAttDisplayName))
	if clientID == "" || name == "" {
		return calAttachAddOp{}, syncStatusProtocolError
	}
	payload, ok := decodeCalendarAttachContent(ch)
	if !ok {
		return calAttachAddOp{}, syncStatusProtocolError
	}
	if limit := calendarMaxAttachmentSize(pol); limit > 0 && int64(len(payload)) > limit {
		return calAttachAddOp{}, syncStatusProtocolError
	}
	ct := strings.TrimSpace(ch.ChildText(wbxml.ABContentType))
	if ct == "" {
		ct = "application/octet-stream"
	}
	return calAttachAddOp{clientID: clientID, name: name, contentType: ct, payload: payload}, syncStatusOK
}

func decodeCalendarAttachContent(ch *wbxml.Node) ([]byte, bool) {
	cn := ch.Child(wbxml.ABContent)
	if cn == nil {
		return nil, false
	}
	if len(cn.Opaque) > 0 {
		return cn.Opaque, true
	}
	raw := strings.TrimSpace(cn.Text)
	if raw == "" {
		return nil, false
	}
	payload, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, false
	}
	return payload, true
}

func parseCalendarAttachDelete(ch *wbxml.Node, collID string, objectID int64, allowDelete bool) (string, int) {
	if !allowDelete {
		return "", syncStatusProtocolError
	}
	ref := strings.TrimSpace(ch.ChildText(wbxml.ABFileReference))
	parsedColl, _, parsedObj, managedID, ok := parseCalendarFileRef(ref)
	if !ok || parsedColl != collID || parsedObj != objectID {
		return "", syncStatusProtocolError
	}
	return managedID, syncStatusOK
}

func verifyDeleteTargetsExist(st *objectstore.Store, objectID int64, deletes []string) int {
	if len(deletes) == 0 {
		return syncStatusOK
	}
	existing, err := st.ListCalendarAttachments(objectID)
	if err != nil {
		return syncStatusCannotComplete
	}
	known := make(map[string]bool, len(existing))
	for _, it := range existing {
		known[it.ManagedID] = true
	}
	for _, id := range deletes {
		if !known[id] {
			return syncStatusObjectNotFound
		}
	}
	return syncStatusOK
}

func executeCalendarAttachPlan(st *objectstore.Store, objectID int64, collID string, plan calAttachPlan) (*wbxml.Node, int) {
	if len(plan.adds) == 0 && len(plan.deletes) == 0 {
		return nil, syncStatusOK
	}
	if status := verifyDeleteTargetsExist(st, objectID, plan.deletes); status != syncStatusOK {
		return nil, status
	}
	addedIDs := make([]string, 0, len(plan.adds))
	respItems := make([]*wbxml.Node, 0, len(plan.adds))
	for _, op := range plan.adds {
		info, _, err := st.CreateManagedAttachment(objectID, op.name, op.contentType, "", op.payload)
		if err != nil {
			rollbackCalendarAttachments(st, objectID, addedIDs)
			return nil, syncStatusCannotComplete
		}
		addedIDs = append(addedIDs, info.ManagedID)
		respItems = append(respItems, wbxml.Elem(wbxml.ABAttachment,
			wbxml.Str(wbxml.ABClientId, op.clientID),
			wbxml.Str(wbxml.ABFileReference, calendarFileRef(collID, objectID, info.ManagedID)),
		))
	}
	for _, managedID := range plan.deletes {
		if _, err := st.DeleteManagedAttachment(objectID, managedID); err != nil {
			rollbackCalendarAttachments(st, objectID, addedIDs)
			return nil, syncStatusCannotComplete
		}
	}
	if len(respItems) == 0 {
		return nil, syncStatusOK
	}
	return wbxml.Elem(wbxml.ASData, wbxml.Elem(wbxml.ABAttachments, respItems...)), syncStatusOK
}

func rollbackCalendarAttachments(st *objectstore.Store, objectID int64, managedIDs []string) {
	for _, id := range managedIDs {
		if _, err := st.DeleteManagedAttachment(objectID, id); err != nil {
			st.LogSwallowedError("activesync.cal-attach-rollback", err)
		}
	}
}
