package activesync

import (
	"net/http"
	"strconv"
	"time"

	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

// GetItemEstimate status codes (MS-ASCMD 2.2.3.177.8): 1 success, 2 not
// primed, 110 invalid FilterType.
const (
	estimateStatusOK         = 1
	estimateStatusNotPrimed  = 2
	estimateStatusBadRequest = 4
	estimateStatusInvalidOpt = 110
)

// handleGetItemEstimate answers GetItemEstimate: per collection it reports how
// many changes the next Sync would carry, computed by the same snapshot diff,
// purely a progress-bar hint, so it never advances any state.
func (s *Server) handleGetItemEstimate(w http.ResponseWriter, r *http.Request, sess *session) {
	root, err := readWBXML(r)
	if err != nil {
		s.failRequest(w, r, "wbxml.parse.fail", err, http.StatusBadRequest, "invalid WBXML")
		return
	}
	collections := root.Child(wbxml.GIECollections)
	if collections == nil {
		http.Error(w, "GetItemEstimate without collections", http.StatusBadRequest)
		return
	}

	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.failRequest(w, r, "store.open.fail", err, http.StatusInternalServerError, "an internal error occurred")
		return
	}
	defer s.closeStore(sess.user, st)
	state, err := loadState(st)
	if err != nil {
		s.failRequest(w, r, "state.load.fail", err, http.StatusInternalServerError, "an internal error occurred")
		return
	}
	dev := state.device(sess.req.deviceID)

	var responses []*wbxml.Node
	for _, c := range collections.Children {
		if c.Tag != wbxml.GIECollection {
			continue
		}
		resp, event, err := s.estimateCollection(sess, st, dev, c)
		if err != nil {
			s.failRequest(w, r, event, err, http.StatusInternalServerError, "an internal error occurred")
			return
		}
		responses = append(responses, resp)
	}
	writeWBXML(w, wbxml.Elem(wbxml.GIEGetItemEstimate, responses...))
}

// estimateCollection counts the changes the next Sync of one collection would
// carry. A collection whose sync key is unprimed or stale reports Status 2, which
// tells the device to Sync it first. On failure it also names the log event the
// caller reports the failure under.
func (s *Server) estimateCollection(sess *session, st *objectstore.Store, dev *deviceState, c *wbxml.Node) (*wbxml.Node, string, error) {
	collID := estimateCollectionID(c)
	cstate := dev.collection(collID)
	folderID, perr := strconv.ParseInt(collID, 10, 64)
	if collID == "" || cstate.SyncKey == "" || c.ChildText(wbxml.ASSyncKey) != cstate.SyncKey || perr != nil {
		return estimateResponse(collID, estimateStatusNotPrimed, 0), "", nil
	}
	cls, isObject, err := objectClassFor(st, folderID)
	if err != nil {
		return nil, "objects.list.fail", err
	}
	if isObject {
		return s.estimateObjectCollection(sess, st, collID, folderID, cls, c, cstate)
	}
	opt, status := s.resolveEstimateMailOptions(c, cstate, folderID, sess)
	if status != estimateStatusOK {
		return estimateResponse(collID, status, 0), "", nil
	}
	return estimateMailCount(st, collID, folderID, opt, cstate)
}

func (s *Server) estimateObjectCollection(sess *session, st *objectstore.Store, collID string, folderID int64, cls objectClass, c *wbxml.Node, cstate *collectionState) (*wbxml.Node, string, error) {
	for _, o := range childNodesByTag(c, wbxml.ASOptions) {
		if _, ok := validateOptionsClassHeader(o, true, folderID, sess.protocol, s.devicePolicy(sess)); !ok {
			return estimateResponse(collID, estimateStatusBadRequest, 0), "", nil
		}
	}
	className := classNameForObject(cls.base)
	ft, ok := resolveEstimateFilterType(c, className, cstate.FilterType)
	if !ok {
		return estimateResponse(collID, estimateStatusInvalidOpt, 0), "", nil
	}
	return estimateObjectCount(st, collID, folderID, className, ft, cstate)
}

func (s *Server) resolveEstimateMailOptions(c *wbxml.Node, cstate *collectionState, folderID int64, sess *session) (mailSyncOptions, int) {
	optsList := childNodesByTag(c, wbxml.ASOptions)
	if len(optsList) > 2 {
		return mailSyncOptions{}, estimateStatusBadRequest
	}
	if len(optsList) == 0 {
		return savedMailOptions(cstate), estimateStatusOK
	}
	pol := s.devicePolicy(sess)
	var out mailSyncOptions
	for _, opts := range optsList {
		cls, ok := validateOptionsClassHeader(opts, false, folderID, sess.protocol, pol)
		if !ok {
			return mailSyncOptions{}, estimateStatusBadRequest
		}
		ft, ok := parseOptionFilterType(opts, cls)
		if !ok {
			return mailSyncOptions{}, estimateStatusInvalidOpt
		}
		if !assignMailClassOption(&out, cls, ft, bodyPref{}) {
			return mailSyncOptions{}, estimateStatusBadRequest
		}
	}
	return out, estimateStatusOK
}

func estimateCollectionID(c *wbxml.Node) string {
	// The collection id may arrive on either GetItemEstimate or AirSync code page.
	if collID := c.ChildText(wbxml.ASCollectionID); collID != "" {
		return collID
	}
	return c.ChildText(wbxml.GIECollectionID)
}

func resolveEstimateFilterType(c *wbxml.Node, className string, fallback int) (int, bool) {
	opts := c.Child(wbxml.ASOptions)
	if opts == nil {
		return fallback, true
	}
	rawFT := opts.ChildText(wbxml.ASFilterType)
	if rawFT == "" {
		return fallback, true
	}
	parsed, err := strconv.Atoi(rawFT)
	if err != nil || !validateFilterType(className, parsed) {
		return 0, false
	}
	return parsed, true
}

func estimateObjectCount(st *objectstore.Store, collID string, folderID int64, className string, ft int, cstate *collectionState) (*wbxml.Node, string, error) {
	objs, err := st.ListFolderObjects(folderID)
	if err != nil {
		return nil, "objects.list.fail", err
	}
	changes := pendingObjectChangesFiltered(st, className, ft, time.Now().UTC(), objs, cstate)
	return estimateResponse(collID, estimateStatusOK, len(changes)), "", nil
}

func estimateMailCount(st *objectstore.Store, collID string, folderID int64, opt mailSyncOptions, cstate *collectionState) (*wbxml.Node, string, error) {
	live, err := st.ListMessages(folderID)
	if err != nil {
		return nil, "messages.list.fail", err
	}
	cns, cnErr := st.FolderMessageChangeNumbers(folderID)
	if cnErr != nil {
		cns = nil
	}
	changes := diffMailSnapshotForClasses(st, cstate, live, cns, opt, time.Now().UTC())
	return estimateResponse(collID, estimateStatusOK, len(changes)), "", nil
}

// estimateResponse builds one GetItemEstimate Response element.
func estimateResponse(collID string, status, estimate int) *wbxml.Node {
	return wbxml.Elem(wbxml.GIEResponse,
		wbxml.Str(wbxml.GIEStatus, strconv.Itoa(status)),
		wbxml.Elem(wbxml.GIECollection,
			wbxml.Str(wbxml.GIECollectionID, collID),
			wbxml.Str(wbxml.GIEEstimate, strconv.Itoa(estimate)),
		),
	)
}
