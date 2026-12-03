package activesync

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strconv"

	"hermex/internal/conversation"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

func convIDEcho(cid *wbxml.Node) *wbxml.Node {
	if cid == nil {
		return nil
	}
	if len(cid.Opaque) > 0 {
		return wbxml.Opaque(wbxml.IOConversationId, cid.Opaque)
	}
	return wbxml.Str(wbxml.IOConversationId, cid.Text)
}

func parseConversationID(mv *wbxml.Node) (id []byte, echo *wbxml.Node, ok bool) {
	cid := mv.Child(wbxml.IOConversationId)
	if cid == nil {
		return nil, nil, false
	}
	echo = convIDEcho(cid)
	if len(cid.Opaque) == 16 {
		return cid.Opaque, echo, true
	}
	if len(cid.Opaque) > 0 || cid.Text == "" {
		return nil, echo, false
	}
	if raw, err := hex.DecodeString(cid.Text); err == nil && len(raw) == 16 {
		return raw, echo, true
	}
	if raw, err := base64.StdEncoding.DecodeString(cid.Text); err == nil && len(raw) == 16 {
		return raw, echo, true
	}
	return nil, echo, false
}

func validateMoveOptions(mv *wbxml.Node) string {
	opts := mv.Child(wbxml.IOOptions)
	if opts == nil {
		return ioStatusNoMoveAlways
	}
	hasMoveAlways := false
	for _, c := range opts.Children {
		if c.Tag != wbxml.IOMoveAlways {
			return ioStatusProtocol
		}
		hasMoveAlways = true
	}
	if !hasMoveAlways {
		return ioStatusNoMoveAlways
	}
	return ""
}

func validateMoveDest(st *objectstore.Store, rawDst string) (int64, string) {
	if rawDst == "" || len(rawDst) > 64 {
		return 0, ioStatusProtocol
	}
	dstID, err := strconv.ParseInt(rawDst, 10, 64)
	if err != nil || dstID <= 0 {
		return 0, ioStatusProtocol
	}
	exists, err := st.FolderExists(dstID)
	if err != nil {
		st.LogSwallowedError("activesync.itemops-move-dest", err)
		return 0, ioStatusServer
	}
	if !exists {
		return 0, ioStatusNotFound
	}
	if forbiddenConversationDest(dstID) {
		return 0, ioStatusInvalidCombo
	}
	class, err := folderClass(st, dstID)
	if err != nil {
		st.LogSwallowedError("activesync.itemops-move-class", err)
		return 0, ioStatusServer
	}
	if class != mapi.ContainerClassNote {
		return 0, ioStatusInvalidDest
	}
	return dstID, ""
}

func forbiddenConversationDest(folderID int64) bool {
	switch folderID {
	case int64(mapi.PrivateFIDRecipientCache),
		int64(mapi.PrivateFIDOutbox),
		int64(mapi.PrivateFIDDraft):
		return true
	}
	return false
}

type moveStats struct {
	found  int
	moved  int
	failed int
}

func moveFolderConversation(st *objectstore.Store, folderID, dstID int64, convID []byte, stats *moveStats) {
	infos, err := st.ListMessages(folderID)
	if err != nil || len(infos) == 0 {
		return
	}
	ids := make([]int64, len(infos))
	for i, info := range infos {
		ids[i] = info.ID
	}
	headers, err := st.ConversationThreading(ids)
	if err != nil {
		st.LogSwallowedError("activesync.itemops-move-threading", err)
		stats.failed++
		return
	}
	for _, info := range infos {
		th := headers[info.ID]
		resolved := conversation.Resolve(th.ConversationID, th.References, th.InReplyTo, th.MessageID, info.Subject)
		if !bytes.Equal(resolved, convID) {
			continue
		}
		stats.found++
		if folderID == int64(mapi.PrivateFIDSentItems) || folderID == dstID {
			continue
		}
		if _, err := st.MoveMessage(folderID, info.UID, dstID); err != nil {
			st.LogSwallowedError("activesync.itemops-move", err)
			stats.failed++
			continue
		}
		stats.moved++
	}
}

func moveConversationResult(status string, echo *wbxml.Node) *wbxml.Node {
	if echo != nil {
		return wbxml.Elem(wbxml.IOMove, wbxml.Str(wbxml.IOStatus, status), echo)
	}
	return wbxml.Elem(wbxml.IOMove, wbxml.Str(wbxml.IOStatus, status))
}

// moveConversation executes one ItemOperations Move element (MS-ASCMD 2.2.1.10,
// MS-ASCON 3.2.5.3.2): it relocates existing messages of the conversation across
// all IPF.Note folders except Sent Items and stores the MoveAlways rule.
func moveConversation(st *objectstore.Store, mv *wbxml.Node) *wbxml.Node {
	convID, echo, ok := parseConversationID(mv)
	if !ok {
		return moveConversationResult(ioStatusProtocol, echo)
	}
	if status := validateMoveOptions(mv); status != "" {
		return moveConversationResult(status, echo)
	}
	dstID, status := validateMoveDest(st, mv.ChildText(wbxml.IODstFldId))
	if status != "" {
		return moveConversationResult(status, echo)
	}
	folders, err := st.ListFolders()
	if err != nil {
		st.LogSwallowedError("activesync.itemops-move-folders", err)
		return moveConversationResult(ioStatusServer, echo)
	}
	var stats moveStats
	for _, f := range folders {
		class, clsErr := folderClass(st, f.ID)
		if clsErr != nil || class != mapi.ContainerClassNote {
			continue
		}
		moveFolderConversation(st, f.ID, dstID, convID, &stats)
	}
	return finalizeConversationMove(st, convID, dstID, echo, stats)
}

func finalizeConversationMove(st *objectstore.Store, convID []byte, dstID int64, echo *wbxml.Node, stats moveStats) *wbxml.Node {
	if stats.found == 0 {
		return moveConversationResult(ioStatusNotFound, echo)
	}
	if stats.failed > 0 && stats.moved > 0 {
		return moveConversationResult(ioStatusPartial, echo)
	}
	if stats.failed > 0 {
		return moveConversationResult(ioStatusServer, echo)
	}
	if err := st.SetConversationAlwaysMove(convID, dstID); err != nil {
		st.LogSwallowedError("activesync.itemops-move-persist", err)
		return moveConversationResult(ioStatusServer, echo)
	}
	return moveConversationResult(ioStatusSuccess, echo)
}
