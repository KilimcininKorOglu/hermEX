package podbridge

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/publicfolder"
)

const freeBusyPermMask = mapi.FrightsFreeBusySimple | mapi.FrightsFreeBusyDetailed | mapi.FrightsReadAny
const freeBusyDetailMask = mapi.FrightsFreeBusyDetailed | mapi.FrightsReadAny

func (h *Handler) handleFreeBusy(w http.ResponseWriter, r *http.Request) {
	var req FreeBusyReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	path, status, err := h.resolveLocalUserPath(req.Target)
	if err != nil {
		if status == http.StatusNotFound {
			writeJSONResp(w, FreeBusyResp{Allowed: false, Error: "not_found"})
			return
		}
		http.Error(w, err.Error(), status)
		return
	}
	if h.cfg.FreeBusy == nil {
		http.Error(w, "freebusy provider not configured", http.StatusNotImplemented)
		return
	}
	st, err := objectstore.OpenExisting(path)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		writeJSONResp(w, FreeBusyResp{Allowed: true})
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer h.closeLogged(st, "podbridge.freebusy.close", req.Target)
	writeJSONResp(w, h.evaluateFreeBusy(st, req))
}

func (h *Handler) evaluateFreeBusy(st *objectstore.Store, req FreeBusyReq) FreeBusyResp {
	detailed := req.Detailed
	if !req.SkipPerms {
		rights, err := st.ResolvePermission(int64(mapi.PrivateFIDCalendar), req.Caller)
		if err != nil {
			return FreeBusyResp{Allowed: false, Error: "perm_failed"}
		}
		if rights&freeBusyPermMask == 0 {
			return FreeBusyResp{Allowed: false, Error: "denied"}
		}
		detailed = detailed && rights&freeBusyDetailMask != 0
	}
	events, err := h.cfg.FreeBusy(st, req.Start, req.End, detailed)
	if err != nil {
		return FreeBusyResp{Allowed: false, Error: "query_failed"}
	}
	return FreeBusyResp{Allowed: true, Events: events}
}

func (h *Handler) handleMailTips(w http.ResponseWriter, r *http.Request) {
	var req MailTipsReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	st, ok := h.openExistingUserStore(w, req.Target)
	if !ok {
		writeJSONResp(w, MailTipsResp{})
		return
	}
	defer h.closeLogged(st, "podbridge.mailtips.close", req.Target)
	oof, err := st.GetOOFSettings()
	if err != nil || !oof.OOFActive(req.NowUnix) {
		writeJSONResp(w, MailTipsResp{})
		return
	}
	writeJSONResp(w, MailTipsResp{ActiveOOF: oof.InternalReply})
}

func (h *Handler) handlePhoto(w http.ResponseWriter, r *http.Request) {
	var req TargetEmailReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	st, ok := h.openExistingUserStore(w, req.Target)
	if !ok {
		writeJSONResp(w, PhotoResp{})
		return
	}
	defer h.closeLogged(st, "podbridge.photo.close", req.Target)
	raw, err := st.UserPhoto()
	if err != nil || len(raw) == 0 {
		writeJSONResp(w, PhotoResp{})
		return
	}
	writeJSONResp(w, PhotoResp{PhotoB64: base64.StdEncoding.EncodeToString(raw)})
}

func (h *Handler) handleSmimeCert(w http.ResponseWriter, r *http.Request) {
	var req TargetEmailReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	st, ok := h.openExistingUserStore(w, req.Target)
	if !ok {
		writeJSONResp(w, CertResp{})
		return
	}
	defer h.closeLogged(st, "podbridge.smime.close", req.Target)
	id, found, err := st.GetSmimeIdentity()
	if err != nil || !found || len(id.Cert) == 0 {
		writeJSONResp(w, CertResp{})
		return
	}
	writeJSONResp(w, CertResp{CertB64: base64.StdEncoding.EncodeToString(id.Cert)})
}

func (h *Handler) handleOpenPGPKey(w http.ResponseWriter, r *http.Request) {
	var req TargetEmailReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	st, ok := h.openExistingUserStore(w, req.Target)
	if !ok {
		writeJSONResp(w, OpenPGPKeyResp{})
		return
	}
	defer h.closeLogged(st, "podbridge.openpgp.close", req.Target)
	id, found, err := st.GetOpenPGPIdentity()
	if err != nil || !found || strings.TrimSpace(id.PublicKey) == "" {
		writeJSONResp(w, OpenPGPKeyResp{})
		return
	}
	writeJSONResp(w, OpenPGPKeyResp{PublicKey: id.PublicKey})
}

func (h *Handler) handleRecall(w http.ResponseWriter, r *http.Request) {
	var req RecallReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	st, ok := h.openExistingUserStore(w, req.Target)
	if !ok {
		writeJSONResp(w, RecallResp{Status: "unavailable"})
		return
	}
	defer h.closeLogged(st, "podbridge.recall.close", req.Target)
	status := h.recallFromOpenStore(st, req)
	writeJSONResp(w, RecallResp{Status: status})
}

func (h *Handler) recallFromOpenStore(st *objectstore.Store, req RecallReq) string {
	objs, err := st.ListFolderObjects(int64(mapi.PrivateFIDInbox))
	if err != nil {
		return "unavailable"
	}
	for _, o := range objs {
		if !matchRecallObject(st, o.ID, req.MessageID, req.Sender) {
			continue
		}
		preserve := h.isRecipientUnderHold(req.Target, st.Dir())
		return recallStoreObject(st, o.ID, preserve)
	}
	return "unavailable"
}

func matchRecallObject(st *objectstore.Store, id int64, msgID, sender string) bool {
	props, err := st.GetMessageProperties(id, mapi.PrInternetMessageID,
		mapi.PrSentRepresentingSmtpAddress, mapi.PrSenderSmtpAddress,
		mapi.PrSentRepresentingEmailAddress, mapi.PrSenderEmailAddress)
	if err != nil {
		return false
	}
	if !strings.EqualFold(recallPropStr(props, mapi.PrInternetMessageID), msgID) {
		return false
	}
	return strings.EqualFold(recallSenderOf(props), sender)
}

func recallPropStr(props mapi.PropertyValues, tag mapi.PropTag) string {
	for _, p := range props {
		if p.Tag == tag {
			if s, ok := p.Value.(string); ok {
				return s
			}
		}
	}
	return ""
}

func recallSenderOf(props mapi.PropertyValues) string {
	for _, tag := range []mapi.PropTag{
		mapi.PrSentRepresentingSmtpAddress, mapi.PrSenderSmtpAddress,
		mapi.PrSentRepresentingEmailAddress, mapi.PrSenderEmailAddress,
	} {
		if v := recallPropStr(props, tag); v != "" {
			return v
		}
	}
	return ""
}

func (h *Handler) isRecipientUnderHold(addr, dir string) bool {
	if h.cfg.Dir == nil {
		return false
	}
	held, err := h.cfg.Dir.IsMailboxUnderLitigationHold(addr, time.Now())
	if err == nil && held {
		return true
	}
	if dir != "" {
		if hDir, hErr := h.cfg.Dir.IsMailboxUnderLitigationHold(dir, time.Now()); hErr == nil && hDir {
			return true
		}
	}
	return false
}

func recallStoreObject(st *objectstore.Store, id int64, preserve bool) string {
	read, err := st.GetMessageReadState(id)
	if err != nil {
		return "unavailable"
	}
	if read {
		return "read"
	}
	if preserve {
		if err := st.SoftDeleteObject(id); err != nil {
			return "unavailable"
		}
		return "recalled"
	}
	if err := st.DeleteObject(id); err != nil {
		return "unavailable"
	}
	return "recalled"
}

func (h *Handler) handleQuarantineRelease(w http.ResponseWriter, r *http.Request) {
	var req QuarantineReleaseReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	st, ok := h.openExistingUserStore(w, req.Mailbox)
	if !ok {
		writeJSONResp(w, QuarantineReleaseResp{Status: "not_found", Error: "mailbox unavailable"})
		return
	}
	defer h.closeLogged(st, "podbridge.qrelease.close", req.Mailbox)
	if _, err := st.MoveMessage(int64(mapi.PrivateFIDJunk), req.UID, int64(mapi.PrivateFIDInbox)); err != nil {
		writeJSONResp(w, QuarantineReleaseResp{Status: "error", Error: err.Error()})
		return
	}
	writeJSONResp(w, QuarantineReleaseResp{Status: "released"})
}

func (h *Handler) handleSharedProbe(w http.ResponseWriter, r *http.Request) {
	var req SharedProbeReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	st, ok := h.openExistingUserStore(w, req.Target)
	if !ok {
		writeJSONResp(w, SharedProbeResp{})
		return
	}
	defer h.closeLogged(st, "podbridge.sharedprobe.close", req.Target)
	isOwner, err := st.IsStoreOwner(req.Caller)
	if err != nil {
		writeJSONResp(w, SharedProbeResp{})
		return
	}
	if isOwner {
		writeJSONResp(w, SharedProbeResp{CanOpen: true, IsOwner: true})
		return
	}
	canOpen := callerMayOpenSharedStore(st, req.Caller)
	writeJSONResp(w, SharedProbeResp{CanOpen: canOpen, IsOwner: false})
}

func callerMayOpenSharedStore(st *objectstore.Store, caller string) bool {
	if ok, err := st.HasFolderGrant(caller); err == nil && ok {
		return true
	}
	dels, err := st.GetDelegates()
	if err != nil {
		return false
	}
	return anyFoldMatch(dels, []string{caller})
}

func (h *Handler) handleDelegates(w http.ResponseWriter, r *http.Request) {
	var req DelegatesReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	st, ok := h.openExistingUserStore(w, req.Target)
	if !ok {
		if req.Op == "get" {
			writeJSONResp(w, DelegatesResp{})
			return
		}
		http.Error(w, objectstore.ErrNotProvisioned.Error(), http.StatusNotFound)
		return
	}
	defer h.closeLogged(st, "podbridge.delegates.close", req.Target)
	if req.Op == "get" {
		list, err := st.GetDelegates()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSONResp(w, DelegatesResp{Delegates: list})
		return
	}
	var err error
	if req.SyncSendOnBehalf {
		err = st.UpdatePublicDelegates(func([]string) []string { return req.Delegates })
	} else {
		err = st.SetDelegates(req.Delegates)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResp(w, DelegatesResp{Delegates: req.Delegates})
}

func (h *Handler) handlePublicFolder(w http.ResponseWriter, r *http.Request) {
	var req PublicFolderReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	fn, ok := h.pubOp[req.Op]
	if !ok {
		http.Error(w, "unknown publicfolder operation", http.StatusBadRequest)
		return
	}
	resp, status, err := fn(req)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	writeJSONResp(w, resp)
}

func (h *Handler) buildPublicDispatch() map[string]func(PublicFolderReq) (PublicFolderResp, int, error) {
	return map[string]func(PublicFolderReq) (PublicFolderResp, int, error){
		"provision":     h.pubProvision,
		"folders":       h.pubAdminFolders,
		"visible":       h.pubVisible,
		"create_folder": h.pubCreateFolder,
		"delete_folder": h.pubDeleteFolder,
		"grant":         h.pubGrant,
		"list_msgs":     h.pubListMessages,
		"get_raw":       h.pubGetRaw,
		"append":        h.pubAppend,
		"set_flag":      h.pubSetFlag,
		"expunge":       h.pubExpunge,
		"status":        h.pubStatus,
		"list_perms":    h.pubListPerms,
		"modify_perms":  h.pubModifyPerms,
		"is_owner":      h.pubIsOwner,
		"resolve_perm":  h.pubResolvePerm,
	}
}

func (h *Handler) requirePubSvc() (*publicfolder.Service, error) {
	if h.cfg.Pub == nil {
		return nil, errors.New("publicfolder service unavailable")
	}
	return h.cfg.Pub, nil
}

func (h *Handler) pubProvision(req PublicFolderReq) (PublicFolderResp, int, error) {
	svc, err := h.requirePubSvc()
	if err != nil {
		return PublicFolderResp{}, http.StatusServiceUnavailable, err
	}
	if err := svc.Provision(req.Domain); err != nil {
		return PublicFolderResp{}, http.StatusBadRequest, err
	}
	return PublicFolderResp{Exists: true}, http.StatusOK, nil
}

func (h *Handler) pubAdminFolders(req PublicFolderReq) (PublicFolderResp, int, error) {
	svc, err := h.requirePubSvc()
	if err != nil {
		return PublicFolderResp{}, http.StatusServiceUnavailable, err
	}
	list, err := svc.Folders(req.Domain)
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	return PublicFolderResp{AdminList: list}, http.StatusOK, nil
}

func (h *Handler) pubVisible(req PublicFolderReq) (PublicFolderResp, int, error) {
	svc, err := h.requirePubSvc()
	if err != nil {
		return PublicFolderResp{}, http.StatusServiceUnavailable, err
	}
	list, err := svc.VisibleFolders(req.Caller)
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	return PublicFolderResp{Folders: list}, http.StatusOK, nil
}

func (h *Handler) pubCreateFolder(req PublicFolderReq) (PublicFolderResp, int, error) {
	svc, err := h.requirePubSvc()
	if err != nil {
		return PublicFolderResp{}, http.StatusServiceUnavailable, err
	}
	fid, err := svc.CreateFolder(req.Domain, req.Name)
	if err != nil {
		return PublicFolderResp{}, http.StatusBadRequest, err
	}
	return PublicFolderResp{ID: fid}, http.StatusOK, nil
}

func (h *Handler) pubDeleteFolder(req PublicFolderReq) (PublicFolderResp, int, error) {
	svc, err := h.requirePubSvc()
	if err != nil {
		return PublicFolderResp{}, http.StatusServiceUnavailable, err
	}
	if dErr := svc.DeleteFolder(req.Domain, req.FID); errors.Is(dErr, publicfolder.ErrStructuralFolder) || errors.Is(dErr, objectstore.ErrNotProvisioned) {
		return PublicFolderResp{}, http.StatusBadRequest, dErr
	} else if dErr != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, dErr
	}
	return PublicFolderResp{}, http.StatusOK, nil
}

func (h *Handler) pubGrant(req PublicFolderReq) (PublicFolderResp, int, error) {
	svc, err := h.requirePubSvc()
	if err != nil || req.Change == nil {
		return PublicFolderResp{}, http.StatusBadRequest, errors.New("missing service or grant change")
	}
	if err := svc.Grant(req.Domain, req.FID, *req.Change); err != nil {
		return PublicFolderResp{}, http.StatusBadRequest, err
	}
	return PublicFolderResp{}, http.StatusOK, nil
}

func (h *Handler) openPubStore(req PublicFolderReq) (*objectstore.Store, bool, error) {
	svc, err := h.requirePubSvc()
	if err != nil {
		return nil, false, err
	}
	if strings.TrimSpace(req.Caller) != "" {
		return svc.OpenForCaller(req.Caller)
	}
	st, err := svc.OpenForDomain(req.Domain)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return st, true, nil
}

func (h *Handler) pubListMessages(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	if !ok {
		return PublicFolderResp{Exists: false}, http.StatusOK, nil
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	msgs, err := st.ListMessages(req.FID)
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	out := make([]PublicFolderMsg, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, PublicFolderMsg{
			UID: m.UID, MessageID: m.ID, Flags: uint32(m.Flags), ModSeq: 0,
			InternalDate: m.InternalDate, Size: m.Size, Sender: m.Sender, Subject: m.Subject,
		})
	}
	return PublicFolderResp{Exists: true, Messages: out}, http.StatusOK, nil
}

func (h *Handler) pubGetRaw(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	raw, err := st.GetMessageRaw(req.FID, req.UID)
	if err != nil {
		return PublicFolderResp{}, http.StatusNotFound, err
	}
	return PublicFolderResp{Exists: true, RawB64: base64.StdEncoding.EncodeToString(raw)}, http.StatusOK, nil
}

func (h *Handler) pubAppend(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	raw, err := base64.StdEncoding.DecodeString(req.RawB64)
	if err != nil {
		return PublicFolderResp{}, http.StatusBadRequest, err
	}
	info, err := st.AppendMessage(req.FID, raw, time.Now(), int64(req.Flags))
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	return PublicFolderResp{Exists: true, UID: info.UID, ID: info.ID}, http.StatusOK, nil
}

func (h *Handler) pubSetFlag(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	if err := st.SetMessageFlags(req.FID, req.UID, int64(req.Flags)); err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	return PublicFolderResp{Exists: true}, http.StatusOK, nil
}

func (h *Handler) pubExpunge(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	if req.UID != 0 {
		if dErr := st.SoftDeleteMessage(req.FID, req.UID); dErr != nil {
			return PublicFolderResp{}, http.StatusInternalServerError, dErr
		}
		return PublicFolderResp{Exists: true, Expunged: []uint32{req.UID}}, http.StatusOK, nil
	}
	msgs, err := st.ListMessages(req.FID)
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	var expunged []uint32
	for _, m := range msgs {
		if m.Flags&objectstore.FlagDeleted != 0 {
			if dErr := st.SoftDeleteMessage(req.FID, m.UID); dErr == nil {
				expunged = append(expunged, m.UID)
			}
		}
	}
	return PublicFolderResp{Exists: true, Expunged: expunged}, http.StatusOK, nil
}

func (h *Handler) pubStatus(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{Exists: false}, http.StatusOK, nil
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	uv, errUV := st.UIDValidity(req.FID)
	if errUV != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, errUV
	}
	un, errUN := st.UIDNext(req.FID)
	if errUN != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, errUN
	}
	hm, errHM := st.FolderHighestModSeq(req.FID)
	if errHM != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, errHM
	}
	return PublicFolderResp{Exists: true, UIDValidity: uv, UIDNext: un, HighestMod: hm}, http.StatusOK, nil
}

func (h *Handler) pubListPerms(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	perms, err := st.ListPermissions(req.FID)
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	return PublicFolderResp{Exists: true, Perms: perms}, http.StatusOK, nil
}

func (h *Handler) pubModifyPerms(req PublicFolderReq) (PublicFolderResp, int, error) {
	if req.Change == nil {
		return PublicFolderResp{}, http.StatusBadRequest, errors.New("missing permission change")
	}
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	if err := st.ModifyPermissions(req.FID, false, []objectstore.PermissionChange{*req.Change}); err != nil {
		return PublicFolderResp{}, http.StatusBadRequest, err
	}
	return PublicFolderResp{Exists: true}, http.StatusOK, nil
}

func (h *Handler) pubIsOwner(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusOK, nil
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	owner, err := st.IsStoreOwner(req.Caller)
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	return PublicFolderResp{Exists: true, IsOwner: owner}, http.StatusOK, nil
}

func (h *Handler) pubResolvePerm(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{Exists: false}, http.StatusOK, nil
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	rights, err := st.ResolvePermission(req.FID, req.Caller)
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	return PublicFolderResp{Exists: true, Rights: rights}, http.StatusOK, nil
}
