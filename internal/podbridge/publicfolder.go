package podbridge

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
	"hermex/internal/oxcical"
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
	return FreeBusyResp{
		Allowed:      true,
		Events:       events,
		WorkingHours: h.buildFreeBusyWorkHours(st, req.Target),
	}
}

func (h *Handler) buildFreeBusyWorkHours(st *objectstore.Store, target string) *FreeBusyWorkHours {
	wh, found, err := st.GetWorkHours()
	if err != nil || !found {
		wh = oxcfg.DefaultWorkHours()
	}
	tzName := resolveWorkHoursZone(wh.TimeZone.Name, h.lookupUserTZ(target))
	days := make([]int, 0, len(wh.WorkDays))
	for i := range wh.WorkDays {
		days = append(days, int(wh.WorkDays[i]))
	}
	return &FreeBusyWorkHours{
		Timezone:    tzName,
		StartMinute: wh.StartMinute,
		EndMinute:   wh.EndMinute,
		WorkDays:    days,
	}
}

func (h *Handler) lookupUserTZ(target string) string {
	if h.cfg.Dir != nil {
		if loc := directory.UserZone(h.cfg.Dir, target); loc != nil {
			return loc.String()
		}
	}
	if h.cfg.Accounts != nil {
		if loc := directory.UserZone(h.cfg.Accounts, target); loc != nil {
			return loc.String()
		}
	}
	return ""
}

func resolveWorkHoursZone(whZone, userTZ string) string {
	if whZone != "" {
		if loc := oxcical.ZoneByID(whZone); loc != nil {
			return loc.String()
		}
	}
	if userTZ != "" {
		return userTZ
	}
	return "UTC"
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
	var resp MailTipsResp
	if oof, err := st.GetOOFSettings(); err == nil && oof.OOFActive(req.NowUnix) {
		resp.ActiveOOF = oof.InternalReply
		resp.OOFStart = oof.Start
		resp.OOFEnd = oof.End
	}
	if full, err := st.OverReceiveQuota(); err == nil && full {
		resp.MailboxFull = true
	}
	writeJSONResp(w, resp)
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

func (h *Handler) handleSetPhoto(w http.ResponseWriter, r *http.Request) {
	var req SetPhotoReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	var photo []byte
	if req.PhotoB64 != "" {
		dec, err := base64.StdEncoding.DecodeString(req.PhotoB64)
		if err != nil {
			http.Error(w, "invalid photo_b64", http.StatusBadRequest)
			return
		}
		photo = dec
	}
	st, ok := h.openExistingUserStore(w, req.Target)
	if !ok {
		return
	}
	defer h.closeLogged(st, "podbridge.set_photo.close", req.Target)
	if err := st.SetUserPhoto(photo); err != nil {
		http.Error(w, "photo write failed", http.StatusInternalServerError)
		return
	}
	writeJSONResp(w, struct{}{})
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
	if err != nil || held {
		return true
	}
	if dir != "" {
		hDir, hErr := h.cfg.Dir.IsMaildirUnderLitigationHold(dir, time.Now())
		if hErr != nil || hDir {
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
	writeJSONResp(w, evaluateSharedProbe(st, req.Caller))
}

func evaluateSharedProbe(st *objectstore.Store, caller string) SharedProbeResp {
	isOwner, ownerErr := st.IsStoreOwner(caller)
	if ownerErr != nil {
		return SharedProbeResp{}
	}
	dels, delErr := st.GetDelegates()
	isDelegate := delErr == nil && anyFoldMatch(dels, []string{caller})
	canOpen := isOwner || isDelegate
	if !canOpen {
		hasGrant, gErr := st.HasFolderGrant(caller)
		canOpen = gErr == nil && hasGrant
	}
	autoMap := false
	if isOwner || isDelegate {
		if ds, dsErr := st.GetDelegateSettings(); dsErr == nil {
			autoMap = ds.Flags[strings.ToLower(strings.TrimSpace(caller))].AutoMapEnabled()
		}
	}
	return SharedProbeResp{
		CanOpen:    canOpen,
		IsOwner:    isOwner,
		IsDelegate: isDelegate,
		AutoMap:    autoMap,
	}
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
		"provision":              h.pubProvision,
		"folders":                h.pubAdminFolders,
		"visible":                h.pubVisible,
		"create_folder":          h.pubCreateFolder,
		"create_subfolder":       h.pubCreateSubfolder,
		"rename_folder":          h.pubRenameFolder,
		"delete_folder":          h.pubDeleteFolder,
		"grant":                  h.pubGrant,
		"list_msgs":              h.pubListMessages,
		"get_raw":                h.pubGetRaw,
		"msg_meta":               h.pubMsgMeta,
		"append":                 h.pubAppend,
		"append_post":            h.pubAppendPost,
		"update_post":            h.pubUpdatePost,
		"list_revisions":         h.pubListRevisions,
		"get_revision":           h.pubGetRevision,
		"restore_revision":       h.pubRestoreRevision,
		"move_msg":               h.pubMoveMsg,
		"copy_msg":               h.pubCopyMsg,
		"set_flag":               h.pubSetFlag,
		"expunge":                h.pubExpunge,
		"status":                 h.pubStatus,
		"list_perms":             h.pubListPerms,
		"modify_perms":           h.pubModifyPerms,
		"modify_perms_recursive": h.pubModifyPermsRecursive,
		"is_owner":               h.pubIsOwner,
		"resolve_perm":           h.pubResolvePerm,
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

func (h *Handler) pubCreateSubfolder(req PublicFolderReq) (PublicFolderResp, int, error) {
	svc, err := h.requirePubSvc()
	if err != nil {
		return PublicFolderResp{}, http.StatusServiceUnavailable, err
	}
	if strings.TrimSpace(req.Caller) != "" && req.ParentFID != nil {
		fid, cErr := svc.CreateSubfolderForCaller(req.Caller, *req.ParentFID, req.Name)
		if errors.Is(cErr, publicfolder.ErrAccessDenied) {
			return PublicFolderResp{}, http.StatusForbidden, cErr
		}
		if cErr != nil {
			return PublicFolderResp{}, http.StatusBadRequest, cErr
		}
		return PublicFolderResp{ID: fid}, http.StatusOK, nil
	}
	fid, cErr := svc.CreateSubfolder(req.Domain, req.ParentFID, req.Name)
	if cErr != nil {
		return PublicFolderResp{}, http.StatusBadRequest, cErr
	}
	return PublicFolderResp{ID: fid}, http.StatusOK, nil
}

func (h *Handler) pubRenameFolder(req PublicFolderReq) (PublicFolderResp, int, error) {
	svc, err := h.requirePubSvc()
	if err != nil {
		return PublicFolderResp{}, http.StatusServiceUnavailable, err
	}
	domain := req.Domain
	if domain == "" && req.Caller != "" {
		domain = directory.AddressDomain(req.Caller)
	}
	if strings.TrimSpace(req.Caller) != "" {
		if ok, status, err := h.checkPubOwner(req); !ok {
			return PublicFolderResp{}, status, err
		}
	}
	if rErr := svc.RenameFolder(domain, req.FID, req.Name); rErr != nil {
		return PublicFolderResp{}, http.StatusBadRequest, rErr
	}
	return PublicFolderResp{Exists: true}, http.StatusOK, nil
}

func (h *Handler) checkPubOwner(req PublicFolderReq) (bool, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil {
		return false, http.StatusInternalServerError, err
	}
	if !ok {
		return false, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	rights, rErr := st.ResolvePermission(req.FID, strings.ToLower(strings.TrimSpace(req.Caller)))
	if rErr != nil {
		return false, http.StatusInternalServerError, rErr
	}
	if rights&mapi.FrightsOwner == 0 {
		return false, http.StatusForbidden, publicfolder.ErrAccessDenied
	}
	return true, http.StatusOK, nil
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
		item := PublicFolderMsg{
			UID: m.UID, MessageID: m.ID, Flags: uint32(m.Flags), ModSeq: 0,
			InternalDate: m.InternalDate, Size: m.Size, Sender: m.Sender, Subject: m.Subject,
			Preview: m.Preview, HasAttachments: m.HasAttachments,
		}
		if meta, mErr := st.MessagePostMeta(m.ID); mErr == nil {
			item.Creator = meta.Creator
			item.MessageClass = meta.MessageClass
		}
		if cn, cnErr := st.MessageChangeNumber(m.ID); cnErr == nil && cn > 0 {
			item.ChangeNumber = cn
			item.ETag = objectstore.ETagFromCN(cn)
		}
		out = append(out, item)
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

func (h *Handler) pubMsgMeta(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	info, err := st.MessageByUID(req.FID, req.UID)
	if err != nil {
		if !req.HasExpected || req.ExpectedCN == 0 {
			return PublicFolderResp{Exists: false}, http.StatusOK, nil
		}
		msgID, liveUID, curCN, ok := st.ResolveSupersededPost(req.FID, req.ExpectedCN)
		if !ok {
			return PublicFolderResp{Exists: false}, http.StatusOK, nil
		}
		info = objectstore.MessageInfo{ID: msgID, UID: liveUID}
		meta, mErr := st.MessagePostMeta(msgID)
		if mErr != nil {
			return PublicFolderResp{Exists: true, MessageID: msgID, UID: liveUID, ChangeNumber: curCN, ETag: objectstore.ETagFromCN(curCN)}, http.StatusOK, nil
		}
		return PublicFolderResp{
			Exists: true, MessageID: msgID, UID: liveUID, Creator: meta.Creator,
			MessageClass: meta.MessageClass, ChangeNumber: curCN, ETag: objectstore.ETagFromCN(curCN),
			ConvTopic: meta.ConvTopic, ConvIndexB64: base64.StdEncoding.EncodeToString(meta.ConvIndex),
			InternetMsgID: meta.InternetMsgID, References: meta.References,
		}, http.StatusOK, nil
	}
	meta, err := st.MessagePostMeta(info.ID)
	if err != nil {
		return PublicFolderResp{Exists: true, MessageID: info.ID, UID: info.UID}, http.StatusOK, nil
	}
	cn, cnErr := st.MessageChangeNumber(info.ID)
	if cnErr != nil {
		cn = 0
	}
	return PublicFolderResp{
		Exists:        true,
		MessageID:     info.ID,
		UID:           info.UID,
		Creator:       meta.Creator,
		MessageClass:  meta.MessageClass,
		ChangeNumber:  cn,
		ETag:          objectstore.ETagFromCN(cn),
		ConvTopic:     meta.ConvTopic,
		ConvIndexB64:  base64.StdEncoding.EncodeToString(meta.ConvIndex),
		InternetMsgID: meta.InternetMsgID,
		References:    meta.References,
	}, http.StatusOK, nil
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
	return PublicFolderResp{Exists: true, UID: info.UID, ID: info.ID, MessageID: info.ID}, http.StatusOK, nil
}

func (h *Handler) pubAppendPost(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	raw, err := base64.StdEncoding.DecodeString(req.RawB64)
	if err != nil {
		return PublicFolderResp{}, http.StatusBadRequest, err
	}
	var idx []byte
	if req.ConvIndexB64 != "" {
		decoded, dErr := base64.StdEncoding.DecodeString(req.ConvIndexB64)
		if dErr != nil {
			return PublicFolderResp{}, http.StatusBadRequest, dErr
		}
		idx = decoded
	}
	creator := req.Creator
	if creator == "" {
		creator = req.Caller
	}
	info, err := st.AppendPost(req.FID, raw, time.Now(), int64(req.Flags), objectstore.PostMeta{
		CreatorEmail: creator,
		ConvTopic:    req.ConvTopic,
		ConvIndex:    idx,
	})
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	return PublicFolderResp{Exists: true, UID: info.UID, ID: info.ID, MessageID: info.ID}, http.StatusOK, nil
}

func (h *Handler) pubUpdatePost(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	raw, err := base64.StdEncoding.DecodeString(req.RawB64)
	if err != nil {
		return PublicFolderResp{}, http.StatusBadRequest, err
	}
	if !req.HasExpected && st.ShouldRequireLock() {
		return PublicFolderResp{Exists: true, RequireLock: true}, http.StatusOK, nil
	}
	info, err := st.UpdatePostIfMatch(req.FID, req.UID, req.ExpectedCN, req.HasExpected, raw, req.Caller, "publicfolder")
	var vce *objectstore.VersionConflictError
	if errors.As(err, &vce) {
		return PublicFolderResp{Exists: true, Conflict: true, CurrentCN: vce.CurrentCN, CurrentETag: objectstore.ETagFromCN(vce.CurrentCN)}, http.StatusOK, nil
	}
	if errors.Is(err, objectstore.ErrNotFound) {
		return PublicFolderResp{Exists: false}, http.StatusOK, nil
	}
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	cn, cnErr := st.MessageChangeNumber(info.ID)
	if cnErr != nil {
		cn = 0
	}
	return PublicFolderResp{Exists: true, UID: info.UID, ID: info.ID, MessageID: info.ID, ChangeNumber: cn, ETag: objectstore.ETagFromCN(cn)}, http.StatusOK, nil
}

func (h *Handler) pubListRevisions(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	info, err := st.MessageByUID(req.FID, req.UID)
	if errors.Is(err, objectstore.ErrNotFound) {
		return PublicFolderResp{Exists: false}, http.StatusOK, nil
	}
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	revs, err := st.ListItemRevisions(info.ID, req.Limit)
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	cn, cnErr := st.MessageChangeNumber(info.ID)
	if cnErr != nil {
		cn = 0
	}
	return PublicFolderResp{Exists: true, ID: info.ID, UID: info.UID, ChangeNumber: cn, ETag: objectstore.ETagFromCN(cn), Revisions: revs}, http.StatusOK, nil
}

func (h *Handler) pubGetRevision(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	info, err := st.MessageByUID(req.FID, req.UID)
	if errors.Is(err, objectstore.ErrNotFound) {
		return PublicFolderResp{Exists: false}, http.StatusOK, nil
	}
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	rev, err := st.GetItemRevision(info.ID, req.RevisionID)
	if errors.Is(err, objectstore.ErrNotFound) {
		return PublicFolderResp{Exists: false}, http.StatusOK, nil
	}
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	return PublicFolderResp{Exists: true, ID: info.ID, UID: info.UID, Revision: &rev}, http.StatusOK, nil
}

func (h *Handler) pubRestoreRevision(req PublicFolderReq) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	info, err := st.MessageByUID(req.FID, req.UID)
	if errors.Is(err, objectstore.ErrNotFound) {
		return PublicFolderResp{Exists: false}, http.StatusOK, nil
	}
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	if !req.HasExpected && st.ShouldRequireLock() {
		return PublicFolderResp{Exists: true, RequireLock: true}, http.StatusOK, nil
	}
	newCN, err := st.RestoreItemRevision(info.ID, req.RevisionID, req.ExpectedCN, req.HasExpected, req.Caller)
	var vce *objectstore.VersionConflictError
	if errors.As(err, &vce) {
		return PublicFolderResp{Exists: true, Conflict: true, CurrentCN: vce.CurrentCN, CurrentETag: objectstore.ETagFromCN(vce.CurrentCN)}, http.StatusOK, nil
	}
	if errors.Is(err, objectstore.ErrNotFound) {
		return PublicFolderResp{Exists: false}, http.StatusOK, nil
	}
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	return PublicFolderResp{Exists: true, ID: info.ID, UID: info.UID, ChangeNumber: newCN, ETag: objectstore.ETagFromCN(newCN)}, http.StatusOK, nil
}

func (h *Handler) pubMoveMsg(req PublicFolderReq) (PublicFolderResp, int, error) {
	return h.pubMoveOrCopyMsg(req, true)
}

func (h *Handler) pubCopyMsg(req PublicFolderReq) (PublicFolderResp, int, error) {
	return h.pubMoveOrCopyMsg(req, false)
}

func (h *Handler) pubMoveOrCopyMsg(req PublicFolderReq, remove bool) (PublicFolderResp, int, error) {
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	var info objectstore.MessageInfo
	if remove {
		info, err = st.MoveMessage(req.FID, req.UID, req.DestFID)
	} else {
		info, err = st.CopyMessage(req.FID, req.UID, req.DestFID)
	}
	if errors.Is(err, objectstore.ErrNotFound) {
		return PublicFolderResp{Exists: false}, http.StatusOK, nil
	}
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	return PublicFolderResp{Exists: true, UID: info.UID, ID: info.ID, MessageID: info.ID}, http.StatusOK, nil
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

func (h *Handler) pubModifyPermsRecursive(req PublicFolderReq) (PublicFolderResp, int, error) {
	if req.Change == nil {
		return PublicFolderResp{}, http.StatusBadRequest, errors.New("missing permission change")
	}
	st, ok, err := h.openPubStore(req)
	if err != nil || !ok {
		return PublicFolderResp{}, http.StatusNotFound, errors.New("public store not found")
	}
	defer h.closeLogged(st, "podbridge.pub.close", req.Caller)
	folders, err := st.ListFolders()
	if err != nil {
		return PublicFolderResp{}, http.StatusInternalServerError, err
	}
	caller := strings.ToLower(strings.TrimSpace(req.Caller))
	for _, subFID := range collectDescendantFIDs(folders, req.FID) {
		if caller != "" {
			rights, rErr := st.ResolvePermission(subFID, caller)
			if rErr != nil || rights&mapi.FrightsOwner == 0 {
				continue
			}
		}
		if mErr := st.ModifyPermissions(subFID, false, []objectstore.PermissionChange{*req.Change}); mErr != nil {
			return PublicFolderResp{}, http.StatusBadRequest, mErr
		}
	}
	return PublicFolderResp{Exists: true}, http.StatusOK, nil
}

func collectDescendantFIDs(folders []objectstore.FolderInfo, root int64) []int64 {
	children := make(map[int64][]int64)
	for _, f := range folders {
		if f.ParentID != nil {
			children[*f.ParentID] = append(children[*f.ParentID], f.ID)
		}
	}
	var out []int64
	queue := append([]int64(nil), children[root]...)
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		out = append(out, id)
		queue = append(queue, children[id]...)
	}
	return out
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
