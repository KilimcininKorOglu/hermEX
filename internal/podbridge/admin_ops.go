package podbridge

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"hermex/internal/atomicfile"
	"hermex/internal/contactio"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mbox"
	"hermex/internal/objectstore"
	"hermex/internal/oxmsg"
	"hermex/internal/pst"
	"hermex/internal/ruleconv"
)

func (h *Handler) handleAdminStore(w http.ResponseWriter, r *http.Request) {
	var req AdminStoreReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	clean, ok := h.validStorePath(req.Maildir)
	if !ok {
		http.Error(w, "invalid maildir path", http.StatusForbidden)
		return
	}
	fn, found := h.storeOp[req.Op]
	if !found {
		http.Error(w, "unknown admin store op", http.StatusBadRequest)
		return
	}
	st, err := openAdminTargetStore(req.Op, clean)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		if isReadOnlyStoreOp(req.Op) {
			writeJSONResp(w, AdminStoreResp{})
			return
		}
		http.Error(w, objectstore.ErrNotProvisioned.Error(), http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer h.closeLogged(st, "podbridge.admin_store.close", clean)
	resp, err := fn(st, req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResp(w, resp)
}

func openAdminTargetStore(op, maildir string) (*objectstore.Store, error) {
	if isExistingOnlyStoreOp(op) {
		return objectstore.OpenExisting(maildir)
	}
	if isReadOnlyStoreOp(op) {
		return objectstore.OpenExisting(maildir)
	}
	return objectstore.Open(maildir)
}

func isExistingOnlyStoreOp(op string) bool {
	switch op {
	case "resync_device", "delete_device", "wipe_device", "cancel_device_wipe", "export_held", "clear_openpgp", "convert_rules_to_sieve", "convert_sieve_to_rules",
		"create_search_folder", "update_search_folder", "delete_search_folder",
		"create_quick_step", "update_quick_step", "delete_quick_step", "set_category_list":
		return true
	}
	return false
}

func isReadOnlyStoreOp(op string) bool {
	switch op {
	case "get_oof", "list_devices", "get_quota", "get_delegates", "get_delegate_access",
		"get_delegate_settings", "get_user_photo",
		"get_send_as", "get_send_on_behalf", "get_sent_copy", "get_meeting",
		"get_store_owners", "get_sync_policy", "list_folders", "list_folder_perms",
		"list_held", "get_openpgp", "resolve_perm", "storage_analytics",
		"list_search_folders", "list_quick_steps", "get_category_list":
		return true
	}
	return false
}

func (h *Handler) buildStoreDispatch() map[string]func(*objectstore.Store, AdminStoreReq) (AdminStoreResp, error) {
	return map[string]func(*objectstore.Store, AdminStoreReq) (AdminStoreResp, error){
		"get_oof":                storeGetOOF,
		"set_oof":                storeSetOOF,
		"list_devices":           h.storeListDevices,
		"resync_device":          h.storeResyncDevice,
		"delete_device":          h.storeDeleteDevice,
		"wipe_device":            h.storeWipeDevice,
		"cancel_device_wipe":     h.storeCancelDeviceWipe,
		"get_quota":              storeGetQuota,
		"set_quota":              storeSetQuota,
		"get_delegates":          storeGetDelegates,
		"set_delegates":          storeSetDelegates,
		"get_delegate_access":    storeGetDelegateAccess,
		"set_delegate_access":    storeSetDelegateAccess,
		"get_delegate_settings":  storeGetDelegateSettings,
		"set_delegate_settings":  storeSetDelegateSettings,
		"get_user_photo":         storeGetUserPhoto,
		"set_user_photo":         storeSetUserPhoto,
		"get_send_as":            storeGetSendAs,
		"set_send_as":            storeSetSendAs,
		"get_send_on_behalf":     storeGetSendOnBehalf,
		"set_send_on_behalf":     storeSetSendOnBehalf,
		"get_sent_copy":          storeGetSentCopy,
		"set_sent_copy":          storeSetSentCopy,
		"get_meeting":            storeGetMeeting,
		"set_meeting":            storeSetMeeting,
		"get_store_owners":       storeGetStoreOwners,
		"set_store_owners":       storeSetStoreOwners,
		"get_sync_policy":        storeGetSyncPolicy,
		"set_sync_policy":        storeSetSyncPolicy,
		"list_folders":           storeListFolders,
		"list_folder_perms":      storeListFolderPerms,
		"set_folder_perm":        storeSetFolderPerm,
		"remove_folder_perm":     storeRemoveFolderPerm,
		"list_held":              storeListHeld,
		"export_held":            storeExportHeld,
		"get_openpgp":            storeGetOpenPGP,
		"clear_openpgp":          storeClearOpenPGP,
		"resolve_perm":           storeResolvePerm,
		"convert_rules_to_sieve": storeConvertRulesToSieve,
		"convert_sieve_to_rules": storeConvertSieveToRules,
		"storage_analytics":      storeStorageAnalytics,
		"import_restore_bundle":  storeImportRestoreBundle,
		"list_search_folders":    storeListSearchFolders,
		"create_search_folder":   storeCreateSearchFolder,
		"update_search_folder":   storeUpdateSearchFolder,
		"delete_search_folder":   storeDeleteSearchFolder,
		"list_quick_steps":       storeListQuickSteps,
		"create_quick_step":      storeCreateQuickStep,
		"update_quick_step":      storeUpdateQuickStep,
		"delete_quick_step":      storeDeleteQuickStep,
		"get_category_list":      storeGetCategoryList,
		"set_category_list":      storeSetCategoryList,
	}
}

func storeErrResp(err error) (AdminStoreResp, error) {
	switch {
	case errors.Is(err, objectstore.ErrNotFound):
		return AdminStoreResp{ConvErrCode: "not_found", ConvErrMsg: err.Error()}, nil
	case errors.Is(err, objectstore.ErrFolderExists):
		return AdminStoreResp{ConvErrCode: "conflict", ConvErrMsg: err.Error()}, nil
	case errors.Is(err, objectstore.ErrNotSearchFolder):
		return AdminStoreResp{ConvErrCode: "not_search_folder", ConvErrMsg: err.Error()}, nil
	case errors.Is(err, objectstore.ErrInvalidInput):
		return AdminStoreResp{ConvErrCode: "invalid_input", ConvErrMsg: err.Error()}, nil
	case errors.Is(err, objectstore.ErrNotProvisioned):
		return AdminStoreResp{ConvErrCode: "not_provisioned", ConvErrMsg: err.Error()}, nil
	default:
		return AdminStoreResp{}, err
	}
}

func storeListSearchFolders(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.Op == "" {
		return AdminStoreResp{}, errors.New("missing op")
	}
	items, err := st.ListSearchFoldersReadOnly()
	if err != nil {
		return AdminStoreResp{}, err
	}
	return AdminStoreResp{SearchFolders: items}, nil
}

func storeCreateSearchFolder(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.SearchFolder == nil {
		return storeErrResp(objectstore.ErrInvalidInput)
	}
	out, err := st.CreateSearchFolderSimple(*req.SearchFolder)
	if err != nil {
		return storeErrResp(err)
	}
	return AdminStoreResp{SearchFolderOut: &out}, nil
}

func storeUpdateSearchFolder(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.SearchFolder == nil || req.SearchFolderID <= 0 {
		return storeErrResp(objectstore.ErrInvalidInput)
	}
	out, err := st.UpdateSearchFolderSimple(req.SearchFolderID, *req.SearchFolder)
	if err != nil {
		return storeErrResp(err)
	}
	return AdminStoreResp{SearchFolderOut: &out}, nil
}

func storeDeleteSearchFolder(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.SearchFolderID <= 0 {
		return storeErrResp(objectstore.ErrInvalidInput)
	}
	if err := st.DeleteSearchFolderByID(req.SearchFolderID); err != nil {
		return storeErrResp(err)
	}
	return AdminStoreResp{}, nil
}

func storeListQuickSteps(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.Op == "" {
		return AdminStoreResp{}, errors.New("missing op")
	}
	items, err := st.ListQuickStepsReadOnly()
	if err != nil {
		return AdminStoreResp{}, err
	}
	return AdminStoreResp{QuickSteps: items}, nil
}

func storeCreateQuickStep(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.QuickStep == nil {
		return storeErrResp(objectstore.ErrInvalidInput)
	}
	out, err := st.CreateQuickStep(*req.QuickStep, st.ResolveFolderSlug)
	if err != nil {
		return storeErrResp(err)
	}
	return AdminStoreResp{QuickStepOut: &out}, nil
}

func storeUpdateQuickStep(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.QuickStep == nil || req.QuickStepID <= 0 {
		return storeErrResp(objectstore.ErrInvalidInput)
	}
	out, err := st.UpdateQuickStep(req.QuickStepID, *req.QuickStep, st.ResolveFolderSlug)
	if err != nil {
		return storeErrResp(err)
	}
	return AdminStoreResp{QuickStepOut: &out}, nil
}

func storeDeleteQuickStep(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.QuickStepID <= 0 {
		return storeErrResp(objectstore.ErrInvalidInput)
	}
	if err := st.DeleteQuickStep(req.QuickStepID); err != nil {
		return storeErrResp(err)
	}
	return AdminStoreResp{}, nil
}

func storeGetCategoryList(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.Op == "" {
		return AdminStoreResp{}, errors.New("missing op")
	}
	l, found, err := st.GetCategoryList()
	if err != nil {
		return AdminStoreResp{}, err
	}
	return AdminStoreResp{CategoryList: &l, Found: found}, nil
}

func storeSetCategoryList(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.CategoryList == nil {
		return storeErrResp(objectstore.ErrInvalidInput)
	}
	norm, err := objectstore.ValidateAndNormalizeCategoryList(*req.CategoryList)
	if err != nil {
		return storeErrResp(err)
	}
	if err := st.SetCategoryList(norm); err != nil {
		return storeErrResp(err)
	}
	return AdminStoreResp{CategoryList: &norm}, nil
}

func storeGetOOF(st *objectstore.Store, _ AdminStoreReq) (AdminStoreResp, error) {
	v, err := st.GetOOFSettings()
	return AdminStoreResp{OOF: &v}, err
}

func storeResolvePerm(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	rights, err := st.ResolvePermission(req.FolderID, req.Username)
	if err != nil {
		return AdminStoreResp{}, err
	}
	resp := AdminStoreResp{Rights: rights}
	if syncMax, sErr := st.FolderObjectsSyncMax(req.FolderID); sErr == nil {
		resp.SyncMax = syncMax
	}
	return resp, nil
}

func storeSetOOF(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.OOF == nil {
		return AdminStoreResp{}, errors.New("missing oof settings")
	}
	return AdminStoreResp{}, st.SetOOFSettings(*req.OOF)
}

func (h *Handler) storeListDevices(st *objectstore.Store, _ AdminStoreReq) (AdminStoreResp, error) {
	if h.cfg.Devices == nil {
		return AdminStoreResp{}, errors.New("device store handler unavailable")
	}
	devs, err := h.cfg.Devices.List(st)
	return AdminStoreResp{Devices: devs}, err
}

func (h *Handler) storeResyncDevice(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if h.cfg.Devices == nil {
		return AdminStoreResp{}, errors.New("device store handler unavailable")
	}
	return AdminStoreResp{}, h.cfg.Devices.Resync(st, req.DeviceID)
}

func (h *Handler) storeDeleteDevice(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if h.cfg.Devices == nil {
		return AdminStoreResp{}, errors.New("device store handler unavailable")
	}
	return AdminStoreResp{}, h.cfg.Devices.Delete(st, req.DeviceID)
}

func (h *Handler) storeWipeDevice(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if h.cfg.Devices == nil {
		return AdminStoreResp{}, errors.New("device store handler unavailable")
	}
	return AdminStoreResp{}, h.cfg.Devices.RequestWipe(st, req.DeviceID, req.AccountOnly)
}

func (h *Handler) storeCancelDeviceWipe(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if h.cfg.Devices == nil {
		return AdminStoreResp{}, errors.New("device store handler unavailable")
	}
	return AdminStoreResp{}, h.cfg.Devices.CancelWipe(st, req.DeviceID)
}

func storeGetQuota(st *objectstore.Store, _ AdminStoreReq) (AdminStoreResp, error) {
	q, err := st.GetQuota()
	if err != nil {
		return AdminStoreResp{}, err
	}
	used, err := st.MailboxSize()
	return AdminStoreResp{Quota: &q, UsedBytes: used}, err
}

func storeStorageAnalytics(st *objectstore.Store, _ AdminStoreReq) (AdminStoreResp, error) {
	stats, err := st.StorageAnalytics()
	if err != nil {
		return AdminStoreResp{}, err
	}
	return AdminStoreResp{StorageAnalytics: &stats}, nil
}

func storeSetQuota(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.Quota == nil {
		return AdminStoreResp{}, errors.New("missing quota limits")
	}
	return AdminStoreResp{}, st.SetQuota(*req.Quota)
}

func storeGetDelegates(st *objectstore.Store, _ AdminStoreReq) (AdminStoreResp, error) {
	list, err := st.GetDelegates()
	return AdminStoreResp{List: list}, err
}

func storeSetDelegates(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	return AdminStoreResp{}, st.SetDelegates(req.List)
}

func storeGetDelegateAccess(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	out := make(map[string]objectstore.DelegateAccess, len(req.List))
	for _, g := range req.List {
		byFolder, err := st.DelegateFolderRights(g)
		if err != nil {
			return AdminStoreResp{}, err
		}
		out[g] = objectstore.DelegateAccessOf(byFolder)
	}
	return AdminStoreResp{DelegateAccess: out}, nil
}

func storeSetDelegateAccess(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	return AdminStoreResp{}, st.SetDelegateFolderRights(req.Grantee, req.DelegateAcc.Rights())
}

func storeGetDelegateSettings(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.Op == "" {
		return AdminStoreResp{}, errors.New("missing op")
	}
	ds, err := st.GetDelegateSettings()
	return AdminStoreResp{DelegateSettings: &ds}, err
}

func storeSetDelegateSettings(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.DelegateSettings == nil {
		return AdminStoreResp{}, errors.New("missing delegate settings")
	}
	return AdminStoreResp{}, st.SetDelegateSettings(*req.DelegateSettings)
}

func storeGetUserPhoto(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.Op == "" {
		return AdminStoreResp{}, errors.New("missing op")
	}
	p, err := st.UserPhoto()
	if errors.Is(err, objectstore.ErrNotFound) {
		return AdminStoreResp{}, nil
	}
	if err != nil {
		return AdminStoreResp{}, err
	}
	return AdminStoreResp{RawB64: base64.StdEncoding.EncodeToString(p)}, nil
}

func storeSetUserPhoto(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	var photo []byte
	if req.RawB64 != "" {
		dec, err := base64.StdEncoding.DecodeString(req.RawB64)
		if err != nil {
			return AdminStoreResp{}, err
		}
		photo = dec
	}
	return AdminStoreResp{}, st.SetUserPhoto(photo)
}

func storeGetSendAs(st *objectstore.Store, _ AdminStoreReq) (AdminStoreResp, error) {
	list, err := st.GetSendAs()
	return AdminStoreResp{List: list}, err
}

func storeSetSendAs(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	return AdminStoreResp{}, st.SetSendAs(req.List)
}

func storeGetSendOnBehalf(st *objectstore.Store, _ AdminStoreReq) (AdminStoreResp, error) {
	list, err := st.GetSendOnBehalf()
	return AdminStoreResp{List: list}, err
}

func storeSetSendOnBehalf(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	return AdminStoreResp{}, st.SetSendOnBehalf(req.List)
}

func storeGetSentCopy(st *objectstore.Store, _ AdminStoreReq) (AdminStoreResp, error) {
	v, err := st.GetSentCopyConfig()
	return AdminStoreResp{SentCopy: &v}, err
}

func storeSetSentCopy(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.SentCopy == nil {
		return AdminStoreResp{}, errors.New("missing sent-copy config")
	}
	return AdminStoreResp{}, st.SetSentCopyConfig(*req.SentCopy)
}

func storeGetMeeting(st *objectstore.Store, _ AdminStoreReq) (AdminStoreResp, error) {
	v, err := st.GetMeetingConfig()
	return AdminStoreResp{Meeting: &v}, err
}

func storeSetMeeting(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.Meeting == nil {
		return AdminStoreResp{}, errors.New("missing meeting config")
	}
	return AdminStoreResp{}, st.SetMeetingConfig(*req.Meeting)
}

func storeGetStoreOwners(st *objectstore.Store, _ AdminStoreReq) (AdminStoreResp, error) {
	list, err := st.GetStoreOwners()
	return AdminStoreResp{List: list}, err
}

func storeSetStoreOwners(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	return AdminStoreResp{}, st.SetStoreOwners(req.List)
}

func storeGetSyncPolicy(st *objectstore.Store, _ AdminStoreReq) (AdminStoreResp, error) {
	p, err := st.GetSyncPolicy()
	return AdminStoreResp{SyncPolicy: &p}, err
}

func storeSetSyncPolicy(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.SyncPolicy == nil {
		return AdminStoreResp{}, errors.New("missing sync policy")
	}
	return AdminStoreResp{}, st.SetSyncPolicy(*req.SyncPolicy)
}

func storeListFolders(st *objectstore.Store, _ AdminStoreReq) (AdminStoreResp, error) {
	list, err := st.ListFolders()
	return AdminStoreResp{Folders: list}, err
}

func storeListFolderPerms(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	list, err := st.ListPermissions(req.FolderID)
	return AdminStoreResp{Perms: list}, err
}

func storeSetFolderPerm(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	return AdminStoreResp{}, st.ModifyPermissions(req.FolderID, false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: req.Username, Rights: req.Rights},
	})
}

func storeRemoveFolderPerm(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	return AdminStoreResp{}, st.ModifyPermissions(req.FolderID, false, []objectstore.PermissionChange{
		{Op: objectstore.PermRemove, MemberID: req.MemberID},
	})
}

func storeListHeld(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	items, err := st.ListHeldItems(req.Limit)
	return AdminStoreResp{HeldItems: items}, err
}

func storeExportHeld(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	raw, err := st.ExportHeldItem(req.MessageID)
	return AdminStoreResp{RawB64: base64.StdEncoding.EncodeToString(raw)}, err
}

func storeGetOpenPGP(st *objectstore.Store, _ AdminStoreReq) (AdminStoreResp, error) {
	id, found, err := st.GetOpenPGPIdentity()
	if err != nil {
		return AdminStoreResp{}, err
	}
	if !found {
		return AdminStoreResp{Found: false}, nil
	}
	return AdminStoreResp{OpenPGP: &id, Found: true}, nil
}

func storeClearOpenPGP(st *objectstore.Store, _ AdminStoreReq) (AdminStoreResp, error) {
	return AdminStoreResp{}, st.ClearOpenPGPIdentity()
}

func storeConvertRulesToSieve(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.RulesToSieveReq == nil {
		return AdminStoreResp{}, errors.New("missing rules_to_sieve_req")
	}
	res, err := ruleconv.ConvertMailboxRulesToSieve(st, *req.RulesToSieveReq)
	resp := AdminStoreResp{RulesToSieveResp: &res}
	if err != nil {
		if code := ruleconv.ClassifyConvError(err); code != "" {
			resp.ConvErrCode = code
			resp.ConvErrMsg = err.Error()
			return resp, nil
		}
		return AdminStoreResp{}, err
	}
	return resp, nil
}

func storeConvertSieveToRules(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.SieveToRulesReq == nil {
		return AdminStoreResp{}, errors.New("missing sieve_to_rules_req")
	}
	res, err := ruleconv.ConvertMailboxSieveToRules(st, *req.SieveToRulesReq)
	resp := AdminStoreResp{SieveToRulesResp: &res}
	if err != nil {
		if code := ruleconv.ClassifyConvError(err); code != "" {
			resp.ConvErrCode = code
			resp.ConvErrMsg = err.Error()
			return resp, nil
		}
		return AdminStoreResp{}, err
	}
	return resp, nil
}

func storeImportRestoreBundle(st *objectstore.Store, req AdminStoreReq) (AdminStoreResp, error) {
	if req.RestoreBundle == nil {
		return AdminStoreResp{}, errors.New("missing restore_bundle")
	}
	var opts objectstore.ItemRestoreOptions
	if req.RestoreOpts != nil {
		opts = *req.RestoreOpts
	}
	out, err := st.ImportRestoreBundle(*req.RestoreBundle, opts)
	if err != nil {
		return AdminStoreResp{}, err
	}
	return AdminStoreResp{RestoreOutcome: &out}, nil
}

func (h *Handler) handleAdminQuarantine(w http.ResponseWriter, r *http.Request) {
	var req AdminQuarantineReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	clean, ok := h.validStorePath(req.Maildir)
	if !ok {
		http.Error(w, "invalid maildir path", http.StatusForbidden)
		return
	}
	st, err := objectstore.OpenExisting(clean)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		writeJSONResp(w, AdminQuarantineResp{})
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer h.closeLogged(st, "podbridge.quarantine.close", clean)
	if req.Op == "raw" {
		serveAdminQuarantineRaw(w, st, req)
		return
	}
	if err := h.mutateAdminQuarantine(st, req); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDJunk))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResp(w, AdminQuarantineResp{Items: mapQuarantineItems(msgs)})
}

func serveAdminQuarantineRaw(w http.ResponseWriter, st *objectstore.Store, req AdminQuarantineReq) {
	fid := req.FolderID
	if fid == 0 {
		fid = int64(mapi.PrivateFIDJunk)
	}
	raw, err := st.GetMessageRaw(fid, req.UID)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, objectstore.ErrNotFound) {
			status = http.StatusNotFound
		}
		http.Error(w, err.Error(), status)
		return
	}
	writeJSONResp(w, AdminQuarantineResp{RawB64: base64.StdEncoding.EncodeToString(raw)})
}

func (h *Handler) mutateAdminQuarantine(st *objectstore.Store, req AdminQuarantineReq) error {
	switch req.Op {
	case "list":
		return nil
	case "release":
		_, err := st.MoveMessage(int64(mapi.PrivateFIDJunk), req.UID, int64(mapi.PrivateFIDInbox))
		return err
	case "delete":
		return st.HoldSafeDeleteUID(int64(mapi.PrivateFIDJunk), req.UID)
	default:
		return errors.New("unknown quarantine op")
	}
}

func mapQuarantineItems(msgs []objectstore.MessageInfo) []QuarantineItem {
	items := make([]QuarantineItem, 0, len(msgs))
	for _, m := range msgs {
		items = append(items, QuarantineItem{
			UID: m.UID, InternalDate: m.InternalDate, Sender: m.Sender, Subject: m.Subject, Size: m.Size,
		})
	}
	return items
}

func (h *Handler) handleAdminExport(w http.ResponseWriter, r *http.Request) {
	var req ExportParams
	if !decodeJSONReq(w, r, &req) {
		return
	}
	clean, ok := h.validStorePath(req.Maildir)
	if !ok {
		http.Error(w, "invalid maildir path", http.StatusForbidden)
		return
	}
	st, err := objectstore.OpenExisting(clean)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		http.Error(w, objectstore.ErrNotProvisioned.Error(), http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer h.closeLogged(st, "podbridge.export.close", clean)
	h.writeAdminExportPayload(w, st, req)
}

func (h *Handler) writeAdminExportPayload(w http.ResponseWriter, st *objectstore.Store, req ExportParams) {
	switch req.Format {
	case "pst":
		w.Header().Set("Content-Type", "application/vnd.ms-outlook")
		if _, err := pst.ExportMailbox(st, w); err != nil {
			h.closeLogged(st, "podbridge.export_pst.fail", err.Error())
		}
	case "msg":
		h.writeAdminExportMSG(w, st, req)
	case contactio.FormatVCF, contactio.FormatCSV:
		h.writeAdminExportContacts(w, st, req)
	default:
		w.Header().Set("Content-Type", "application/mbox; charset=utf-8")
		if err := exportFilteredMBOX(st, req.Folder, w); err != nil {
			h.closeLogged(st, "podbridge.export_mbox.fail", err.Error())
		}
	}
}

func (h *Handler) writeAdminExportMSG(w http.ResponseWriter, st *objectstore.Store, req ExportParams) {
	fid, err := resolveExportFolderID(st, req.Folder)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	raw, err := oxmsg.ExportStoreMessage(st, fid, req.UID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/vnd.ms-outlook")
	if _, wErr := w.Write(raw); wErr != nil {
		h.closeLogged(st, "podbridge.export_msg.fail", wErr.Error())
	}
}

func (h *Handler) writeAdminExportContacts(w http.ResponseWriter, st *objectstore.Store, req ExportParams) {
	res, cErr := contactio.Export(st, req.Format, req.Version)
	if cErr != nil {
		http.Error(w, cErr.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", res.ContentType)
	if _, wErr := w.Write(res.Data); wErr != nil {
		h.closeLogged(st, "podbridge.export_contacts.fail", wErr.Error())
	}
}

func resolveExportFolderID(st *objectstore.Store, folder string) (int64, error) {
	trimmed := strings.TrimSpace(folder)
	if trimmed == "" {
		return int64(mapi.PrivateFIDInbox), nil
	}
	folders, err := st.ListFolders()
	if err != nil {
		return 0, err
	}
	for _, f := range folders {
		if strings.EqualFold(f.DisplayName, trimmed) {
			return f.ID, nil
		}
	}
	return 0, fmt.Errorf("folder %q not found", trimmed)
}

func exportFilteredMBOX(st *objectstore.Store, folder string, w io.Writer) error {
	trimmed := strings.TrimSpace(folder)
	if trimmed == "" {
		_, err := mbox.ExportMailbox(st, w)
		return err
	}
	folders, err := st.ListFolders()
	if err != nil {
		return err
	}
	for _, f := range folders {
		if strings.EqualFold(f.DisplayName, trimmed) {
			_, err := mbox.ExportFolder(st, f.ID, w)
			return err
		}
	}
	return fmt.Errorf("folder %q not found", trimmed)
}

func (h *Handler) handleAdminImport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clean, ok := h.validStorePath(q.Get("maildir"))
	if !ok {
		http.Error(w, "invalid maildir path", http.StatusForbidden)
		return
	}
	st, err := objectstore.Open(clean)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer h.closeLogged(st, "podbridge.import.close", clean)
	dryRun := q.Get("dry_run") == "1"
	skipDedup := q.Get("skip_dedup") == "1"
	format := q.Get("format")
	switch format {
	case contactio.FormatVCF, contactio.FormatCSV:
		h.handleAdminContactsImport(w, r, st, format, dryRun)
	case "pst":
		h.handleAdminPSTImport(w, r, st, dryRun, skipDedup)
	case "msg":
		h.handleAdminMSGImport(w, r, st, dryRun, skipDedup)
	default:
		h.handleAdminMBOXImport(w, r, st, dryRun, skipDedup)
	}
}

func (h *Handler) handleAdminPSTImport(w http.ResponseWriter, r *http.Request, st *objectstore.Store, dryRun, skipDedup bool) {
	stats, pErr := h.importPSTFromBody(st, r.Body, dryRun, skipDedup)
	if pErr != nil {
		http.Error(w, pErr.Error(), http.StatusBadRequest)
		return
	}
	writeJSONResp(w, stats)
}

func (h *Handler) handleAdminMBOXImport(w http.ResponseWriter, r *http.Request, st *objectstore.Store, dryRun, skipDedup bool) {
	stats, mErr := mbox.Import(st, 0, r.Body, mbox.ImportOptions{DryRun: dryRun, SkipDedup: skipDedup})
	if mErr != nil {
		http.Error(w, mErr.Error(), http.StatusBadRequest)
		return
	}
	writeJSONResp(w, ArchiveImportStats{
		Folders: int(stats.Folders), Total: int(stats.Total), Copied: int(stats.Copied),
		Skipped: int(stats.Skipped), Failed: int(stats.Failed),
	})
}

func (h *Handler) handleAdminMSGImport(w http.ResponseWriter, r *http.Request, st *objectstore.Store, dryRun, skipDedup bool) {
	raw, rErr := io.ReadAll(io.LimitReader(r.Body, (32<<20)+1))
	if rErr != nil {
		http.Error(w, rErr.Error(), http.StatusBadRequest)
		return
	}
	if len(raw) > 32<<20 {
		http.Error(w, "msg upload exceeds 32 MiB limit", http.StatusRequestEntityTooLarge)
		return
	}
	var defFID int64
	if rawFID := strings.TrimSpace(r.URL.Query().Get("default_folder")); rawFID != "" {
		parsed, pErr := strconv.ParseInt(rawFID, 10, 64)
		if pErr == nil && parsed > 0 {
			defFID = parsed
		}
	}
	stats, mErr := oxmsg.ImportStoreMessage(st, defFID, raw, oxmsg.ImportOptions{DryRun: dryRun, SkipDedup: skipDedup})
	if mErr != nil {
		http.Error(w, mErr.Error(), http.StatusBadRequest)
		return
	}
	writeJSONResp(w, ArchiveImportStats{
		Folders: 1, Total: int(stats.Total), Copied: int(stats.Copied),
		Skipped: int(stats.Skipped), Failed: int(stats.Failed),
	})
}

func (h *Handler) handleAdminContactsImport(w http.ResponseWriter, r *http.Request, st *objectstore.Store, format string, dryRun bool) {
	q := r.URL.Query()
	raw, rErr := io.ReadAll(io.LimitReader(r.Body, (32<<20)+1))
	if rErr != nil {
		http.Error(w, rErr.Error(), http.StatusBadRequest)
		return
	}
	if len(raw) > 32<<20 {
		http.Error(w, "contacts upload exceeds 32 MiB limit", http.StatusRequestEntityTooLarge)
		return
	}
	sum, cErr := contactio.Import(st, raw, contactio.ImportOptions{
		Format:          format,
		Filename:        q.Get("filename"),
		DuplicatePolicy: q.Get("duplicate_policy"),
		DryRun:          dryRun,
	})
	if cErr != nil {
		http.Error(w, cErr.Error(), http.StatusBadRequest)
		return
	}
	writeJSONResp(w, sum)
}

func writeTempPSTArchive(body io.Reader) (string, int64, error) {
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", 0, err
	}
	tmpPath := filepath.Join(os.TempDir(), "hermex-pod-pst-"+hex.EncodeToString(rnd[:])+".pst")
	var size int64
	if err := atomicfile.WriteFunc(tmpPath, 0o600, func(w io.Writer) error {
		n, cErr := io.Copy(w, body)
		size = n
		return cErr
	}); err != nil {
		return "", 0, err
	}
	return tmpPath, size, nil
}

func (h *Handler) importPSTFromBody(st *objectstore.Store, body io.Reader, dryRun, skipDedup bool) (ArchiveImportStats, error) {
	tmpPath, n, err := writeTempPSTArchive(body)
	if err != nil {
		return ArchiveImportStats{}, err
	}
	defer func() {
		if rErr := os.Remove(tmpPath); rErr != nil && !errors.Is(rErr, os.ErrNotExist) && h.cfg.Logger != nil {
			h.cfg.Logger.Emit(logging.Event{
				Level: logging.LevelWarn, Subsystem: logging.System, Name: "podbridge.pst_tmp_rm.fail", Err: rErr.Error(),
			})
		}
	}()
	// #nosec G304 -- tmpPath is freshly generated with CSPRNG bytes inside os.TempDir()
	f, err := os.Open(tmpPath)
	if err != nil {
		return ArchiveImportStats{}, err
	}
	stats, iErr := pst.ImportMailbox(st, f, n, pst.ImportOptions{DryRun: dryRun, SkipDedup: skipDedup})
	if cErr := f.Close(); cErr != nil && iErr == nil {
		return ArchiveImportStats{}, cErr
	}
	if iErr != nil {
		return ArchiveImportStats{}, iErr
	}
	return ArchiveImportStats{
		Total:  stats.Copied + stats.Skipped + stats.Failed,
		Copied: stats.Copied, Skipped: stats.Skipped, Failed: stats.Failed, LastError: stats.LastError,
	}, nil
}
