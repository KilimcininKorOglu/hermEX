package podbridge

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

const (
	bayesSampleCap  = 500
	bayesSampleMin  = 50
	defaultPruneAge = 30
)

func (h *Handler) handleAdminOps(w http.ResponseWriter, r *http.Request) {
	var req AdminOpsReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	ops := map[string]func(AdminOpsReq) (AdminOpsResp, int, error){
		"provision_all":      h.opProvisionAll,
		"check":              h.opCheck,
		"sweep":              h.opSweep,
		"prune_eml":          h.opPruneEML,
		"backfill":           h.opBackfill,
		"backfill_search":    h.opBackfillSearch,
		"move_mail":          h.opMoveMail,
		"moderation_deliver": h.opModerationDeliver,
		"sqlite_maintenance": h.opSQLiteMaintenance,
	}
	fn, ok := ops[req.Op]
	if !ok {
		http.Error(w, "unknown admin op", http.StatusBadRequest)
		return
	}
	resp, status, err := fn(req)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	writeJSONResp(w, resp)
}

type accountMaildirLister interface {
	MaildirsByHomeserver(nodeID int) ([]string, error)
}

type accountDomainHomeserverLookup interface {
	DomainHomeserver(domain string) (int, bool, error)
}

func (h *Handler) resolveTargetMaildirs(single string) ([]string, int, error) {
	if strings.TrimSpace(single) != "" {
		clean, ok := h.validStorePath(single)
		if !ok {
			return nil, http.StatusForbidden, errors.New("invalid maildir path")
		}
		return []string{clean}, http.StatusOK, nil
	}
	if h.cfg.Dir != nil {
		dirs, err := h.cfg.Dir.MaildirsByHomeserver(h.cfg.NodeID)
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		return dirs, http.StatusOK, nil
	}
	if lister, ok := h.cfg.Accounts.(accountMaildirLister); ok {
		dirs, err := lister.MaildirsByHomeserver(h.cfg.NodeID)
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		return dirs, http.StatusOK, nil
	}
	return nil, http.StatusServiceUnavailable, errors.New("directory unavailable")
}

func (h *Handler) opProvisionAll(_ AdminOpsReq) (AdminOpsResp, int, error) {
	dirs, status, err := h.resolveTargetMaildirs("")
	if err != nil {
		return AdminOpsResp{}, status, err
	}
	var resp AdminOpsResp
	for _, md := range dirs {
		resp.Checked++
		if _, statErr := os.Stat(filepath.Join(md, "objects.sqlite3")); statErr == nil {
			resp.Skipped++
			continue
		}
		st, openErr := objectstore.Open(md)
		if openErr != nil {
			resp.ErrorMessages = append(resp.ErrorMessages, fmt.Sprintf("%s: %v", md, openErr))
			continue
		}
		h.closeLogged(st, "podbridge.provision_all.close", md)
		objectstore.FixStoreOwnership(md)
		resp.Provisioned++
	}
	return resp, http.StatusOK, nil
}

func (h *Handler) opCheck(req AdminOpsReq) (AdminOpsResp, int, error) {
	dirs, status, err := h.resolveTargetMaildirs(req.Maildir)
	if err != nil {
		return AdminOpsResp{}, status, err
	}
	var resp AdminOpsResp
	for _, md := range dirs {
		resp.Checked++
		res := checkOneMailbox(md, req.Repair)
		if res.Error != "" {
			resp.ErrorMessages = append(resp.ErrorMessages, res.Error)
		} else if len(res.Findings) == 0 {
			resp.Clean++
		} else {
			resp.Issues += len(res.Findings)
		}
		resp.Results = append(resp.Results, res)
	}
	return resp, http.StatusOK, nil
}

func checkOneMailbox(md string, repair bool) CheckMailboxResult {
	res := CheckMailboxResult{Maildir: md}
	findings, err := objectstore.CheckMailbox(md)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return res
	}
	if err != nil {
		res.Error = fmt.Sprintf("%s: %v", md, err)
		return res
	}
	for _, f := range findings {
		res.Findings = append(res.Findings, f.String())
	}
	if repair && len(findings) > 0 {
		repairMailboxDir(&res, md, findings)
	}
	return res
}

func repairMailboxDir(res *CheckMailboxResult, md string, findings []objectstore.Finding) {
	if _, rErr := objectstore.RecoverMailboxDatabases(md, collectCorruptDBs(findings)); rErr != nil {
		res.Error = fmt.Sprintf("%s recover: %v", md, rErr)
		return
	}
	st, err := objectstore.OpenExisting(md)
	if err != nil {
		res.Error = fmt.Sprintf("%s open repair: %v", md, err)
		return
	}
	rep, rErr := st.RepairMailbox()
	if cErr := st.Close(); cErr != nil && rErr == nil {
		rErr = cErr
	}
	if rErr != nil {
		res.Error = fmt.Sprintf("%s repair: %v", md, rErr)
		return
	}
	res.Repaired = true
	res.Summary = fmt.Sprintf("folders=%d content_removed=%d", rep.Folders, rep.ContentRemoved)
}

func collectCorruptDBs(findings []objectstore.Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		if (f.Kind == objectstore.FindingCorruptDatabase || f.Kind == objectstore.FindingUnreadableDatabase) && f.File != "" && !seen[f.File] {
			seen[f.File] = true
			out = append(out, f.File)
		}
	}
	return out
}

func (h *Handler) opSweep(req AdminOpsReq) (AdminOpsResp, int, error) {
	clean, ok := h.validStorePath(req.Maildir)
	if !ok {
		return AdminOpsResp{}, http.StatusForbidden, errors.New("invalid maildir path")
	}
	st, err := objectstore.OpenExisting(clean)
	if err != nil {
		return AdminOpsResp{}, http.StatusNotFound, err
	}
	defer h.closeLogged(st, "podbridge.sweep.close", clean)
	removed, err := st.SweepOrphanContent()
	if err != nil {
		return AdminOpsResp{}, http.StatusConflict, err
	}
	return AdminOpsResp{Checked: 1, Removed: removed}, http.StatusOK, nil
}

func (h *Handler) opPruneEML(req AdminOpsReq) (AdminOpsResp, int, error) {
	dirs, status, err := h.resolveTargetMaildirs(req.Maildir)
	if err != nil {
		return AdminOpsResp{}, status, err
	}
	age := req.AgeDays
	if age <= 0 {
		age = defaultPruneAge
	}
	cutoff := time.Now().Add(-time.Duration(age) * 24 * time.Hour)
	var resp AdminOpsResp
	for _, md := range dirs {
		n, bytesReclaimed, pErr := pruneOneEML(md, cutoff)
		if pErr != nil {
			resp.ErrorMessages = append(resp.ErrorMessages, pErr.Error())
			continue
		}
		resp.Checked++
		resp.Removed += n
		resp.Reclaimed += bytesReclaimed
	}
	return resp, http.StatusOK, nil
}

func pruneOneEML(md string, cutoff time.Time) (int, int64, error) {
	st, err := objectstore.OpenExisting(md)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w", md, err)
	}
	n, reclaimed, pErr := st.PruneEMLCache(cutoff)
	if cErr := st.Close(); cErr != nil && pErr == nil {
		pErr = cErr
	}
	return n, reclaimed, pErr
}

func (h *Handler) opBackfill(req AdminOpsReq) (AdminOpsResp, int, error) {
	dirs, status, err := h.resolveTargetMaildirs(req.Maildir)
	if err != nil {
		return AdminOpsResp{}, status, err
	}
	var resp AdminOpsResp
	for _, md := range dirs {
		n, bErr := backfillOne(md)
		if bErr != nil {
			resp.ErrorMessages = append(resp.ErrorMessages, bErr.Error())
			continue
		}
		resp.Checked++
		resp.Updated += n
	}
	return resp, http.StatusOK, nil
}

func backfillOne(md string) (int, error) {
	st, err := objectstore.OpenExisting(md)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("%s: %w", md, err)
	}
	n, bErr := st.BackfillPreviews()
	if cErr := st.Close(); cErr != nil && bErr == nil {
		bErr = cErr
	}
	return n, bErr
}

func (h *Handler) opBackfillSearch(req AdminOpsReq) (AdminOpsResp, int, error) {
	dirs, status, err := h.resolveTargetMaildirs(req.Maildir)
	if err != nil {
		return AdminOpsResp{}, status, err
	}
	var resp AdminOpsResp
	for _, md := range dirs {
		n, bErr := backfillSearchOne(md, req.Rebuild)
		if bErr != nil {
			resp.ErrorMessages = append(resp.ErrorMessages, bErr.Error())
			continue
		}
		resp.Checked++
		resp.Updated += n
	}
	return resp, http.StatusOK, nil
}

func backfillSearchOne(md string, rebuild bool) (int, error) {
	st, err := objectstore.OpenExisting(md)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("%s: %w", md, err)
	}
	ctx := context.Background()
	var n int
	var bErr error
	if rebuild {
		n, bErr = st.RebuildSearchIndex(ctx)
	} else {
		n, bErr = st.BackfillSearchIndex(ctx)
	}
	if cErr := st.Close(); cErr != nil && bErr == nil {
		bErr = cErr
	}
	return n, bErr
}

func (h *Handler) opMoveMail(req AdminOpsReq) (AdminOpsResp, int, error) {
	clean, ok := h.validStorePath(req.Maildir)
	if !ok {
		return AdminOpsResp{}, http.StatusForbidden, errors.New("invalid maildir path")
	}
	st, err := objectstore.OpenExisting(clean)
	if err != nil {
		return AdminOpsResp{}, http.StatusNotFound, err
	}
	defer h.closeLogged(st, "podbridge.move_mail.close", clean)
	uids := req.UIDs
	if len(uids) == 0 && req.UID != 0 {
		uids = []uint32{req.UID}
	}
	var resp AdminOpsResp
	for _, uid := range uids {
		resp.Checked++
		if mErr := relocateOneMessage(st, req.SrcFolder, req.DstFolder, uid, req.CopyOnly); mErr != nil {
			resp.ErrorMessages = append(resp.ErrorMessages, fmt.Sprintf("uid %d: %v", uid, mErr))
			continue
		}
		resp.Moved++
	}
	return resp, http.StatusOK, nil
}

func relocateOneMessage(st *objectstore.Store, src, dst int64, uid uint32, copyOnly bool) error {
	if copyOnly {
		info, err := st.MessageByUID(src, uid)
		if err != nil {
			return err
		}
		raw, err := st.GetMessageRaw(src, uid)
		if err != nil {
			return err
		}
		_, err = st.AppendMessage(dst, raw, info.InternalDate, info.Flags)
		return err
	}
	_, err := st.MoveMessage(src, uid, dst)
	return err
}

func (h *Handler) opModerationDeliver(req AdminOpsReq) (AdminOpsResp, int, error) {
	if h.cfg.ModerationDeliver == nil {
		return AdminOpsResp{}, http.StatusNotImplemented, errors.New("moderation delivery unavailable")
	}
	raw, err := base64.StdEncoding.DecodeString(req.RawB64)
	if err != nil {
		return AdminOpsResp{}, http.StatusBadRequest, err
	}
	if err := h.cfg.ModerationDeliver(req.From, req.Email, raw); err != nil {
		return AdminOpsResp{}, http.StatusInternalServerError, err
	}
	return AdminOpsResp{Updated: 1}, http.StatusOK, nil
}

func (h *Handler) opSQLiteMaintenance(req AdminOpsReq) (AdminOpsResp, int, error) {
	dirs, status, err := h.resolveTargetMaildirs(req.Maildir)
	if err != nil {
		return AdminOpsResp{}, status, err
	}
	opts := objectstore.SQLiteMaintenanceOptions{
		CheckFTS:          true,
		CheckContent:      true,
		WALCheckpointMode: objectstore.WALCheckpointPassive,
	}
	if req.SQLiteMaint != nil {
		opts = objectstore.SQLiteMaintenanceOptions{
			CheckFTS:          req.SQLiteMaint.CheckFTS,
			CheckContent:      req.SQLiteMaint.CheckContent,
			WALCheckpointMode: req.SQLiteMaint.WALCheckpointMode,
			AutoRepair:        req.SQLiteMaint.AutoRepair,
			AutoRebuildFTS:    req.SQLiteMaint.AutoRebuildFTS,
			FTSOptimize:       req.SQLiteMaint.FTSOptimize,
		}
	}
	sum := RunSQLiteMaintenanceDirs(context.Background(), h.cfg.NodeID, dirs, opts)
	return AdminOpsResp{
		Checked:       sum.MailboxesChecked,
		Clean:         sum.MailboxesHealthy,
		Issues:        sum.MailboxesWithIssues,
		ErrorMessages: sum.Errors,
		SQLiteMaint:   &sum,
	}, http.StatusOK, nil
}

// RunSQLiteMaintenanceDirs executes MaintainMailbox across dirs and returns an aggregated summary.
func RunSQLiteMaintenanceDirs(ctx context.Context, nodeID int, dirs []string, opts objectstore.SQLiteMaintenanceOptions) SQLiteMaintSummary {
	sum := SQLiteMaintSummary{
		NodeID:   nodeID,
		Findings: []SQLiteMaintFinding{},
		Errors:   []string{},
	}
	for _, md := range dirs {
		rep, err := objectstore.MaintainMailbox(ctx, md, opts)
		if errors.Is(err, objectstore.ErrNotProvisioned) {
			continue
		}
		sum.MailboxesChecked++
		if err != nil {
			sum.Errors = append(sum.Errors, fmt.Sprintf("%s: %v", md, err))
			sum.MailboxesWithIssues++
			continue
		}
		accumulateSQLiteMaintReport(&sum, rep)
	}
	return sum
}

func accumulateSQLiteMaintReport(sum *SQLiteMaintSummary, rep objectstore.MailboxMaintenanceReport) {
	accumulateSQLiteMaintCounters(sum, rep)
	if len(rep.Findings) == 0 && rep.Error == "" {
		sum.MailboxesHealthy++
		return
	}
	sum.MailboxesWithIssues++
	for _, f := range rep.Findings {
		sum.Findings = append(sum.Findings, SQLiteMaintFinding{
			Maildir: rep.Maildir,
			Kind:    string(f.Kind),
			File:    f.File,
			Count:   f.Count,
			Detail:  f.Detail,
		})
	}
	if rep.Error != "" {
		sum.Errors = append(sum.Errors, rep.Error)
	}
}

func accumulateSQLiteMaintCounters(sum *SQLiteMaintSummary, rep objectstore.MailboxMaintenanceReport) {
	if rep.Busy {
		sum.MailboxesBusy++
	}
	if rep.Repaired || rep.FTSRebuilt {
		sum.MailboxesRepaired++
	}
	if rep.FTSChecked {
		sum.FTSChecked++
	}
	if rep.FTSCorrupt {
		sum.FTSCorrupt++
	}
	if rep.FTSRebuilt {
		sum.FTSRebuilt++
	}
	if rep.WALChecked {
		sum.WALCheckpoints++
		sum.WALBytesBefore += rep.WALBytesBefore
		sum.WALBytesAfter += rep.WALBytesAfter
	}
}

func (h *Handler) handleAdminBackupStream(w http.ResponseWriter, r *http.Request) {
	var req BackupStreamReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	tmpRoot, err := os.MkdirTemp("", "hermex-pod-bkp-*")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer h.removeTempAll(tmpRoot)

	if err := h.stageBackupStores(tmpRoot, req); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	if err := writeTarGzTree(w, tmpRoot); err != nil {
		h.logWarn("podbridge.backup_stream.fail", err)
	}
}

func (h *Handler) stageBackupStores(tmpRoot string, req BackupStreamReq) error {
	if strings.TrimSpace(req.TargetMaildir) != "" {
		clean, ok := h.validStorePath(req.TargetMaildir)
		if !ok {
			return errors.New("invalid target maildir")
		}
		return h.snapshotStore(clean, tmpRoot, false)
	}
	dirs, _, err := h.resolveTargetMaildirs("")
	if err != nil {
		return err
	}
	for _, md := range dirs {
		if sErr := h.snapshotStore(md, tmpRoot, false); sErr != nil {
			return sErr
		}
	}
	if !req.IncludePublic || h.cfg.Paths == nil {
		return nil
	}
	return h.stagePublicBackups(tmpRoot, req.Domains)
}

func (h *Handler) stagePublicBackups(tmpRoot string, domains []string) error {
	lookup := accountDomainHomeserverLookup(nil)
	if h.cfg.Dir != nil {
		lookup = h.cfg.Dir
	} else if accLookup, ok := h.cfg.Accounts.(accountDomainHomeserverLookup); ok {
		lookup = accLookup
	}
	if lookup == nil {
		return errors.New("directory unavailable")
	}
	for _, dom := range domains {
		if hs, ok, err := lookup.DomainHomeserver(dom); err != nil || !ok || hs != h.cfg.NodeID {
			continue
		}
		home := h.cfg.Paths.HomedirFor(dom)
		if err := h.snapshotStore(home, tmpRoot, true); err != nil {
			return err
		}
	}
	return nil
}

func (h *Handler) snapshotStore(src, tmpRoot string, public bool) error {
	var st *objectstore.Store
	var err error
	if public {
		st, err = objectstore.OpenPublicExisting(src)
	} else {
		st, err = objectstore.OpenExisting(src)
	}
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return nil
	}
	if err != nil {
		return err
	}
	defer h.closeLogged(st, "podbridge.backup_snap.close", src)
	rel := h.relativeStorePath(src)
	return st.Backup(filepath.Join(tmpRoot, rel))
}

func (h *Handler) relativeStorePath(src string) string {
	clean := filepath.Clean(src)
	for _, root := range h.allowedRoots() {
		rel, err := filepath.Rel(root, clean)
		if err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
			return rel
		}
	}
	return strings.TrimLeft(clean, string(filepath.Separator))
}

func writeTarGzTree(dst io.Writer, root string) error {
	gw := gzip.NewWriter(dst)
	tw := tar.NewWriter(gw)
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return err
		}
		return writeTarEntry(tw, root, p, d)
	})
	twErr := tw.Close()
	gwErr := gw.Close()
	return errors.Join(walkErr, twErr, gwErr)
}

func writeTarEntry(tw *tar.Writer, root, p string, d fs.DirEntry) error {
	info, err := d.Info()
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return err
	}
	hdr, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	hdr.Name = filepath.ToSlash(rel)
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	if d.IsDir() {
		return nil
	}
	// #nosec G304 -- p is enumerated under server-controlled temporary backup root
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(tw, f)
	closeErr := f.Close()
	return errors.Join(copyErr, closeErr)
}

func (h *Handler) handleAdminBayesCollect(w http.ResponseWriter, r *http.Request) {
	var req BayesCollectReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	dirs, status, err := h.resolveTargetMaildirs("")
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	model := antispam.NewBayesModel()
	limit := bayesMailboxLimit(len(dirs))
	nbox := 0
	for _, dir := range dirs {
		if h.trainBayesStore(dir, model, limit) {
			nbox++
		}
	}
	writeJSONResp(w, BayesCollectResp{Model: model, Mailboxes: nbox})
}

func (h *Handler) trainBayesStore(dir string, model *antispam.BayesModel, limit int) bool {
	st, err := objectstore.OpenExisting(dir)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return false
	}
	if err != nil {
		h.logWarn("podbridge.bayes_skip", err)
		return false
	}
	defer h.closeLogged(st, "podbridge.bayes_close", dir)
	trainFolderBayes(st, model, int64(mapi.PrivateFIDJunk), true, limit)
	trainFolderBayes(st, model, int64(mapi.PrivateFIDInbox), false, limit)
	return true
}

func trainFolderBayes(st *objectstore.Store, model *antispam.BayesModel, fid int64, spam bool, limit int) {
	msgs, err := st.ListMessages(fid)
	if err != nil {
		return
	}
	if len(msgs) > bayesSampleCap {
		msgs = msgs[len(msgs)-bayesSampleCap:]
	}
	n := 0
	for i := len(msgs) - 1; i >= 0 && n < limit; i-- {
		raw, rErr := st.GetMessageRaw(fid, msgs[i].UID)
		if rErr != nil {
			continue
		}
		model.Train(antispam.MessageText(raw), spam)
		n++
	}
}

func bayesMailboxLimit(count int) int {
	if count <= 1 {
		return bayesSampleCap
	}
	capVal := bayesSampleCap / count
	if capVal < bayesSampleMin {
		return bayesSampleMin
	}
	return capVal
}

func (h *Handler) removeTempAll(path string) {
	// #nosec G703 -- callers pass internal staging directories rooted via validStorePath and validated tokens
	if err := os.RemoveAll(path); err != nil {
		h.logWarn("podbridge.tmp_clean.fail", err)
	}
}

func (h *Handler) logWarn(name string, err error) {
	if h.cfg.Logger == nil || err == nil {
		return
	}
	h.cfg.Logger.Emit(logging.Event{
		Level: logging.LevelWarn, Subsystem: logging.System, Name: name, Err: err.Error(),
	})
}
