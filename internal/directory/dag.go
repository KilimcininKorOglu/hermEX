package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Store kind constants for DAG replication.
const (
	DAGStorePrimary = "primary"
	DAGStoreArchive = "archive"
	DAGStorePublic  = "public"
)

// Copy role and status constants.
const (
	DAGRoleActive  = "active"
	DAGRolePassive = "passive"

	DAGCopyHealthy = "healthy"
	DAGCopySeeding = "seeding"
	DAGCopySyncing = "syncing"
	DAGCopyLagging = "lagging"
	DAGCopyFailed  = "failed"
	DAGCopyFenced  = "fenced"
)

// ErrDAGGenerationConflict indicates a concurrent failover/switchover already advanced generation.
var ErrDAGGenerationConflict = errors.New("directory: dag generation conflict (stale epoch)")

// DAGPolicy configures continuous application-level store replication scope and targets.
type DAGPolicy struct {
	ID                   int64  `json:"id"`
	Name                 string `json:"name"`
	ScopeType            string `json:"scope_type"`
	DomainID             int64  `json:"domain_id"`
	DomainName           string `json:"domain_name,omitempty"`
	Enabled              bool   `json:"enabled"`
	TargetNodes          []int  `json:"target_nodes"`
	CopyCount            int    `json:"copy_count"`
	SyncIntervalSeconds  int    `json:"sync_interval_seconds"`
	IncludePrimary       bool   `json:"include_primary"`
	IncludeArchive       bool   `json:"include_archive"`
	IncludePublicFolders bool   `json:"include_public_folders"`
	UpdatedAt            int64  `json:"updated_at"`
}

// DAGStoreCopy records one pod's copy status and watermark for a replicated store.
type DAGStoreCopy struct {
	StoreKey         string `json:"store_key"`
	NodeID           int    `json:"node_id"`
	StoreKind        string `json:"store_kind"`
	OwnerRef         string `json:"owner_ref"`
	Maildir          string `json:"maildir"`
	Role             string `json:"role"`
	CopyStatus       string `json:"copy_status"`
	Generation       uint64 `json:"generation"`
	LastSyncedCN     uint64 `json:"last_synced_cn"`
	ActiveCN         uint64 `json:"active_cn"`
	LastSyncedAt     int64  `json:"last_synced_at"`
	LagSeconds       int    `json:"lag_seconds"`
	CIDCount         int    `json:"cid_count"`
	BytesTransferred uint64 `json:"bytes_transferred"`
	LastError        string `json:"last_error"`
	UpdatedAt        int64  `json:"updated_at"`
}

// DAGCopyFilter restricts ListDAGCopies output.
type DAGCopyFilter struct {
	StoreKey  string
	StoreKind string
	NodeID    *int
	Role      string
	Status    string
}

// DAGFailoverEvent records one switchover, failover, auto_failover, or reseed audit entry.
type DAGFailoverEvent struct {
	ID            int64  `json:"id"`
	StoreKey      string `json:"store_key"`
	StoreKind     string `json:"store_kind"`
	OwnerRef      string `json:"owner_ref"`
	Action        string `json:"action"`
	FromNode      int    `json:"from_node"`
	ToNode        int    `json:"to_node"`
	OldGeneration uint64 `json:"old_generation"`
	NewGeneration uint64 `json:"new_generation"`
	LagSeconds    int    `json:"lag_seconds"`
	Reason        string `json:"reason"`
	Actor         string `json:"actor"`
	CreatedAt     int64  `json:"created_at"`
}

// StoreKeyForUser builds the canonical DAG key for a primary mailbox.
func StoreKeyForUser(email string) string {
	return "user:" + strings.ToLower(strings.TrimSpace(email))
}

// StoreKeyForArchive builds the canonical DAG key for an online archive store.
func StoreKeyForArchive(email string) string {
	return "archive:" + strings.ToLower(strings.TrimSpace(email))
}

// StoreKeyForPublic builds the canonical DAG key for a domain public-folder store.
func StoreKeyForPublic(domain string) string {
	return "public:" + strings.ToLower(strings.TrimSpace(domain))
}

// ParseStoreKey decomposes a canonical DAG store_key into (kind, ownerRef, ok).
func ParseStoreKey(key string) (kind, owner string, ok bool) {
	prefix, rest, cut := strings.Cut(strings.TrimSpace(key), ":")
	rest = strings.ToLower(strings.TrimSpace(rest))
	if !cut || rest == "" {
		return "", "", false
	}
	switch prefix {
	case "user":
		return DAGStorePrimary, rest, true
	case "archive":
		return DAGStoreArchive, rest, true
	case "public":
		return DAGStorePublic, rest, true
	default:
		return "", "", false
	}
}

// ValidateDAGPolicy validates scope, node IDs, copy count, and interval bounds.
func ValidateDAGPolicy(p DAGPolicy) error {
	if strings.TrimSpace(p.Name) == "" || len(p.Name) > 128 {
		return errors.New("directory: dag policy name must be 1..128 characters")
	}
	if err := validateDAGPolicyScope(p); err != nil {
		return err
	}
	return validateDAGPolicyTargets(p)
}

func validateDAGPolicyTargets(p DAGPolicy) error {
	if p.CopyCount < 2 || p.CopyCount > 16 {
		return fmt.Errorf("directory: dag copy_count %d must be 2..16", p.CopyCount)
	}
	if p.SyncIntervalSeconds < 5 || p.SyncIntervalSeconds > 86400 {
		return fmt.Errorf("directory: dag sync_interval_seconds %d must be 5..86400", p.SyncIntervalSeconds)
	}
	for idx := range p.TargetNodes {
		nid := p.TargetNodes[idx]
		if nid < 0 || nid > 255 {
			return fmt.Errorf("directory: dag target node id %d outside 0..255", nid)
		}
	}
	return nil
}

func validateDAGPolicyScope(p DAGPolicy) error {
	switch p.ScopeType {
	case RuleScopeGlobal:
		if p.DomainID != 0 {
			return errors.New("directory: global dag policy must have domain_id = 0")
		}
	case RuleScopeDomain:
		if p.DomainID <= 0 {
			return errors.New("directory: domain dag policy requires positive domain_id")
		}
	default:
		return fmt.Errorf("directory: invalid dag policy scope_type %q", p.ScopeType)
	}
	return nil
}

// ListDAGPolicies returns all configured DAG replication policies ordered by scope and ID.
func (d *SQLDirectory) ListDAGPolicies() (out []DAGPolicy, err error) {
	rows, err := d.db.Query(
		`SELECT p.id, p.name, p.scope_type, p.domain_id, COALESCE(dom.domainname, ''), p.enabled,
		        p.target_nodes_json, p.copy_count, p.sync_interval_seconds,
		        p.include_primary, p.include_archive, p.include_public_folders, p.updated_at
		   FROM dag_replication_policies p
		   LEFT JOIN domains dom ON dom.id = p.domain_id
		  ORDER BY p.scope_type ASC, p.domain_id ASC, p.id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		p, ok, sErr := scanDAGPolicy(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		if ok {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

// GetDAGPolicy returns one DAG policy by ID.
func (d *SQLDirectory) GetDAGPolicy(id int64) (DAGPolicy, bool, error) {
	return scanDAGPolicy(d.db.QueryRow(
		`SELECT p.id, p.name, p.scope_type, p.domain_id, COALESCE(dom.domainname, ''), p.enabled,
		        p.target_nodes_json, p.copy_count, p.sync_interval_seconds,
		        p.include_primary, p.include_archive, p.include_public_folders, p.updated_at
		   FROM dag_replication_policies p
		   LEFT JOIN domains dom ON dom.id = p.domain_id
		  WHERE p.id = ?`, id,
	).Scan)
}

func scanDAGPolicy(scan func(dest ...any) error) (DAGPolicy, bool, error) {
	var p DAGPolicy
	var nodesJSON string
	var enInt, priInt, archInt, pubInt int
	err := scan(
		&p.ID, &p.Name, &p.ScopeType, &p.DomainID, &p.DomainName, &enInt,
		&nodesJSON, &p.CopyCount, &p.SyncIntervalSeconds,
		&priInt, &archInt, &pubInt, &p.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DAGPolicy{}, false, nil
	}
	if err != nil {
		return DAGPolicy{}, false, err
	}
	p.Enabled = enInt != 0
	p.IncludePrimary = priInt != 0
	p.IncludeArchive = archInt != 0
	p.IncludePublicFolders = pubInt != 0
	if err := json.Unmarshal([]byte(nodesJSON), &p.TargetNodes); err != nil {
		p.TargetNodes = nil
	}
	return p, true, nil
}

// UpsertDAGPolicy creates or updates a DAG replication policy keyed by ID or unique scope.
func (d *SQLDirectory) UpsertDAGPolicy(p DAGPolicy) (int64, error) {
	p.Name = strings.TrimSpace(p.Name)
	p.ScopeType = strings.ToLower(strings.TrimSpace(p.ScopeType))
	if err := ValidateDAGPolicy(p); err != nil {
		return 0, err
	}
	nodesRaw, err := json.Marshal(p.TargetNodes)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	if p.ID > 0 {
		return p.ID, d.updateDAGPolicyByID(p, string(nodesRaw), now)
	}
	return d.insertOrUpsertDAGPolicy(p, string(nodesRaw), now)
}

func (d *SQLDirectory) updateDAGPolicyByID(p DAGPolicy, nodesJSON string, now int64) error {
	res, err := d.db.Exec(
		`UPDATE dag_replication_policies
		    SET name = ?, scope_type = ?, domain_id = ?, enabled = ?, target_nodes_json = ?,
		        copy_count = ?, sync_interval_seconds = ?, include_primary = ?,
		        include_archive = ?, include_public_folders = ?, updated_at = ?
		  WHERE id = ?`,
		p.Name, p.ScopeType, p.DomainID, boolToInt(p.Enabled), nodesJSON,
		p.CopyCount, p.SyncIntervalSeconds, boolToInt(p.IncludePrimary),
		boolToInt(p.IncludeArchive), boolToInt(p.IncludePublicFolders), now, p.ID,
	)
	if err != nil || res == nil {
		return fmt.Errorf("directory: update dag policy %d: err=%v res=%v", p.ID, err, res)
	}
	n, rErr := res.RowsAffected()
	if rErr != nil {
		return rErr
	}
	if n == 0 {
		return fmt.Errorf("directory: dag policy %d not found", p.ID)
	}
	return nil
}

func (d *SQLDirectory) insertOrUpsertDAGPolicy(p DAGPolicy, nodesJSON string, now int64) (int64, error) {
	res, err := d.db.Exec(
		`INSERT INTO dag_replication_policies (
			name, scope_type, domain_id, enabled, target_nodes_json, copy_count,
			sync_interval_seconds, include_primary, include_archive, include_public_folders, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			id = LAST_INSERT_ID(id),
			name = VALUES(name), enabled = VALUES(enabled), target_nodes_json = VALUES(target_nodes_json),
			copy_count = VALUES(copy_count), sync_interval_seconds = VALUES(sync_interval_seconds),
			include_primary = VALUES(include_primary), include_archive = VALUES(include_archive),
			include_public_folders = VALUES(include_public_folders), updated_at = VALUES(updated_at)`,
		p.Name, p.ScopeType, p.DomainID, boolToInt(p.Enabled), nodesJSON,
		p.CopyCount, p.SyncIntervalSeconds, boolToInt(p.IncludePrimary),
		boolToInt(p.IncludeArchive), boolToInt(p.IncludePublicFolders), now,
	)
	if err != nil || res == nil {
		return 0, fmt.Errorf("directory: upsert dag policy: err=%v res=%v", err, res)
	}
	id, iErr := res.LastInsertId()
	if iErr != nil {
		return 0, iErr
	}
	return id, nil
}

// DeleteDAGPolicy deletes a DAG replication policy by ID.
func (d *SQLDirectory) DeleteDAGPolicy(id int64) (bool, error) {
	if id <= 0 {
		return false, nil
	}
	res, err := d.db.Exec(`DELETE FROM dag_replication_policies WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, rErr := res.RowsAffected()
	return n > 0, rErr
}

// UpsertDAGCopy creates or updates one replicated store copy state row.
func (d *SQLDirectory) UpsertDAGCopy(c DAGStoreCopy) error {
	if strings.TrimSpace(c.StoreKey) == "" || c.NodeID < 0 || c.NodeID > 255 {
		return errors.New("directory: valid store_key and node_id are required")
	}
	if c.Generation == 0 {
		c.Generation = 1
	}
	errMsg := c.LastError
	if len(errMsg) > 512 {
		errMsg = errMsg[:512]
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO dag_store_copies (
			store_key, node_id, store_kind, owner_ref, maildir, role, copy_status,
			generation, last_synced_cn, active_cn, last_synced_at, lag_seconds,
			cid_count, bytes_transferred, last_error, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			maildir = VALUES(maildir),
			role = VALUES(role),
			copy_status = VALUES(copy_status),
			generation = VALUES(generation),
			last_synced_cn = VALUES(last_synced_cn),
			active_cn = VALUES(active_cn),
			last_synced_at = VALUES(last_synced_at),
			lag_seconds = VALUES(lag_seconds),
			cid_count = VALUES(cid_count),
			bytes_transferred = VALUES(bytes_transferred),
			last_error = VALUES(last_error),
			updated_at = VALUES(updated_at)`,
		c.StoreKey, c.NodeID, c.StoreKind, c.OwnerRef, c.Maildir, c.Role, c.CopyStatus,
		c.Generation, c.LastSyncedCN, c.ActiveCN, c.LastSyncedAt, c.LagSeconds,
		c.CIDCount, c.BytesTransferred, errMsg, now,
	)
	if err != nil || res == nil {
		return fmt.Errorf("directory: upsert dag copy %s node %d: err=%v res=%v", c.StoreKey, c.NodeID, err, res)
	}
	return nil
}

// DeleteDAGCopy removes one store copy row.
func (d *SQLDirectory) DeleteDAGCopy(storeKey string, nodeID int) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM dag_store_copies WHERE store_key = ? AND node_id = ?`, storeKey, nodeID)
	if err != nil {
		return false, err
	}
	n, rErr := res.RowsAffected()
	return n > 0, rErr
}

// ListDAGCopies returns DAG copies matching filter ordered by store_key, role, node_id.
func (d *SQLDirectory) ListDAGCopies(f DAGCopyFilter) (out []DAGStoreCopy, err error) {
	q, args := buildDAGCopyQuery(f)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		c, sErr := scanDAGCopy(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func buildDAGCopyQuery(f DAGCopyFilter) (string, []any) {
	var conds []string
	var args []any
	if strings.TrimSpace(f.StoreKey) != "" {
		conds = append(conds, "store_key = ?")
		args = append(args, strings.TrimSpace(f.StoreKey))
	}
	if strings.TrimSpace(f.StoreKind) != "" {
		conds = append(conds, "store_kind = ?")
		args = append(args, strings.TrimSpace(f.StoreKind))
	}
	if f.NodeID != nil {
		conds = append(conds, "node_id = ?")
		args = append(args, *f.NodeID)
	}
	if strings.TrimSpace(f.Role) != "" {
		conds = append(conds, "role = ?")
		args = append(args, strings.TrimSpace(f.Role))
	}
	if strings.TrimSpace(f.Status) != "" {
		conds = append(conds, "copy_status = ?")
		args = append(args, strings.TrimSpace(f.Status))
	}
	q := `SELECT store_key, node_id, store_kind, owner_ref, maildir, role, copy_status,
	             generation, last_synced_cn, active_cn, last_synced_at, lag_seconds,
	             cid_count, bytes_transferred, last_error, updated_at
	        FROM dag_store_copies`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY store_key ASC, role ASC, node_id ASC"
	return q, args
}

func scanDAGCopy(scan func(dest ...any) error) (DAGStoreCopy, error) {
	var c DAGStoreCopy
	err := scan(
		&c.StoreKey, &c.NodeID, &c.StoreKind, &c.OwnerRef, &c.Maildir, &c.Role, &c.CopyStatus,
		&c.Generation, &c.LastSyncedCN, &c.ActiveCN, &c.LastSyncedAt, &c.LagSeconds,
		&c.CIDCount, &c.BytesTransferred, &c.LastError, &c.UpdatedAt,
	)
	return c, err
}

// GetDAGCopiesForStore returns all registered copies for one storeKey.
func (d *SQLDirectory) GetDAGCopiesForStore(storeKey string) ([]DAGStoreCopy, error) {
	return d.ListDAGCopies(DAGCopyFilter{StoreKey: storeKey})
}

// FindBestFailoverCopy picks the highest-CN, lowest-lag passive copy hosted on an enabled server.
func (d *SQLDirectory) FindBestFailoverCopy(storeKey string, deadNodeID, maxLagSec int) (DAGStoreCopy, bool, error) {
	row := d.db.QueryRow(
		`SELECT c.store_key, c.node_id, c.store_kind, c.owner_ref, c.maildir, c.role, c.copy_status,
		        c.generation, c.last_synced_cn, c.active_cn, c.last_synced_at, c.lag_seconds,
		        c.cid_count, c.bytes_transferred, c.last_error, c.updated_at
		   FROM dag_store_copies c
		   JOIN servers s ON s.id = c.node_id AND s.enabled = 1
		   LEFT JOIN cluster_node_health h ON h.node_id = c.node_id
		  WHERE c.store_key = ?
		    AND c.role = ?
		    AND c.node_id <> ?
		    AND c.copy_status IN (?, ?)
		    AND c.last_synced_at > 0
		    AND c.lag_seconds <= ?
		    AND COALESCE(h.state, 'healthy') <> 'open'
		  ORDER BY c.last_synced_cn DESC, c.lag_seconds ASC, c.node_id ASC
		  LIMIT 1`,
		storeKey, DAGRolePassive, deadNodeID, DAGCopyHealthy, DAGCopyLagging, maxLagSec,
	)
	c, err := scanDAGCopy(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return DAGStoreCopy{}, false, nil
	}
	if err != nil {
		return DAGStoreCopy{}, false, err
	}
	return c, true, nil
}

// PromoteDAGCopy atomically promotes targetNode to active using generation fencing,
// flips users/domains homeserver ownership, and logs the event in dag_failover_events.
func (d *SQLDirectory) PromoteDAGCopy(storeKey string, targetNode int, expectedGen uint64, action, reason, actor string) (ev DAGFailoverEvent, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return DAGFailoverEvent{}, err
	}
	defer rollbackTx(tx, &err)

	copies, err := loadLockedDAGCopiesTx(tx, storeKey)
	if err != nil {
		return DAGFailoverEvent{}, err
	}
	active, target, err := resolvePromotionPair(copies, targetNode, expectedGen)
	if err != nil {
		return DAGFailoverEvent{}, err
	}
	newGen := active.Generation + 1
	now := time.Now().Unix()
	if err := applyPromotionRoleUpdatesTx(tx, storeKey, active, target, newGen, action, now); err != nil {
		return DAGFailoverEvent{}, err
	}
	if err := updateOwnerHomeserverTx(tx, active.StoreKind, active.OwnerRef, targetNode); err != nil {
		return DAGFailoverEvent{}, err
	}
	ev, err = insertFailoverEventTx(tx, active, target, newGen, action, reason, actor, now)
	if err != nil {
		return DAGFailoverEvent{}, err
	}
	return ev, tx.Commit()
}

func loadLockedDAGCopiesTx(tx *sql.Tx, storeKey string) (out []DAGStoreCopy, err error) {
	rows, err := tx.Query(
		`SELECT store_key, node_id, store_kind, owner_ref, maildir, role, copy_status,
		        generation, last_synced_cn, active_cn, last_synced_at, lag_seconds,
		        cid_count, bytes_transferred, last_error, updated_at
		   FROM dag_store_copies WHERE store_key = ? FOR UPDATE`,
		storeKey,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		c, sErr := scanDAGCopy(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func resolvePromotionPair(copies []DAGStoreCopy, targetNode int, expectedGen uint64) (active, target DAGStoreCopy, err error) {
	var hasActive, hasTarget bool
	for idx := range copies {
		c := copies[idx]
		if c.Role == DAGRoleActive {
			active = c
			hasActive = true
		}
		if c.NodeID == targetNode {
			target = c
			hasTarget = true
		}
	}
	if !hasActive || !hasTarget {
		return DAGStoreCopy{}, DAGStoreCopy{}, errors.New("directory: active or target dag copy not found")
	}
	if active.NodeID == targetNode {
		return DAGStoreCopy{}, DAGStoreCopy{}, errors.New("directory: target node is already active")
	}
	if expectedGen > 0 && active.Generation != expectedGen {
		return DAGStoreCopy{}, DAGStoreCopy{}, fmt.Errorf("%w: active generation is %d, expected %d", ErrDAGGenerationConflict, active.Generation, expectedGen)
	}
	return active, target, nil
}

func applyPromotionRoleUpdatesTx(tx *sql.Tx, storeKey string, active, target DAGStoreCopy, newGen uint64, action string, now int64) error {
	oldStatus := DAGCopyHealthy
	if action == "failover" || action == "auto_failover" {
		oldStatus = DAGCopyFenced
	}
	res, err := tx.Exec(
		`UPDATE dag_store_copies
		    SET role = ?, copy_status = ?, generation = ?, updated_at = ?
		  WHERE store_key = ? AND node_id = ?`,
		DAGRolePassive, oldStatus, newGen, now, storeKey, active.NodeID,
	)
	if err != nil || res == nil {
		return fmt.Errorf("directory: demote active dag copy: err=%v res=%v", err, res)
	}
	res2, err := tx.Exec(
		`UPDATE dag_store_copies
		    SET role = ?, copy_status = ?, generation = ?, lag_seconds = 0, last_error = '', updated_at = ?
		  WHERE store_key = ? AND node_id = ?`,
		DAGRoleActive, DAGCopyHealthy, newGen, now, storeKey, target.NodeID,
	)
	if err != nil || res2 == nil {
		return fmt.Errorf("directory: activate target dag copy: err=%v res=%v", err, res2)
	}
	return syncCompanionUserCopyRoleTx(tx, active.StoreKind, active.OwnerRef, target.NodeID, newGen, oldStatus, now)
}

func syncCompanionUserCopyRoleTx(tx *sql.Tx, kind, ownerRef string, targetNode int, newGen uint64, oldStatus string, now int64) error {
	var companionKey string
	switch kind {
	case DAGStorePrimary:
		companionKey = StoreKeyForArchive(ownerRef)
	case DAGStoreArchive:
		companionKey = StoreKeyForUser(ownerRef)
	default:
		return nil
	}
	res, err := tx.Exec(
		`UPDATE dag_store_copies
		    SET role = ?, copy_status = ?, generation = ?, updated_at = ?
		  WHERE store_key = ? AND node_id <> ? AND role = ?`,
		DAGRolePassive, oldStatus, newGen, now, companionKey, targetNode, DAGRoleActive,
	)
	if err != nil || res == nil {
		return err
	}
	res2, err := tx.Exec(
		`UPDATE dag_store_copies
		    SET role = ?, copy_status = ?, generation = ?, lag_seconds = 0, updated_at = ?
		  WHERE store_key = ? AND node_id = ?`,
		DAGRoleActive, DAGCopyHealthy, newGen, now, companionKey, targetNode,
	)
	if res2 == nil && err == nil {
		return errors.New("directory: nil result syncing companion dag copy")
	}
	return err
}

func updateOwnerHomeserverTx(tx *sql.Tx, kind, ownerRef string, targetNode int) error {
	if kind == DAGStorePublic {
		res, err := tx.Exec(`UPDATE domains SET homeserver = ? WHERE LOWER(domainname) = ?`, targetNode, ownerRef)
		if res == nil && err == nil {
			return errors.New("directory: nil result updating domain homeserver")
		}
		return err
	}
	res, err := tx.Exec(`UPDATE users SET homeserver = ? WHERE LOWER(username) = ?`, targetNode, ownerRef)
	if err != nil || res == nil {
		return fmt.Errorf("directory: update user homeserver: err=%v res=%v", err, res)
	}
	res2, err := tx.Exec(`DELETE FROM mailbox_move_locks WHERE username = ?`, ownerRef)
	if res2 == nil && err == nil {
		return errors.New("directory: nil result clearing move lock")
	}
	return err
}

func insertFailoverEventTx(tx *sql.Tx, active, target DAGStoreCopy, newGen uint64, action, reason, actor string, now int64) (DAGFailoverEvent, error) {
	if len(reason) > 512 {
		reason = reason[:512]
	}
	res, err := tx.Exec(
		`INSERT INTO dag_failover_events (
			store_key, store_kind, owner_ref, action, from_node, to_node,
			old_generation, new_generation, lag_seconds, reason, actor, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		active.StoreKey, active.StoreKind, active.OwnerRef, action,
		active.NodeID, target.NodeID, active.Generation, newGen, target.LagSeconds, reason, actor, now,
	)
	if err != nil {
		return DAGFailoverEvent{}, err
	}
	id, iErr := res.LastInsertId()
	if iErr != nil {
		return DAGFailoverEvent{}, iErr
	}
	return DAGFailoverEvent{
		ID: id, StoreKey: active.StoreKey, StoreKind: active.StoreKind, OwnerRef: active.OwnerRef,
		Action: action, FromNode: active.NodeID, ToNode: target.NodeID,
		OldGeneration: active.Generation, NewGeneration: newGen, LagSeconds: target.LagSeconds,
		Reason: reason, Actor: actor, CreatedAt: now,
	}, nil
}

// ListDAGFailoverEvents returns recent switchover/failover audit events, optionally filtered by storeKey.
func (d *SQLDirectory) ListDAGFailoverEvents(storeKey string, limit int) (out []DAGFailoverEvent, err error) {
	if limit <= 0 {
		limit = 50
	}
	q := `SELECT id, store_key, store_kind, owner_ref, action, from_node, to_node,
	             old_generation, new_generation, lag_seconds, reason, actor, created_at
	        FROM dag_failover_events`
	var args []any
	if strings.TrimSpace(storeKey) != "" {
		q += " WHERE store_key = ?"
		args = append(args, strings.TrimSpace(storeKey))
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var ev DAGFailoverEvent
		if sErr := rows.Scan(
			&ev.ID, &ev.StoreKey, &ev.StoreKind, &ev.OwnerRef, &ev.Action, &ev.FromNode, &ev.ToNode,
			&ev.OldGeneration, &ev.NewGeneration, &ev.LagSeconds, &ev.Reason, &ev.Actor, &ev.CreatedAt,
		); sErr != nil {
			return nil, sErr
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// EffectiveDAGPolicyForDomain resolves the enabled domain-specific DAG policy,
// or falls back to the enabled global DAG policy when present.
func (d *SQLDirectory) EffectiveDAGPolicyForDomain(domainID int64) (DAGPolicy, bool, error) {
	policies, err := d.ListDAGPolicies()
	if err != nil {
		return DAGPolicy{}, false, err
	}
	var globalPol *DAGPolicy
	for idx := range policies {
		p := policies[idx]
		if !p.Enabled {
			continue
		}
		if p.ScopeType == RuleScopeDomain && p.DomainID == domainID {
			return p, true, nil
		}
		if p.ScopeType == RuleScopeGlobal && globalPol == nil {
			cp := p
			globalPol = &cp
		}
	}
	if globalPol != nil {
		return *globalPol, true, nil
	}
	return DAGPolicy{}, false, nil
}

// DAGReplicationUserTarget represents an active/shared mailbox and optional archive store eligible for DAG replication.
type DAGReplicationUserTarget struct {
	Username       string
	DomainID       int64
	Homeserver     int
	Maildir        string
	ArchiveMaildir string
	ArchiveEnabled bool
}

// ListDAGReplicationUserTargets lists all accounts with provisioned maildir paths ordered deterministically.
func (d *SQLDirectory) ListDAGReplicationUserTargets() (out []DAGReplicationUserTarget, err error) {
	rows, err := d.db.Query(
		`SELECT LOWER(username), domain_id, homeserver, maildir, archive_maildir, archive_enabled
		   FROM users
		  WHERE maildir <> '' AND address_status IN (0, 4)
		  ORDER BY LOWER(username) ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var t DAGReplicationUserTarget
		var archEn int
		if sErr := rows.Scan(&t.Username, &t.DomainID, &t.Homeserver, &t.Maildir, &t.ArchiveMaildir, &archEn); sErr != nil {
			return nil, sErr
		}
		t.ArchiveEnabled = archEn != 0
		out = append(out, t)
	}
	return out, rows.Err()
}
