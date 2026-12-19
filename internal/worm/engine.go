package worm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"hermex/internal/directory"
)

// PutResult holds backend-assigned immutability version identifiers.
type PutResult struct {
	VersionID string
	ETag      string
}

// LockState reports the Object Lock mode and retention deadline read from storage.
type LockState struct {
	LockMode    string
	RetainUntil time.Time
}

// Backend is the uniform immutable storage surface implemented by S3LockStore and LocalWORMStore.
type Backend interface {
	Test(ctx context.Context) error
	PutLockedObject(ctx context.Context, key string, data []byte, contentType, lockMode string, retainUntil time.Time, legalHold bool) (PutResult, error)
	GetObject(ctx context.Context, key, versionID string) ([]byte, error)
	GetObjectRetention(ctx context.Context, key, versionID string) (LockState, error)
	PutObjectRetention(ctx context.Context, key, versionID, lockMode string, retainUntil time.Time) error
	GetObjectLegalHold(ctx context.Context, key, versionID string) (bool, error)
	PutObjectLegalHold(ctx context.Context, key, versionID string, hold bool) error
}

// Store is the directory surface required by the WORM sealing and verification engine.
type Store interface {
	GetWORMTarget(id int64) (directory.WORMTarget, bool, error)
	GetWORMPolicy(id int64) (directory.WORMPolicy, bool, error)
	SaveWORMSelfTSAMaterial(targetID int64, certPEM, keyPEM string) error
	RecordWORMTargetTest(targetID int64, ok bool, errText string, testedAt int64) error
	ClaimDueWORMQueueItems(nowUnix int64, limit int) ([]directory.WORMQueueItem, error)
	MarkWORMQueueSealed(queueID int64, rec directory.WORMRecord) (directory.WORMRecord, error)
	MarkWORMQueueRetry(queueID int64, errText string, nowUnix int64) error
	GetWORMRecord(id int64) (directory.WORMRecord, bool, error)
	ExtendWORMRecordRetention(id, newRetainUntil int64) (bool, error)
	SetWORMRecordLegalHold(id int64, hold bool) (bool, error)
	RecordWORMVerification(id int64, ok bool, errText string, verifiedAt int64) error
}

// VerifyResult reports the cryptographic and Object Lock verification outcome for one sealed record.
type VerifyResult struct {
	RecordID     int64  `json:"record_id"`
	OK           bool   `json:"ok"`
	HashOK       bool   `json:"hash_ok"`
	LockOK       bool   `json:"lock_ok"`
	TimestampOK  bool   `json:"timestamp_ok"`
	RemoteHold   bool   `json:"remote_hold"`
	RemoteMode   string `json:"remote_mode"`
	RemoteRetain int64  `json:"remote_retain_until"`
	ErrorDetail  string `json:"error_detail,omitempty"`
	VerifiedAt   int64  `json:"verified_at"`
}

// OpenBackend instantiates the configured immutable backend for target.
func OpenBackend(target directory.WORMTarget) (Backend, error) {
	switch target.Kind {
	case directory.WORMTargetKindS3:
		return NewS3LockStore(target)
	case directory.WORMTargetKindLocal:
		return NewLocalWORMStore(target.LocalPath)
	default:
		return nil, fmt.Errorf("worm: unsupported target kind %q", target.Kind)
	}
}

// ObtainTimestamp requests or generates an RFC 3161 timestamp according to target.TSAMode.
func ObtainTimestamp(ctx context.Context, st Store, target *directory.WORMTarget, sha256Digest []byte, now time.Time) (TimestampResult, error) {
	switch target.TSAMode {
	case directory.WORMTSAModeNone:
		return TimestampResult{Mode: directory.WORMTSAModeNone}, nil
	case directory.WORMTSAModeExternal:
		return RequestExternalTSA(ctx, *target, sha256Digest)
	case directory.WORMTSAModeSelfSigned:
		return obtainSelfSignedTS(st, target, sha256Digest, now)
	default:
		return TimestampResult{}, fmt.Errorf("worm: unsupported tsa_mode %q", target.TSAMode)
	}
}

func obtainSelfSignedTS(st Store, target *directory.WORMTarget, sha256Digest []byte, now time.Time) (TimestampResult, error) {
	if target.SelfTSACertPEM == "" || target.SelfTSAKeyPEM == "" {
		certPEM, keyPEM, err := GenerateSelfSignedTSA("hermEX WORM TSA (" + target.Name + ")")
		if err != nil {
			return TimestampResult{}, err
		}
		if st != nil && target.ID > 0 {
			if sErr := st.SaveWORMSelfTSAMaterial(target.ID, certPEM, keyPEM); sErr != nil {
				return TimestampResult{}, sErr
			}
		}
		target.SelfTSACertPEM = certPEM
		target.SelfTSAKeyPEM = keyPEM
	}
	return SignSelfSignedTimeStamp(sha256Digest, target.TSAPolicyOID, nil, target.SelfTSACertPEM, target.SelfTSAKeyPEM, now)
}

type archiveManifest struct {
	Schema       int      `json:"schema"`
	SourceType   string   `json:"source_type"`
	Sender       string   `json:"sender"`
	Recipients   []string `json:"recipients"`
	Subject      string   `json:"subject"`
	MessageID    string   `json:"message_id"`
	SHA256       string   `json:"sha256"`
	SizeBytes    int64    `json:"size_bytes"`
	LockMode     string   `json:"lock_mode"`
	RetainUntil  int64    `json:"retain_until"`
	LegalHold    bool     `json:"legal_hold"`
	TSAMode      string   `json:"tsa_mode"`
	TSASerial    string   `json:"tsa_serial"`
	TSAGenTime   int64    `json:"tsa_gen_time"`
	TSAPolicyOID string   `json:"tsa_policy_oid"`
	ObjectKey    string   `json:"object_key"`
	TSRKey       string   `json:"tsr_key,omitempty"`
	SealedAt     int64    `json:"sealed_at"`
}

// SealItem timestamps raw .eml bytes, writes locked .eml/.tsr/.manifest.json objects, and records the hash-chain entry.
func SealItem(ctx context.Context, st Store, item directory.WORMQueueItem, now time.Time) (directory.WORMRecord, error) {
	target, found, err := st.GetWORMTarget(item.TargetID)
	if err != nil || !found {
		return directory.WORMRecord{}, fmt.Errorf("worm: target %d unavailable", item.TargetID)
	}
	backend, err := OpenBackend(target)
	if err != nil {
		return directory.WORMRecord{}, err
	}
	lockMode, retainDays := resolvePolicyLock(st, item.PolicyID, target)
	retainUntil := now.UTC().AddDate(0, 0, retainDays)
	sum := sha256.Sum256(item.RawEML)
	shaHex := hex.EncodeToString(sum[:])

	tsRes, err := ObtainTimestamp(ctx, st, &target, sum[:], now)
	if err != nil {
		return directory.WORMRecord{}, err
	}
	objKey, tsrKey, manKey := buildObjectKeys(item.SourceType, now.UTC(), shaHex)
	putRes, err := backend.PutLockedObject(ctx, objKey, item.RawEML, "message/rfc822", lockMode, retainUntil, item.LegalHold)
	if err != nil {
		return directory.WORMRecord{}, err
	}
	if err := uploadAuxObjects(ctx, backend, item, shaHex, objKey, tsrKey, manKey, lockMode, retainUntil, tsRes, now.UTC()); err != nil {
		return directory.WORMRecord{}, err
	}
	rec := buildSealedRecord(item, shaHex, objKey, manKey, tsrKey, putRes.VersionID, lockMode, retainUntil, tsRes, now.UTC())
	return st.MarkWORMQueueSealed(item.ID, rec)
}

func resolvePolicyLock(st Store, policyID int64, target directory.WORMTarget) (string, int) {
	if policyID > 0 {
		if pol, found, err := st.GetWORMPolicy(policyID); err == nil && found {
			return pol.LockMode, pol.RetentionDays
		}
	}
	return target.LockMode, target.DefaultRetentionDays
}

func buildObjectKeys(sourceType string, now time.Time, shaHex string) (objKey, tsrKey, manKey string) {
	base := fmt.Sprintf("%s/%04d/%02d/%02d/%s", sourceType, now.Year(), now.Month(), now.Day(), shaHex)
	return base + ".eml", base + ".tsr", base + ".manifest.json"
}

func uploadAuxObjects(ctx context.Context, backend Backend, item directory.WORMQueueItem, shaHex, objKey, tsrKey, manKey, lockMode string, retainUntil time.Time, tsRes TimestampResult, now time.Time) error {
	actualTSRKey := ""
	if len(tsRes.TSRDER) > 0 {
		if _, err := backend.PutLockedObject(ctx, tsrKey, tsRes.TSRDER, "application/timestamp-reply", lockMode, retainUntil, item.LegalHold); err != nil {
			return err
		}
		actualTSRKey = tsrKey
	}
	manifestBytes, err := json.MarshalIndent(archiveManifest{
		Schema: 1, SourceType: item.SourceType, Sender: item.Sender, Recipients: item.Recipients,
		Subject: item.Subject, MessageID: item.MessageID, SHA256: shaHex, SizeBytes: int64(len(item.RawEML)),
		LockMode: lockMode, RetainUntil: retainUntil.Unix(), LegalHold: item.LegalHold,
		TSAMode: tsRes.Mode, TSASerial: tsRes.Serial, TSAGenTime: tsRes.GenTime.Unix(),
		TSAPolicyOID: tsRes.PolicyOID, ObjectKey: objKey, TSRKey: actualTSRKey, SealedAt: now.Unix(),
	}, "", "  ")
	if err != nil {
		return err
	}
	_, err = backend.PutLockedObject(ctx, manKey, manifestBytes, "application/json", lockMode, retainUntil, item.LegalHold)
	return err
}

func buildSealedRecord(item directory.WORMQueueItem, shaHex, objKey, manKey, tsrKey, versionID, lockMode string, retainUntil time.Time, tsRes TimestampResult, now time.Time) directory.WORMRecord {
	var tsGen int64
	if !tsRes.GenTime.IsZero() {
		tsGen = tsRes.GenTime.Unix()
	}
	actualTSRKey := ""
	if len(tsRes.TSRDER) > 0 {
		actualTSRKey = tsrKey
	}
	return directory.WORMRecord{
		PolicyID: item.PolicyID, TargetID: item.TargetID, SourceType: item.SourceType,
		ScopeType: item.ScopeType, ScopeID: item.ScopeID, DomainID: item.DomainID, OrgID: item.OrgID,
		Sender: item.Sender, Recipients: item.Recipients, Subject: item.Subject, MessageID: item.MessageID,
		SHA256: shaHex, SizeBytes: int64(len(item.RawEML)),
		ObjectKey: objKey, ManifestKey: manKey, TSRKey: actualTSRKey, VersionID: versionID,
		LockMode: lockMode, RetainUntil: retainUntil.Unix(), LegalHold: item.LegalHold,
		TSAMode: tsRes.Mode, TSAURL: tsRes.URL, TSASerial: tsRes.Serial, TSAGenTime: tsGen,
		TSAPolicyOID: tsRes.PolicyOID, TSRDER: tsRes.TSRDER, SealedAt: now.Unix(),
	}
}

// VerifyRecord checks remote .eml SHA-256 integrity, Object Lock retention/hold state, and RFC 3161 token.
func VerifyRecord(ctx context.Context, st Store, recordID int64, now time.Time) (VerifyResult, error) {
	rec, found, err := st.GetWORMRecord(recordID)
	if err != nil {
		return VerifyResult{}, err
	}
	if !found {
		return VerifyResult{}, errors.New("worm: record not found")
	}
	target, tFound, err := st.GetWORMTarget(rec.TargetID)
	if err != nil || !tFound {
		return VerifyResult{}, errors.New("worm: target not found")
	}
	backend, err := OpenBackend(target)
	if err != nil {
		return VerifyResult{}, err
	}
	res := runRecordVerification(ctx, backend, target, rec, now)
	if rErr := st.RecordWORMVerification(rec.ID, res.OK, res.ErrorDetail, res.VerifiedAt); rErr != nil {
		return res, rErr
	}
	return res, nil
}

func runRecordVerification(ctx context.Context, backend Backend, target directory.WORMTarget, rec directory.WORMRecord, now time.Time) VerifyResult {
	res := VerifyResult{RecordID: rec.ID, VerifiedAt: now.UTC().Unix(), TimestampOK: true}
	raw, err := backend.GetObject(ctx, rec.ObjectKey, rec.VersionID)
	if err != nil {
		res.ErrorDetail = "fetch object failed: " + err.Error()
		return res
	}
	sum := sha256.Sum256(raw)
	res.HashOK = hex.EncodeToString(sum[:]) == rec.SHA256
	if !res.HashOK {
		res.ErrorDetail = "object sha256 mismatch"
	}
	verifyRemoteLockAndTS(ctx, backend, target, rec, sum[:], &res)
	res.OK = res.HashOK && res.LockOK && res.TimestampOK
	return res
}

func verifyRemoteLockAndTS(ctx context.Context, backend Backend, target directory.WORMTarget, rec directory.WORMRecord, digest []byte, res *VerifyResult) {
	lock, lErr := backend.GetObjectRetention(ctx, rec.ObjectKey, rec.VersionID)
	if lErr != nil {
		res.ErrorDetail = appendDetail(res.ErrorDetail, "retention read failed: "+lErr.Error())
	} else {
		res.RemoteMode = lock.LockMode
		res.RemoteRetain = lock.RetainUntil.Unix()
		res.LockOK = lock.LockMode == rec.LockMode && lock.RetainUntil.Unix() >= rec.RetainUntil
		if !res.LockOK {
			res.ErrorDetail = appendDetail(res.ErrorDetail, "object lock retention drift")
		}
	}
	if hold, hErr := backend.GetObjectLegalHold(ctx, rec.ObjectKey, rec.VersionID); hErr == nil {
		res.RemoteHold = hold
	}
	if len(rec.TSRDER) > 0 {
		caPEM := target.TSACAPEM
		if rec.TSAMode == directory.WORMTSAModeSelfSigned {
			caPEM = target.SelfTSACertPEM
		}
		if _, tErr := VerifyTimeStampResp(rec.TSRDER, digest, nil, caPEM); tErr != nil {
			res.TimestampOK = false
			res.ErrorDetail = appendDetail(res.ErrorDetail, tErr.Error())
		}
	}
}

func appendDetail(cur, add string) string {
	if cur == "" {
		return add
	}
	return cur + "; " + add
}

// ExtendRetention extends retention forward on both storage backend and directory ledger.
func ExtendRetention(ctx context.Context, st Store, recordID, newRetainUntil int64) error {
	rec, found, err := st.GetWORMRecord(recordID)
	if err != nil || !found {
		return errors.New("worm: record not found")
	}
	if newRetainUntil <= rec.RetainUntil {
		return errors.New(directory.ErrWORMRetentionShorten)
	}
	target, tFound, err := st.GetWORMTarget(rec.TargetID)
	if err != nil || !tFound {
		return errors.New("worm: target not found")
	}
	backend, err := OpenBackend(target)
	if err != nil {
		return err
	}
	if err := backend.PutObjectRetention(ctx, rec.ObjectKey, rec.VersionID, rec.LockMode, time.Unix(newRetainUntil, 0).UTC()); err != nil {
		return err
	}
	_, err = st.ExtendWORMRecordRetention(recordID, newRetainUntil)
	return err
}

// UpdateLegalHold toggles S3/local legal hold on the object and ledger record.
func UpdateLegalHold(ctx context.Context, st Store, recordID int64, hold bool) error {
	rec, found, err := st.GetWORMRecord(recordID)
	if err != nil || !found {
		return errors.New("worm: record not found")
	}
	target, tFound, err := st.GetWORMTarget(rec.TargetID)
	if err != nil || !tFound {
		return errors.New("worm: target not found")
	}
	backend, err := OpenBackend(target)
	if err != nil {
		return err
	}
	if err := backend.PutObjectLegalHold(ctx, rec.ObjectKey, rec.VersionID, hold); err != nil {
		return err
	}
	_, err = st.SetWORMRecordLegalHold(recordID, hold)
	return err
}

// TestTarget validates storage Object Lock configuration and RFC 3161 TSA responsiveness.
func TestTarget(ctx context.Context, st Store, targetID int64, now time.Time) error {
	target, found, err := st.GetWORMTarget(targetID)
	if err != nil || !found {
		return errors.New("worm: target not found")
	}
	backend, err := OpenBackend(target)
	if err == nil {
		err = backend.Test(ctx)
	}
	if err == nil && target.TSAMode != directory.WORMTSAModeNone {
		probe := sha256.Sum256([]byte("hermex-worm-probe"))
		_, err = ObtainTimestamp(ctx, st, &target, probe[:], now)
	}
	errText := ""
	if err != nil {
		errText = err.Error()
	}
	if rErr := st.RecordWORMTargetTest(targetID, err == nil, errText, now.UTC().Unix()); rErr != nil {
		return rErr
	}
	return err
}

// ProcessBatch claims due queue items, seals them to WORM storage, and records retries on failure.
func ProcessBatch(ctx context.Context, st Store, limit int, now time.Time) (sealed, failed int, err error) {
	items, err := st.ClaimDueWORMQueueItems(now.UTC().Unix(), limit)
	if err != nil {
		return 0, 0, err
	}
	for i := range items {
		if ctx.Err() != nil {
			break
		}
		if _, sErr := SealItem(ctx, st, items[i], now); sErr != nil {
			failed++
			if rErr := st.MarkWORMQueueRetry(items[i].ID, sErr.Error(), now.UTC().Unix()); rErr != nil {
				return sealed, failed, rErr
			}
			continue
		}
		sealed++
	}
	return sealed, failed, nil
}
