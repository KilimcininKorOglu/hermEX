package mta

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/quarantine"
	"hermex/internal/relay"
)

// ErrAVAlreadyDecided reports that an AV quarantine item is no longer in 'held' state.
var ErrAVAlreadyDecided = errors.New("quarantine item was already decided")

// ErrAVNotFound reports a missing AV quarantine item.
var ErrAVNotFound = errors.New("quarantine item not found")

// AVQuarantineDir is the directory capability required to inspect, read, and
// release antivirus-quarantined items. *directory.SQLDirectory satisfies it.
type AVQuarantineDir interface {
	GetQuarantine(id int64) (directory.QuarantineRecord, bool, error)
	DecideAVQuarantine(id int64, expectedStatus, newStatus, actor, reason string, when int64) (bool, error)
	GetQuarantinePayload(id int64) ([]byte, bool, error)
}

// ReadAVQuarantinePayload loads raw quarantined bytes from MariaDB when
// available, falling back to the legacy on-disk quarPath.
func ReadAVQuarantinePayload(dir AVQuarantineDir, quarPath func(int64) string, id int64) ([]byte, error) {
	if dir != nil {
		raw, found, err := dir.GetQuarantinePayload(id)
		if err != nil {
			return nil, err
		}
		if found {
			return raw, nil
		}
	}
	if quarPath == nil {
		return nil, fmt.Errorf("quarantine payload for id %d is unavailable", id)
	}
	// #nosec G304 -- quarPath derives from server DataDir and integer ID
	raw, err := os.ReadFile(quarPath(id))
	if err != nil {
		return nil, fmt.Errorf("read quarantine payload %d: %w", id, err)
	}
	return raw, nil
}

// PreviewAVQuarantine returns a script-free plain-text and metadata preview for id.
func PreviewAVQuarantine(dir AVQuarantineDir, quarPath func(int64) string, id int64) (quarantine.Preview, error) {
	raw, err := ReadAVQuarantinePayload(dir, quarPath, id)
	if err != nil {
		return quarantine.Preview{}, err
	}
	return quarantine.InspectRaw(raw), nil
}

// ReleaseAVQuarantine atomically transitions an AV quarantine item from 'held'
// to 'released', stamps Exchange/hermEX anti-loop release headers, and delivers
// directly to local mailboxes (and relays external targets via spool) without
// re-invoking antivirus quarantine scanning.
func ReleaseAVQuarantine(
	accounts directory.Accounts,
	spool *relay.Spool,
	fwd *Forwarding,
	dir AVQuarantineDir,
	quarPath func(int64) string,
	id int64,
	recipientsOverride []string,
	actor, reason string,
	when time.Time,
) (directory.QuarantineRecord, []string, error) {
	rec, raw, targets, err := loadHeldAVQuarantine(dir, quarPath, id, recipientsOverride)
	if err != nil {
		return directory.QuarantineRecord{}, nil, err
	}
	won, err := dir.DecideAVQuarantine(id, directory.AVStatusHeld, directory.AVStatusReleased, actor, reason, when.Unix())
	if err != nil {
		return directory.QuarantineRecord{}, nil, err
	}
	if !won {
		return directory.QuarantineRecord{}, nil, fmt.Errorf("%w: %d", ErrAVAlreadyDecided, id)
	}
	stamped := prependAVReleaseHeaders(raw, id, actor, when)
	if dErr := deliverReleasedAVPayload(accounts, spool, fwd, rec, targets, stamped, when); dErr != nil {
		return directory.QuarantineRecord{}, nil, dErr
	}
	markQuarantineReleasedFields(&rec, actor, reason, when)
	return rec, targets, nil
}

func loadHeldAVQuarantine(dir AVQuarantineDir, quarPath func(int64) string, id int64, recipientsOverride []string) (directory.QuarantineRecord, []byte, []string, error) {
	if dir == nil {
		return directory.QuarantineRecord{}, nil, nil, errors.New("av quarantine directory is nil")
	}
	rec, found, err := dir.GetQuarantine(id)
	if err != nil {
		return directory.QuarantineRecord{}, nil, nil, err
	}
	if !found {
		return directory.QuarantineRecord{}, nil, nil, fmt.Errorf("%w: %d", ErrAVNotFound, id)
	}
	if rec.Status != directory.AVStatusHeld {
		return directory.QuarantineRecord{}, nil, nil, fmt.Errorf("%w: status=%s", ErrAVAlreadyDecided, rec.Status)
	}
	raw, err := ReadAVQuarantinePayload(dir, quarPath, id)
	if err != nil {
		return directory.QuarantineRecord{}, nil, nil, err
	}
	targets := cleanReleaseTargets(recipientsOverride, rec.Recipients)
	if len(targets) == 0 {
		return directory.QuarantineRecord{}, nil, nil, errors.New("no valid recipients for quarantine release")
	}
	return rec, raw, targets, nil
}

func deliverReleasedAVPayload(accounts directory.Accounts, spool *relay.Spool, fwd *Forwarding, rec directory.QuarantineRecord, targets []string, stamped []byte, when time.Time) error {
	unresolved, err := Deliver(accounts, rec.MailFrom, targets, stamped, when)
	if err != nil {
		return err
	}
	if len(unresolved) == 0 || spool == nil {
		return nil
	}
	return relayReleasedExternal(accounts, spool, fwd, rec, unresolved, stamped, when)
}

func markQuarantineReleasedFields(rec *directory.QuarantineRecord, actor, reason string, when time.Time) {
	rec.Status = directory.AVStatusReleased
	rec.DecidedBy = actor
	rec.DecidedAt = when.Unix()
	rec.DecisionReason = reason
	if rec.ReleaseRequestStatus == directory.AVReqPending {
		rec.ReleaseRequestStatus = directory.AVReqApproved
	}
}

func cleanReleaseTargets(override, existing []string) []string {
	src := existing
	if len(override) > 0 {
		src = override
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(src))
	for _, r := range src {
		clean := strings.TrimSpace(oneLine(r))
		low := strings.ToLower(clean)
		if clean == "" || seen[low] {
			continue
		}
		seen[low] = true
		out = append(out, clean)
	}
	return out
}

func prependAVReleaseHeaders(raw []byte, id int64, actor string, when time.Time) []byte {
	hdr := fmt.Sprintf("X-Hermex-Quarantine-Released: id=%d; actor=%s; ts=%s\r\nX-Forefront-Antispam-Report: SFV:SKQ;\r\n",
		id, sanitizeHeaderToken(actor), when.UTC().Format(time.RFC3339))
	out := make([]byte, 0, len(hdr)+len(raw))
	out = append(out, hdr...)
	return append(out, raw...)
}

func sanitizeHeaderToken(s string) string {
	clean := oneLine(s)
	clean = strings.ReplaceAll(clean, ";", "_")
	if clean == "" {
		return "admin"
	}
	return clean
}

func relayReleasedExternal(accounts directory.Accounts, spool *relay.Spool, fwd *Forwarding, rec directory.QuarantineRecord, unresolved []string, stamped []byte, when time.Time) error {
	var external []string
	for _, addr := range unresolved {
		if ext, err := isRelayable(accounts, addr); err == nil && ext {
			external = append(external, addr)
		}
	}
	if len(external) == 0 {
		return nil
	}
	if rec.Direction != "outbound" && fwd != nil {
		dom := ""
		if parts := strings.Split(rec.MailFrom, "@"); len(parts) == 2 {
			dom = parts[1]
		}
		if len(rec.Recipients) > 0 {
			if p := strings.Split(rec.Recipients[0], "@"); len(p) == 2 {
				dom = p[1]
			}
		}
		envFrom := fwd.ReversePath(rec.MailFrom, dom, when)
		sealed := fwd.Seal(stamped, dom, when)
		return spool.EnqueueForward(envFrom, "", "", toDSNRecipients(external), sealed, when)
	}
	return spool.Enqueue(rec.MailFrom, external, stamped, when)
}
