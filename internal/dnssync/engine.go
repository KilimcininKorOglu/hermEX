package dnssync

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/libdns/libdns"

	"hermex/internal/directory"
	"hermex/internal/tlscert/dns01"
)

type rrKey struct {
	FQDN string
	Type string
}

type existingIndex struct {
	byKey  map[rrKey][]libdns.Record
	byFQDN map[string][]string
}

// Reconcile compares desired DNS records against the provider zone state and
// optionally applies non-destructive updates when req.DryRun is false.
func Reconcile(ctx context.Context, req SyncRequest) (SyncPlan, error) {
	zone := normalizeDNSName(req.Zone)
	if zone == "" {
		zone = normalizeDNSName(req.Domain)
	}
	ttl := req.TTLSeconds
	if ttl <= 0 {
		ttl = directory.DefaultDNSSyncTTLSeconds
	}
	plan := SyncPlan{
		Domain:       normalizeDNSName(req.Domain),
		Zone:         zone,
		ProviderName: req.ProviderName,
		DryRun:       req.DryRun,
	}
	if req.Provider == nil {
		return plan, fmt.Errorf("dnssync: DNS provider is required")
	}
	groupSet := buildGroupSet(req.Groups)
	activeDesired, earlyDiffs := filterDesiredRecords(req.Desired, zone, groupSet, &plan)
	plan.Diffs = append(plan.Diffs, earlyDiffs...)
	existing, err := loadExistingRecords(ctx, req.Provider, zone, activeDesired)
	if err != nil {
		plan.ErrorCount++
		plan.ErrorMessage = err.Error()
		plan.Status = computeSyncStatus(&plan)
		return plan, err
	}
	idx := indexExistingRecords(zone, existing)
	mutations := evaluateDesiredRecords(zone, ttl, activeDesired, idx, &plan)
	if !req.DryRun && len(mutations) > 0 {
		applyMutations(ctx, req.Provider, zone, mutations, &plan)
	}
	plan.Status = computeSyncStatus(&plan)
	return plan, nil
}

func buildGroupSet(groups []string) map[string]bool {
	if len(groups) == 0 {
		groups = directory.DefaultDNSSyncGroups()
	}
	set := make(map[string]bool, len(groups))
	for i := range groups {
		g := strings.ToLower(strings.TrimSpace(groups[i]))
		if g != "" {
			set[g] = true
		}
	}
	return set
}

func filterDesiredRecords(desired []DesiredRecord, zone string, groupSet map[string]bool, plan *SyncPlan) ([]DesiredRecord, []RecordDiff) {
	var active []DesiredRecord
	var skipped []RecordDiff
	for i := range desired {
		rec := desired[i]
		if rec.Group == "" {
			rec.Group = ClassifyLabelGroup(rec.Label)
		}
		rec.Name = normalizeDNSName(rec.Name)
		rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
		diff, skip := classifySkipReason(rec, zone, groupSet, plan)
		if skip {
			skipped = append(skipped, diff)
			continue
		}
		active = append(active, rec)
	}
	return active, skipped
}

func classifySkipReason(rec DesiredRecord, zone string, groupSet map[string]bool, plan *SyncPlan) (RecordDiff, bool) {
	if !groupSet[rec.Group] {
		plan.SkippedCount++
		return RecordDiff{Label: rec.Label, Group: rec.Group, Name: rec.Name, Type: rec.Type, Expected: rec.Value, Action: ActionSkippedGroup, Message: "group disabled"}, true
	}
	if !supportedSyncType(rec.Type) {
		plan.SkippedCount++
		return RecordDiff{Label: rec.Label, Group: rec.Group, Name: rec.Name, Type: rec.Type, Expected: rec.Value, Action: ActionSkippedUnsupported, Message: "record type managed externally"}, true
	}
	if !InManagedZone(rec.Name, zone) {
		plan.OutOfZoneCount++
		return RecordDiff{Label: rec.Label, Group: rec.Group, Name: rec.Name, Type: rec.Type, Expected: rec.Value, Action: ActionOutOfZone, Message: "outside managed zone " + zone}, true
	}
	if IsPlaceholder(rec) {
		plan.SkippedCount++
		return RecordDiff{Label: rec.Label, Group: rec.Group, Name: rec.Name, Type: rec.Type, Expected: rec.Value, Action: ActionSkippedPlaceholder, Message: "placeholder value skipped"}, true
	}
	return RecordDiff{}, false
}

func loadExistingRecords(ctx context.Context, prov dns01.FullRecordProvider, zone string, desired []DesiredRecord) ([]libdns.Record, error) {
	if tg, ok := prov.(dns01.TargetedRecordGetter); ok {
		queries := buildTargetedQueries(desired)
		return tg.GetRecordsForNames(ctx, zone, queries)
	}
	return prov.GetRecords(ctx, zone)
}

func buildTargetedQueries(desired []DesiredRecord) []dns01.RecordQuery {
	out := make([]dns01.RecordQuery, 0, len(desired))
	for i := range desired {
		out = append(out, dns01.RecordQuery{Name: desired[i].Name, Type: desired[i].Type})
		if desired[i].Type == "CNAME" {
			out = append(out, dns01.RecordQuery{Name: desired[i].Name, Type: "A"})
			out = append(out, dns01.RecordQuery{Name: desired[i].Name, Type: "AAAA"})
		}
	}
	return out
}

func indexExistingRecords(zone string, recs []libdns.Record) existingIndex {
	idx := existingIndex{
		byKey:  make(map[rrKey][]libdns.Record),
		byFQDN: make(map[string][]string),
	}
	for i := range recs {
		rr := recs[i].RR()
		fqdn := libdnsRecordFQDN(zone, recs[i])
		typ := strings.ToUpper(strings.TrimSpace(rr.Type))
		k := rrKey{FQDN: fqdn, Type: typ}
		idx.byKey[k] = append(idx.byKey[k], recs[i])
		idx.byFQDN[fqdn] = append(idx.byFQDN[fqdn], typ)
	}
	return idx
}

type rrMutation struct {
	key       rrKey
	diffIndex int
	records   []libdns.Record
}

func evaluateDesiredRecords(zone string, ttl int, desired []DesiredRecord, idx existingIndex, plan *SyncPlan) []rrMutation {
	var muts []rrMutation
	for i := range desired {
		rec := desired[i]
		diff, mut := evaluateOneRecord(zone, ttl, rec, idx, plan)
		diffIdx := len(plan.Diffs)
		plan.Diffs = append(plan.Diffs, diff)
		if mut != nil {
			mut.diffIndex = diffIdx
			muts = append(muts, *mut)
		}
	}
	return muts
}

func evaluateOneRecord(zone string, ttl int, rec DesiredRecord, idx existingIndex, plan *SyncPlan) (RecordDiff, *rrMutation) {
	if hasCNAMEAddressConflict(rec, idx) {
		plan.ErrorCount++
		return RecordDiff{
			Label: rec.Label, Group: rec.Group, Name: rec.Name, Type: rec.Type,
			Expected: rec.Value, Action: ActionConflict,
			Message: "conflicting A/AAAA record exists at CNAME host; manual review required",
		}, nil
	}
	key := rrKey{FQDN: rec.Name, Type: rec.Type}
	existing := idx.byKey[key]
	if rec.Type == "TXT" {
		return evaluateTXTRecord(zone, ttl, rec, key, existing, plan)
	}
	return evaluateExactRecord(zone, ttl, rec, key, existing, plan)
}

func hasCNAMEAddressConflict(rec DesiredRecord, idx existingIndex) bool {
	if rec.Type != "CNAME" {
		return false
	}
	types := idx.byFQDN[rec.Name]
	for i := range types {
		if types[i] == "A" || types[i] == "AAAA" {
			return true
		}
	}
	return false
}

func evaluateTXTRecord(zone string, ttl int, rec DesiredRecord, key rrKey, existing []libdns.Record, plan *SyncPlan) (RecordDiff, *rrMutation) {
	prefix := managedTXTPrefix(rec.Label, rec.Name)
	wantVal := canonicalRecordValue("TXT", rec.Value)
	matched, preserved := partitionTXTRecords(existing, prefix, wantVal)
	actualJoined := strings.Join(matched, " | ")
	if len(matched) == 1 && matched[0] == wantVal {
		plan.InSyncCount++
		return RecordDiff{Label: rec.Label, Group: rec.Group, Name: rec.Name, Type: rec.Type, Expected: wantVal, Actual: actualJoined, Action: ActionInSync}, nil
	}
	action := ActionCreate
	if len(matched) > 0 {
		action = ActionUpdate
	}
	plan.DriftCount++
	setRecs := make([]libdns.Record, 0, len(preserved)+1)
	setRecs = append(setRecs, preserved...)
	targetRec := libdns.TXT{Name: relativeDNSName(rec.Name, zone), TTL: time.Duration(ttl) * time.Second, Text: wantVal}
	setRecs = append(setRecs, targetRec)
	diff := RecordDiff{Label: rec.Label, Group: rec.Group, Name: rec.Name, Type: rec.Type, Expected: wantVal, Actual: actualJoined, Action: action}
	return diff, &rrMutation{key: key, records: setRecs}
}

func partitionTXTRecords(existing []libdns.Record, prefix, wantVal string) (matched []string, preserved []libdns.Record) {
	lp := strings.ToLower(prefix)
	for i := range existing {
		val := strings.TrimSpace(existing[i].RR().Data)
		if isManagedTXTValue(val, lp, wantVal) {
			matched = append(matched, val)
			continue
		}
		preserved = append(preserved, existing[i])
	}
	return matched, preserved
}

func isManagedTXTValue(val, lowerPrefix, wantVal string) bool {
	if lowerPrefix != "" {
		return strings.HasPrefix(strings.ToLower(val), lowerPrefix)
	}
	return val == wantVal
}

func evaluateExactRecord(zone string, ttl int, rec DesiredRecord, key rrKey, existing []libdns.Record, plan *SyncPlan) (RecordDiff, *rrMutation) {
	wantVal := canonicalRecordValue(rec.Type, rec.Value)
	vals := make([]string, 0, len(existing))
	for i := range existing {
		vals = append(vals, canonicalRecordValue(rec.Type, existing[i].RR().Data))
	}
	actual := strings.Join(vals, " | ")
	if len(vals) == 1 && vals[0] == wantVal {
		plan.InSyncCount++
		return RecordDiff{Label: rec.Label, Group: rec.Group, Name: rec.Name, Type: rec.Type, Expected: wantVal, Actual: actual, Action: ActionInSync}, nil
	}
	lr, err := desiredToLibdnsRecord(zone, rec, ttl)
	if err != nil {
		plan.ErrorCount++
		return RecordDiff{Label: rec.Label, Group: rec.Group, Name: rec.Name, Type: rec.Type, Expected: wantVal, Actual: actual, Action: ActionError, Message: err.Error()}, nil
	}
	action := ActionCreate
	if len(vals) > 0 {
		action = ActionUpdate
	}
	plan.DriftCount++
	diff := RecordDiff{Label: rec.Label, Group: rec.Group, Name: rec.Name, Type: rec.Type, Expected: wantVal, Actual: actual, Action: action}
	return diff, &rrMutation{key: key, records: []libdns.Record{lr}}
}

func applyMutations(ctx context.Context, prov dns01.FullRecordProvider, zone string, muts []rrMutation, plan *SyncPlan) {
	for i := range muts {
		m := muts[i]
		if _, err := prov.SetRecords(ctx, zone, m.records); err != nil {
			plan.ErrorCount++
			plan.Diffs[m.diffIndex].Action = ActionError
			plan.Diffs[m.diffIndex].Message = err.Error()
			if plan.ErrorMessage == "" {
				plan.ErrorMessage = err.Error()
			}
			continue
		}
		plan.DriftCount--
		plan.AppliedCount++
		plan.Diffs[m.diffIndex].Action = ActionApplied
	}
}
