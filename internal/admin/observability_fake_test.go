package admin

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
)

func (f *fakeDir) initObsMaps() {
	if f.obsSettings == nil {
		def := directory.DefaultObservabilitySettings()
		f.obsSettings = &def
	}
	if f.alertTargets == nil {
		f.alertTargets = map[int64]directory.AlertTarget{}
	}
	if f.alertRules == nil {
		f.alertRules = map[int64]directory.AlertRule{}
	}
}

func (f *fakeDir) GetObservabilitySettings() (directory.ObservabilitySettings, error) {
	if err := f.readErrs["GetObservabilitySettings"]; err != nil {
		return directory.ObservabilitySettings{}, err
	}
	f.initObsMaps()
	return *f.obsSettings, nil
}

func (f *fakeDir) SetObservabilitySettings(s directory.ObservabilitySettings) error {
	if s.OTELSampleRate < 0 || s.OTELSampleRate > 1 {
		return errors.New("otel_sample_rate out of bounds")
	}
	f.initObsMaps()
	s.MetricsBearerHash = f.obsSettings.MetricsBearerHash
	s.MetricsBearerPrefix = f.obsSettings.MetricsBearerPrefix
	s.OTELHeadersSet = s.OTELHeaders != ""
	s.UpdatedAt = time.Now().Unix()
	f.obsSettings = &s
	return nil
}

func (f *fakeDir) SetMetricsBearerTokenHash(hash, prefix string) error {
	f.initObsMaps()
	f.obsSettings.MetricsBearerHash = hash
	f.obsSettings.MetricsBearerPrefix = prefix
	f.obsSettings.UpdatedAt = time.Now().Unix()
	return nil
}

func (f *fakeDir) ClearMetricsBearerToken() error {
	f.initObsMaps()
	f.obsSettings.MetricsBearerHash = ""
	f.obsSettings.MetricsBearerPrefix = ""
	f.obsSettings.UpdatedAt = time.Now().Unix()
	return nil
}

func (f *fakeDir) ListAlertTargets() ([]directory.AlertTarget, error) {
	if err := f.readErrs["ListAlertTargets"]; err != nil {
		return nil, err
	}
	f.initObsMaps()
	out := make([]directory.AlertTarget, 0, len(f.alertTargets))
	for _, t := range f.alertTargets {
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b directory.AlertTarget) int {
		if a.ID < b.ID {
			return -1
		}
		return 1
	})
	return out, nil
}

func (f *fakeDir) GetAlertTarget(id int64) (directory.AlertTarget, bool, error) {
	f.initObsMaps()
	t, ok := f.alertTargets[id]
	return t, ok, nil
}

func (f *fakeDir) CreateAlertTarget(t directory.AlertTarget) (int64, error) {
	f.initObsMaps()
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" || t.Kind == "" {
		return 0, errors.New("name and kind required")
	}
	for _, cur := range f.alertTargets {
		if strings.EqualFold(cur.Name, t.Name) {
			return 0, errors.New("duplicate target name")
		}
	}
	f.nextAlertID++
	t.ID = f.nextAlertID
	t.SecretSet = t.Secret != ""
	t.CustomHeadersSet = t.CustomHeaders != ""
	t.CreatedAt = time.Now().Unix()
	t.UpdatedAt = t.CreatedAt
	f.alertTargets[t.ID] = t
	return t.ID, nil
}

func (f *fakeDir) UpdateAlertTarget(t directory.AlertTarget) (bool, error) {
	f.initObsMaps()
	cur, ok := f.alertTargets[t.ID]
	if !ok {
		return false, nil
	}
	if t.Secret == "" {
		t.Secret = cur.Secret
	}
	if t.CustomHeaders == "" {
		t.CustomHeaders = cur.CustomHeaders
	}
	t.SecretSet = t.Secret != ""
	t.CustomHeadersSet = t.CustomHeaders != ""
	t.CreatedAt = cur.CreatedAt
	t.UpdatedAt = time.Now().Unix()
	f.alertTargets[t.ID] = t
	return true, nil
}

func (f *fakeDir) DeleteAlertTarget(id int64) (bool, error) {
	f.initObsMaps()
	if _, ok := f.alertTargets[id]; !ok {
		return false, nil
	}
	delete(f.alertTargets, id)
	for rid, r := range f.alertRules {
		r.TargetIDs = slices.DeleteFunc(r.TargetIDs, func(x int64) bool { return x == id })
		f.alertRules[rid] = r
	}
	return true, nil
}

func (f *fakeDir) ListAlertRules() ([]directory.AlertRule, error) {
	if err := f.readErrs["ListAlertRules"]; err != nil {
		return nil, err
	}
	f.initObsMaps()
	out := make([]directory.AlertRule, 0, len(f.alertRules))
	for _, r := range f.alertRules {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b directory.AlertRule) int {
		if a.ID < b.ID {
			return -1
		}
		return 1
	})
	return out, nil
}

func (f *fakeDir) GetAlertRule(id int64) (directory.AlertRule, bool, error) {
	f.initObsMaps()
	r, ok := f.alertRules[id]
	return r, ok, nil
}

func (f *fakeDir) CreateAlertRule(r directory.AlertRule) (int64, error) {
	f.initObsMaps()
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || r.Metric == "" {
		return 0, errors.New("name and metric required")
	}
	f.nextAlertID++
	r.ID = f.nextAlertID
	if r.State == "" {
		r.State = "ok"
	}
	r.CreatedAt = time.Now().Unix()
	r.UpdatedAt = r.CreatedAt
	f.alertRules[r.ID] = r
	return r.ID, nil
}

func (f *fakeDir) UpdateAlertRule(r directory.AlertRule) (bool, error) {
	f.initObsMaps()
	cur, ok := f.alertRules[r.ID]
	if !ok {
		return false, nil
	}
	r.State = cur.State
	r.LastValue = cur.LastValue
	r.LastSummary = cur.LastSummary
	r.LastEvaluatedAt = cur.LastEvaluatedAt
	r.FiringSince = cur.FiringSince
	r.LastNotifiedAt = cur.LastNotifiedAt
	r.CreatedAt = cur.CreatedAt
	r.UpdatedAt = time.Now().Unix()
	f.alertRules[r.ID] = r
	return true, nil
}

func (f *fakeDir) DeleteAlertRule(id int64) (bool, error) {
	f.initObsMaps()
	if _, ok := f.alertRules[id]; !ok {
		return false, nil
	}
	delete(f.alertRules, id)
	return true, nil
}

func (f *fakeDir) UpdateAlertRuleState(id int64, state string, lastValue float64, summary string, evalAt, firingSince, lastNotified int64) error {
	f.initObsMaps()
	cur, ok := f.alertRules[id]
	if !ok {
		return nil
	}
	cur.State, cur.LastValue, cur.LastSummary = state, lastValue, summary
	cur.LastEvaluatedAt, cur.FiringSince, cur.LastNotifiedAt = evalAt, firingSince, lastNotified
	f.alertRules[id] = cur
	return nil
}

func (f *fakeDir) InsertAlertEvent(ev directory.AlertEvent) (int64, error) {
	f.initObsMaps()
	f.nextAlertID++
	ev.ID = f.nextAlertID
	if ev.OccurredAt == 0 {
		ev.OccurredAt = time.Now().Unix()
	}
	f.alertEvents = append(f.alertEvents, ev)
	return ev.ID, nil
}

func (f *fakeDir) ListAlertEvents(flt directory.AlertEventFilter) ([]directory.AlertEvent, error) {
	if err := f.readErrs["ListAlertEvents"]; err != nil {
		return nil, err
	}
	var out []directory.AlertEvent
	for i := len(f.alertEvents) - 1; i >= 0; i-- {
		ev := f.alertEvents[i]
		if flt.RuleID > 0 && ev.RuleID != flt.RuleID {
			continue
		}
		if flt.Status != "" && ev.Status != flt.Status {
			continue
		}
		out = append(out, ev)
		if flt.Limit > 0 && len(out) >= flt.Limit {
			break
		}
	}
	return out, nil
}

func (f *fakeDir) PruneAlertEventsBefore(cutoffUnix int64) (int64, error) {
	var kept []directory.AlertEvent
	var removed int64
	for _, ev := range f.alertEvents {
		if ev.OccurredAt < cutoffUnix {
			removed++
		} else {
			kept = append(kept, ev)
		}
	}
	f.alertEvents = kept
	return removed, nil
}

func (f *fakeDir) CountRecentLogEvents(_ context.Context, events []string, _ int64) (int64, error) {
	var total int64
	for _, ev := range events {
		total += f.recentLogCounts[ev]
	}
	return total, nil
}
