package gitops

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// Diff compares current live state against desired manifest (only for sections
// populated in desired) and returns a deterministic Plan.
func Diff(current, desired Manifest, prune bool) Plan {
	cur := Canonicalize(current)
	des := Canonicalize(desired)
	var p Plan
	diffAntispam(&p, cur.Antispam, des.Antispam)
	diffDomains(&p, cur.Domains, des.Domains)
	diffSlice(&p, "transport_rules", cur.TransportRules, des.TransportRules, transportRuleKey, prune, nil)
	diffSlice(&p, "dlp_rules", cur.DLPRules, des.DLPRules, dlpRuleKey, prune, nil)
	diffMRM(&p, cur.MRM, des.MRM, prune)
	diffIRM(&p, cur.IRM, des.IRM, prune)
	diffItemVersioning(&p, cur.ItemVersioning, des.ItemVersioning)
	diffUserMCP(&p, cur.UserMCP, des.UserMCP)
	diffJITAccess(&p, cur.JITAccess, des.JITAccess)
	diffSecurityCenter(&p, cur.SecurityCenter, des.SecurityCenter)
	diffSlice(&p, "rbac_roles", cur.RBACRoles, des.RBACRoles, func(r RBACRoleSpec) string { return strings.ToLower(r.Name) }, prune, nil)
	diffWebhooks(&p, cur.Webhooks, des.Webhooks, prune)
	diffSlice(&p, "egress_pools", cur.EgressPools, des.EgressPools, func(ep EgressPoolSpec) string { return strings.ToLower(ep.Name) }, prune, nil)
	return p
}

func recordChange(p *Plan, c Change) {
	p.Changes = append(p.Changes, c)
	switch c.Action {
	case ActionCreate:
		p.Creates++
	case ActionUpdate:
		p.Updates++
	case ActionDelete:
		p.Deletes++
	case ActionUnmanaged:
		p.Unmanaged++
	}
}

func diffAntispam(p *Plan, cur, des *AntispamSpec) {
	if des == nil {
		return
	}
	if cur == nil {
		recordChange(p, Change{Section: "antispam", Key: "global", Action: ActionCreate})
		return
	}
	if fields := compareStructFields(*cur, *des); len(fields) > 0 {
		recordChange(p, Change{Section: "antispam", Key: "global", Action: ActionUpdate, Fields: fields})
	}
}

func diffDomains(p *Plan, cur, des []DomainSpec) {
	if des == nil {
		return
	}
	curMap := indexBy(cur, func(d DomainSpec) string { return d.Name })
	desMap := indexBy(des, func(d DomainSpec) string { return d.Name })
	for _, k := range sortedKeys(desMap) {
		c, ok := curMap[k]
		if !ok {
			recordChange(p, Change{Section: "domains", Key: k, Action: ActionCreate})
			continue
		}
		desDom := desMap[k]
		if desDom.MobileConfigEnabled == nil {
			desDom.MobileConfigEnabled = c.MobileConfigEnabled
		}
		if desDom.LDAPSRVEnabled == nil {
			desDom.LDAPSRVEnabled = c.LDAPSRVEnabled
		}
		if fields := compareStructFields(c, desDom); len(fields) > 0 {
			recordChange(p, Change{Section: "domains", Key: k, Action: ActionUpdate, Fields: fields})
		}
	}
	for _, k := range sortedKeys(curMap) {
		if _, ok := desMap[k]; !ok {
			recordChange(p, Change{Section: "domains", Key: k, Action: ActionUnmanaged, Reason: "domains are never auto-deleted"})
		}
	}
}

func diffMRM(p *Plan, cur, des *MRMSpec, prune bool) {
	if des == nil {
		return
	}
	if des.Settings != nil {
		if cur == nil || cur.Settings == nil {
			recordChange(p, Change{Section: "mrm.settings", Key: "global", Action: ActionCreate})
		} else if fields := compareStructFields(*cur.Settings, *des.Settings); len(fields) > 0 {
			recordChange(p, Change{Section: "mrm.settings", Key: "global", Action: ActionUpdate, Fields: fields})
		}
	}
	var curTags []RetentionTagSpec
	var curPols []RetentionPolSpec
	if cur != nil {
		curTags = cur.Tags
		curPols = cur.Policies
	}
	diffSlice(p, "mrm.tags", curTags, des.Tags, func(t RetentionTagSpec) string { return t.GUID }, prune, func(t RetentionTagSpec) string {
		if t.IsSystem {
			return "system retention tags are protected"
		}
		return ""
	})
	diffSlice(p, "mrm.policies", curPols, des.Policies, func(pol RetentionPolSpec) string { return strings.ToLower(pol.Name) }, prune, nil)
}

func diffIRM(p *Plan, cur, des *IRMSpec, prune bool) {
	if des == nil {
		return
	}
	if des.Settings != nil {
		if cur == nil || cur.Settings == nil {
			recordChange(p, Change{Section: "irm.settings", Key: "global", Action: ActionCreate})
		} else if fields := compareStructFields(*cur.Settings, *des.Settings); len(fields) > 0 {
			recordChange(p, Change{Section: "irm.settings", Key: "global", Action: ActionUpdate, Fields: fields})
		}
	}
	var curTpls []IRMTemplateSpec
	if cur != nil {
		curTpls = cur.Templates
	}
	diffSlice(p, "irm.templates", curTpls, des.Templates, func(t IRMTemplateSpec) string { return strings.ToLower(t.TemplateUUID) }, prune, func(t IRMTemplateSpec) string {
		if t.IsBuiltin {
			return "built-in IRM templates are protected"
		}
		return ""
	})
}

func diffItemVersioning(p *Plan, cur, des *ItemVersionSpec) {
	if des == nil {
		return
	}
	if cur == nil {
		recordChange(p, Change{Section: "item_versioning", Key: "global", Action: ActionCreate})
		return
	}
	if fields := compareStructFields(*cur, *des); len(fields) > 0 {
		recordChange(p, Change{Section: "item_versioning", Key: "global", Action: ActionUpdate, Fields: fields})
	}
}

func diffUserMCP(p *Plan, cur, des *UserMCPSpec) {
	if des == nil {
		return
	}
	if cur == nil {
		recordChange(p, Change{Section: "user_mcp", Key: "global", Action: ActionCreate})
		return
	}
	if fields := compareStructFields(*cur, *des); len(fields) > 0 {
		recordChange(p, Change{Section: "user_mcp", Key: "global", Action: ActionUpdate, Fields: fields})
	}
}

func diffJITAccess(p *Plan, cur, des *JITAccessSpec) {
	if des == nil {
		return
	}
	if cur == nil {
		recordChange(p, Change{Section: "jit_access", Key: "global", Action: ActionCreate})
		return
	}
	if fields := compareStructFields(*cur, *des); len(fields) > 0 {
		recordChange(p, Change{Section: "jit_access", Key: "global", Action: ActionUpdate, Fields: fields})
	}
}

func diffSecurityCenter(p *Plan, cur, des *SecurityCenterSpec) {
	if des == nil {
		return
	}
	if cur == nil {
		recordChange(p, Change{Section: "security_center", Key: "global", Action: ActionCreate})
		return
	}
	if fields := compareStructFields(*cur, *des); len(fields) > 0 {
		recordChange(p, Change{Section: "security_center", Key: "global", Action: ActionUpdate, Fields: fields})
	}
}

func diffWebhooks(p *Plan, cur, des []WebhookSpec, prune bool) {
	if des == nil {
		return
	}
	normCur := make([]WebhookSpec, len(cur))
	for i := range cur {
		normCur[i] = stripWebhookSecretMeta(cur[i])
	}
	normDes := make([]WebhookSpec, len(des))
	for i := range des {
		normDes[i] = stripWebhookSecretMeta(des[i])
	}
	diffSlice(p, "webhooks", normCur, normDes, webhookKey, prune, nil)
}

func stripWebhookSecretMeta(w WebhookSpec) WebhookSpec {
	w.SecretConfigured = false
	w.SecretEnv = ""
	w.CustomHeadersEnv = ""
	return w
}

func diffSlice[T any](p *Plan, section string, cur, des []T, keyFn func(T) string, prune bool, protectFn func(T) string) {
	if des == nil {
		return
	}
	curMap := indexBy(cur, keyFn)
	desMap := indexBy(des, keyFn)
	for _, k := range sortedKeys(desMap) {
		c, ok := curMap[k]
		if !ok {
			recordChange(p, Change{Section: section, Key: k, Action: ActionCreate})
			continue
		}
		if fields := compareStructFields(c, desMap[k]); len(fields) > 0 {
			recordChange(p, Change{Section: section, Key: k, Action: ActionUpdate, Fields: fields})
		}
	}
	for _, k := range sortedKeys(curMap) {
		if _, ok := desMap[k]; ok {
			continue
		}
		if !prune {
			recordChange(p, Change{Section: section, Key: k, Action: ActionUnmanaged, Reason: "prune disabled"})
			continue
		}
		if protectFn != nil {
			if reason := protectFn(curMap[k]); reason != "" {
				recordChange(p, Change{Section: section, Key: k, Action: ActionUnmanaged, Reason: reason})
				continue
			}
		}
		recordChange(p, Change{Section: section, Key: k, Action: ActionDelete})
	}
}

func indexBy[T any](items []T, keyFn func(T) string) map[string]T {
	out := make(map[string]T, len(items))
	for i := range items {
		out[keyFn(items[i])] = items[i]
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func compareStructFields(cur, des any) []FieldDiff {
	cm := toJSONMap(cur)
	dm := toJSONMap(des)
	seen := map[string]bool{}
	for k := range cm {
		seen[k] = true
	}
	for k := range dm {
		seen[k] = true
	}
	keys := sortedKeys(seen)
	var out []FieldDiff
	for _, k := range keys {
		if !reflect.DeepEqual(cm[k], dm[k]) {
			out = append(out, FieldDiff{Field: k, Before: cm[k], After: dm[k]})
		}
	}
	return out
}

func toJSONMap(v any) map[string]any {
	raw, err := json.Marshal(v)
	if err != nil {
		return map[string]any{}
	}
	out := map[string]any{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{}
	}
	return out
}

type planTextWriter struct {
	b   strings.Builder
	err error
}

func (w *planTextWriter) printf(format string, args ...any) {
	if _, err := fmt.Fprintf(&w.b, format, args...); err != nil && w.err == nil {
		w.err = err
	}
}

func (w *planTextWriter) writeByte(c byte) {
	if err := w.b.WriteByte(c); err != nil && w.err == nil {
		w.err = err
	}
}

// FormatPlanText renders a concise line-by-line diff summary for CLI/CI output.
func FormatPlanText(p Plan) string {
	if len(p.Changes) == 0 {
		return "No changes detected. Configuration is in sync.\n"
	}
	var w planTextWriter
	for i := range p.Changes {
		c := p.Changes[i]
		w.printf("%s %s/%s", markerForAction(c.Action), c.Section, c.Key)
		if c.Reason != "" {
			w.printf(" (%s)", c.Reason)
		}
		w.writeByte('\n')
		for j := range c.Fields {
			f := c.Fields[j]
			w.printf("  ~ %s: %s -> %s\n", f.Field, fmtAny(f.Before), fmtAny(f.After))
		}
	}
	w.printf("Summary: %d create, %d update, %d delete, %d unmanaged\n", p.Creates, p.Updates, p.Deletes, p.Unmanaged)
	if w.err != nil {
		return fmt.Sprintf("format error: %v\n", w.err)
	}
	return w.b.String()
}

func markerForAction(action string) string {
	switch action {
	case ActionCreate:
		return "+"
	case ActionUpdate:
		return "~"
	case ActionDelete:
		return "-"
	default:
		return "?"
	}
}
