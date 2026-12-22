package gitops

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"hermex/internal/directory"
)

var validEnvNameRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// EncodeYAML canonically sorts m and encodes it as deterministic YAML.
func EncodeYAML(m Manifest) ([]byte, error) {
	canon := Canonicalize(m)
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(canon); err != nil {
		if cErr := enc.Close(); cErr != nil {
			return nil, errors.Join(err, cErr)
		}
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncodeJSON canonically sorts m and encodes it as deterministic indented JSON.
func EncodeJSON(m Manifest) ([]byte, error) {
	canon := Canonicalize(m)
	raw, err := json.MarshalIndent(canon, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// SHA256Hex returns the lowercase hexadecimal SHA-256 digest of raw.
func SHA256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Decode parses a YAML or JSON manifest strictly, rejecting unknown fields and oversized inputs.
func Decode(raw []byte, format string) (Manifest, string, error) {
	if len(raw) > MaxManifestBytes {
		return Manifest{}, "", fmt.Errorf("gitops: manifest exceeds %d bytes", MaxManifestBytes)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return Manifest{}, "", errors.New("gitops: manifest is empty")
	}
	fmtName, err := detectFormat(trimmed, format)
	if err != nil {
		return Manifest{}, "", err
	}
	var m Manifest
	if fmtName == "json" {
		err = decodeStrictJSON(trimmed, &m)
	} else {
		err = decodeStrictYAML(trimmed, &m)
	}
	if err != nil {
		return Manifest{}, "", err
	}
	return Canonicalize(m), fmtName, nil
}

func detectFormat(trimmed []byte, format string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	switch f {
	case "yaml", "yml":
		return "yaml", nil
	case "json":
		return "json", nil
	case "":
		if trimmed[0] == '{' {
			return "json", nil
		}
		return "yaml", nil
	default:
		return "", fmt.Errorf("gitops: unsupported format %q (expected yaml or json)", format)
	}
}

func decodeStrictJSON(raw []byte, dst *Manifest) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("gitops: invalid JSON manifest: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("gitops: unexpected trailing data after JSON manifest")
	}
	return nil
}

func decodeStrictYAML(raw []byte, dst *Manifest) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("gitops: invalid YAML manifest: %w", err)
	}
	return nil
}

// Validate verifies apiVersion, kind, duplicate natural keys, enums, and env secret references.
func Validate(m Manifest, allowEnvSecrets bool) error {
	if m.APIVersion != APIVersion {
		return fmt.Errorf("gitops: unsupported apiVersion %q (expected %q)", m.APIVersion, APIVersion)
	}
	if m.Kind != Kind {
		return fmt.Errorf("gitops: unsupported kind %q (expected %q)", m.Kind, Kind)
	}
	if err := validateDomainsAndRules(m); err != nil {
		return err
	}
	if err := validateMRMAndRoles(m); err != nil {
		return err
	}
	if err := validatePolicySections(m); err != nil {
		return err
	}
	if err := validateWebhooks(m.Webhooks, allowEnvSecrets); err != nil {
		return err
	}
	return validateEgressPools(m.EgressPools)
}

func validatePolicySections(m Manifest) error {
	if err := validateIRM(m.IRM); err != nil {
		return err
	}
	if err := validateItemVersioning(m.ItemVersioning); err != nil {
		return err
	}
	if err := validateUserMCP(m.UserMCP); err != nil {
		return err
	}
	if err := validateJITAccess(m.JITAccess); err != nil {
		return err
	}
	return validateSecurityCenter(m.SecurityCenter)
}

func validateDomainsAndRules(m Manifest) error {
	seenDom := map[string]bool{}
	for i := range m.Domains {
		d := m.Domains[i]
		name := strings.ToLower(strings.TrimSpace(d.Name))
		if name == "" || seenDom[name] {
			return fmt.Errorf("gitops: invalid or duplicate domain %q", d.Name)
		}
		seenDom[name] = true
		if d.Status != 0 && d.Status != 1 {
			return fmt.Errorf("gitops: domain %q status must be 0 or 1", d.Name)
		}
		if d.SieveRuleMode != "" && !directory.ValidDomainSieveRuleMode(d.SieveRuleMode) {
			return fmt.Errorf("gitops: domain %q has invalid sieve_rule_mode %q", d.Name, d.SieveRuleMode)
		}
	}
	if err := validateUniqueKeys("transport_rules", m.TransportRules, transportRuleKey); err != nil {
		return err
	}
	return validateUniqueKeys("dlp_rules", m.DLPRules, dlpRuleKey)
}

func validateUniqueKeys[T any](section string, items []T, keyFn func(T) string) error {
	seen := map[string]bool{}
	for i := range items {
		k := keyFn(items[i])
		if k == "" || seen[k] {
			return fmt.Errorf("gitops: invalid or duplicate %s key %q", section, k)
		}
		seen[k] = true
	}
	return nil
}

func validateMRMAndRoles(m Manifest) error {
	if m.MRM != nil {
		if err := validateUniqueKeys("mrm.tags", m.MRM.Tags, func(t RetentionTagSpec) string { return strings.ToUpper(strings.TrimSpace(t.GUID)) }); err != nil {
			return err
		}
		if err := validateUniqueKeys("mrm.policies", m.MRM.Policies, func(p RetentionPolSpec) string { return strings.ToLower(strings.TrimSpace(p.Name)) }); err != nil {
			return err
		}
	}
	return validateUniqueKeys("rbac_roles", m.RBACRoles, func(r RBACRoleSpec) string { return strings.ToLower(strings.TrimSpace(r.Name)) })
}

func validateIRM(spec *IRMSpec) error {
	if spec == nil {
		return nil
	}
	return validateUniqueKeys("irm.templates", spec.Templates, func(t IRMTemplateSpec) string {
		return strings.ToLower(strings.TrimSpace(t.TemplateUUID))
	})
}

func validateItemVersioning(spec *ItemVersionSpec) error {
	if spec == nil {
		return nil
	}
	if spec.MaxRevisionsPerItem != 0 && (spec.MaxRevisionsPerItem < directory.MinMaxItemRevisions || spec.MaxRevisionsPerItem > directory.MaxMaxItemRevisions) {
		return fmt.Errorf("gitops: item_versioning.max_revisions_per_item must be between %d and %d", directory.MinMaxItemRevisions, directory.MaxMaxItemRevisions)
	}
	if spec.RetentionDays != 0 && (spec.RetentionDays < directory.MinItemVersionRetDays || spec.RetentionDays > directory.MaxItemVersionRetDays) {
		return fmt.Errorf("gitops: item_versioning.retention_days must be between %d and %d", directory.MinItemVersionRetDays, directory.MaxItemVersionRetDays)
	}
	return nil
}

func canonicalizeItemVersioning(spec ItemVersionSpec) ItemVersionSpec {
	if spec.MaxRevisionsPerItem == 0 {
		spec.MaxRevisionsPerItem = directory.DefaultMaxItemRevisions
	}
	if spec.RetentionDays == 0 {
		spec.RetentionDays = directory.DefaultItemVersionRetDays
	}
	return spec
}

func validateUserMCP(spec *UserMCPSpec) error {
	if spec == nil {
		return nil
	}
	if _, err := directory.NormalizeAndValidateUserMCPSettings(directory.UserMCPSettings{
		Enabled:            spec.Enabled,
		AllowSend:          spec.AllowSend,
		AllowShared:        spec.AllowShared,
		AllowPublicFolders: spec.AllowPublicFolders,
		RateLimitPerMin:    spec.RateLimitPerMin,
		MaxTokenTTLDays:    spec.MaxTokenTTLDays,
		MaxBodyBytes:       spec.MaxBodyBytes,
	}); err != nil {
		return fmt.Errorf("gitops: user_mcp settings out of bounds: %w", err)
	}
	return nil
}

func canonicalizeUserMCP(spec UserMCPSpec) UserMCPSpec {
	if spec.RateLimitPerMin == 0 {
		spec.RateLimitPerMin = directory.DefUserMCPRatePerMin
	}
	if spec.MaxTokenTTLDays == 0 {
		spec.MaxTokenTTLDays = directory.DefUserMCPMaxTTLDays
	}
	if spec.MaxBodyBytes == 0 {
		spec.MaxBodyBytes = directory.DefUserMCPMaxBodyBytes
	}
	return spec
}

func validateWebhooks(items []WebhookSpec, allowEnvSecrets bool) error {
	if err := validateUniqueKeys("webhooks", items, webhookKey); err != nil {
		return err
	}
	for i := range items {
		w := items[i]
		if err := validateEnvRef(w.Name, "secret_env", w.SecretEnv, allowEnvSecrets); err != nil {
			return err
		}
		if err := validateEnvRef(w.Name, "custom_headers_env", w.CustomHeadersEnv, allowEnvSecrets); err != nil {
			return err
		}
		if w.ScopeType != directory.WebhookScopeGlobal && w.ScopeType != directory.WebhookScopeDomain {
			return fmt.Errorf("gitops: webhook %q has invalid scope_type %q", w.Name, w.ScopeType)
		}
		if w.ScopeType == directory.WebhookScopeDomain && strings.TrimSpace(w.Domain) == "" {
			return fmt.Errorf("gitops: domain-scoped webhook %q requires domain", w.Name)
		}
	}
	return nil
}

func validateEnvRef(name, field, envName string, allowEnvSecrets bool) error {
	clean := strings.TrimSpace(envName)
	if clean == "" {
		return nil
	}
	if !allowEnvSecrets {
		return fmt.Errorf("gitops: webhook %q field %s is not allowed over REST/MCP", name, field)
	}
	if !validEnvNameRe.MatchString(clean) {
		return fmt.Errorf("gitops: webhook %q has invalid env var name %q", name, clean)
	}
	return nil
}

func validateEgressPools(pools []EgressPoolSpec) error {
	if err := validateUniqueKeys("egress_pools", pools, func(p EgressPoolSpec) string { return strings.ToLower(strings.TrimSpace(p.Name)) }); err != nil {
		return err
	}
	defaults := 0
	for i := range pools {
		if pools[i].IsDefault {
			defaults++
		}
		if err := validateUniqueKeys("egress_pool.ips", pools[i].IPs, func(ip EgressIPSpec) string { return strings.TrimSpace(ip.IP) }); err != nil {
			return err
		}
	}
	if defaults > 1 {
		return errors.New("gitops: at most one egress pool may be marked is_default=true")
	}
	return nil
}

// Canonicalize normalizes and deterministically sorts all slices inside m.
func Canonicalize(m Manifest) Manifest {
	m.APIVersion = strings.TrimSpace(m.APIVersion)
	m.Kind = strings.TrimSpace(m.Kind)
	if m.Domains != nil {
		m.Domains = canonicalizeDomains(m.Domains)
	}
	if m.TransportRules != nil {
		m.TransportRules = canonicalizeTransportRules(m.TransportRules)
	}
	if m.DLPRules != nil {
		m.DLPRules = canonicalizeDLPRules(m.DLPRules)
	}
	if m.MRM != nil {
		cp := canonicalizeMRM(*m.MRM)
		m.MRM = &cp
	}
	canonicalizeGovernance(&m)
	if m.RBACRoles != nil {
		m.RBACRoles = canonicalizeRoles(m.RBACRoles)
	}
	if m.Webhooks != nil {
		m.Webhooks = canonicalizeWebhooks(m.Webhooks)
	}
	if m.EgressPools != nil {
		m.EgressPools = canonicalizeEgressPools(m.EgressPools)
	}
	return m
}

func canonicalizeGovernance(m *Manifest) {
	if m.IRM != nil {
		cp := canonicalizeIRM(*m.IRM)
		m.IRM = &cp
	}
	if m.ItemVersioning != nil {
		cp := canonicalizeItemVersioning(*m.ItemVersioning)
		m.ItemVersioning = &cp
	}
	if m.UserMCP != nil {
		cp := canonicalizeUserMCP(*m.UserMCP)
		m.UserMCP = &cp
	}
	if m.JITAccess != nil {
		cp := canonicalizeJITAccess(*m.JITAccess)
		m.JITAccess = &cp
	}
	if m.SecurityCenter != nil {
		cp := canonicalizeSecurityCenter(*m.SecurityCenter)
		m.SecurityCenter = &cp
	}
}

func validateSecurityCenter(spec *SecurityCenterSpec) error {
	if spec == nil {
		return nil
	}
	if _, err := directory.NormalizeAndValidateSecurityCenterSettings(directory.SecurityCenterSettings{
		Enabled:                 spec.Enabled,
		GeoIPMMDBPath:           spec.GeoIPMMDBPath,
		AlertEmailEnabled:       spec.AlertEmailEnabled,
		SuspiciousFailThreshold: spec.SuspiciousFailThreshold,
		SuspiciousWindowMin:     spec.SuspiciousWindowMin,
		RetentionDays:           spec.RetentionDays,
		DedupWindowSec:          spec.DedupWindowSec,
	}); err != nil {
		return fmt.Errorf("gitops: security_center settings out of bounds: %w", err)
	}
	return nil
}

func canonicalizeSecurityCenter(spec SecurityCenterSpec) SecurityCenterSpec {
	norm, err := directory.NormalizeAndValidateSecurityCenterSettings(directory.SecurityCenterSettings{
		Enabled:                 spec.Enabled,
		GeoIPMMDBPath:           spec.GeoIPMMDBPath,
		AlertEmailEnabled:       spec.AlertEmailEnabled,
		SuspiciousFailThreshold: spec.SuspiciousFailThreshold,
		SuspiciousWindowMin:     spec.SuspiciousWindowMin,
		RetentionDays:           spec.RetentionDays,
		DedupWindowSec:          spec.DedupWindowSec,
	})
	if err != nil {
		return spec
	}
	return SecurityCenterSpec{
		Enabled:                 norm.Enabled,
		GeoIPMMDBPath:           norm.GeoIPMMDBPath,
		AlertEmailEnabled:       norm.AlertEmailEnabled,
		SuspiciousFailThreshold: norm.SuspiciousFailThreshold,
		SuspiciousWindowMin:     norm.SuspiciousWindowMin,
		RetentionDays:           norm.RetentionDays,
		DedupWindowSec:          norm.DedupWindowSec,
	}
}

func validateJITAccess(spec *JITAccessSpec) error {
	if spec == nil {
		return nil
	}
	if _, err := directory.NormalizeAndValidateJITSettings(directory.JITAccessSettings{
		Enabled:            spec.Enabled,
		DefaultDurationMin: spec.DefaultDurationMin,
		MaxDurationMin:     spec.MaxDurationMin,
		MinReasonLen:       spec.MinReasonLen,
		RequireApproval:    spec.RequireApproval,
		NotifyEnabled:      spec.NotifyEnabled,
		AllowedPermissions: spec.AllowedPermissions,
	}); err != nil {
		return fmt.Errorf("gitops: jit_access settings out of bounds: %w", err)
	}
	return nil
}

func canonicalizeJITAccess(spec JITAccessSpec) JITAccessSpec {
	norm, err := directory.NormalizeAndValidateJITSettings(directory.JITAccessSettings{
		Enabled:            spec.Enabled,
		DefaultDurationMin: spec.DefaultDurationMin,
		MaxDurationMin:     spec.MaxDurationMin,
		MinReasonLen:       spec.MinReasonLen,
		RequireApproval:    spec.RequireApproval,
		NotifyEnabled:      spec.NotifyEnabled,
		AllowedPermissions: spec.AllowedPermissions,
	})
	if err != nil {
		return spec
	}
	spec.DefaultDurationMin = norm.DefaultDurationMin
	spec.MaxDurationMin = norm.MaxDurationMin
	spec.MinReasonLen = norm.MinReasonLen
	spec.AllowedPermissions = norm.AllowedPermissions
	return spec
}

func canonicalizeDomains(in []DomainSpec) []DomainSpec {
	out := make([]DomainSpec, len(in))
	copy(out, in)
	for i := range out {
		out[i].Name = strings.ToLower(strings.TrimSpace(out[i].Name))
		out[i].Org = strings.TrimSpace(out[i].Org)
		out[i].SieveRuleMode = strings.ToLower(strings.TrimSpace(out[i].SieveRuleMode))
		out[i].CatchAll = strings.ToLower(strings.TrimSpace(out[i].CatchAll))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func canonicalizeTransportRules(in []TransportRuleSpec) []TransportRuleSpec {
	out := make([]TransportRuleSpec, len(in))
	copy(out, in)
	for i := range out {
		out[i].Name = strings.TrimSpace(out[i].Name)
		out[i].ScopeType = strings.ToLower(strings.TrimSpace(out[i].ScopeType))
		out[i].ScopeTarget = strings.ToLower(strings.TrimSpace(out[i].ScopeTarget))
		out[i].Direction = strings.ToLower(strings.TrimSpace(out[i].Direction))
	}
	sort.Slice(out, func(i, j int) bool { return transportRuleKey(out[i]) < transportRuleKey(out[j]) })
	return out
}

func canonicalizeDLPRules(in []DLPRuleSpec) []DLPRuleSpec {
	out := make([]DLPRuleSpec, len(in))
	copy(out, in)
	for i := range out {
		out[i].Name = strings.TrimSpace(out[i].Name)
		out[i].ScopeType = strings.ToLower(strings.TrimSpace(out[i].ScopeType))
		out[i].ScopeTarget = strings.ToLower(strings.TrimSpace(out[i].ScopeTarget))
		out[i].Direction = strings.ToLower(strings.TrimSpace(out[i].Direction))
		out[i].Action = strings.ToLower(strings.TrimSpace(out[i].Action))
		out[i].NotifyEmails = sortedUniqueLower(out[i].NotifyEmails)
		out[i].Moderators = sortedUniqueLower(out[i].Moderators)
	}
	sort.Slice(out, func(i, j int) bool { return dlpRuleKey(out[i]) < dlpRuleKey(out[j]) })
	return out
}

func canonicalizeMRM(m MRMSpec) MRMSpec {
	if m.Tags != nil {
		tags := make([]RetentionTagSpec, len(m.Tags))
		copy(tags, m.Tags)
		for i := range tags {
			tags[i].GUID = strings.ToUpper(strings.TrimSpace(tags[i].GUID))
			tags[i].Name = strings.TrimSpace(tags[i].Name)
		}
		sort.Slice(tags, func(i, j int) bool { return tags[i].GUID < tags[j].GUID })
		m.Tags = tags
	}
	if m.Policies != nil {
		pols := make([]RetentionPolSpec, len(m.Policies))
		copy(pols, m.Policies)
		for i := range pols {
			pols[i].Name = strings.TrimSpace(pols[i].Name)
			pols[i].TagGUIDs = sortedUniqueUpper(pols[i].TagGUIDs)
		}
		sort.Slice(pols, func(i, j int) bool { return strings.ToLower(pols[i].Name) < strings.ToLower(pols[j].Name) })
		m.Policies = pols
	}
	return m
}

func canonicalizeIRM(spec IRMSpec) IRMSpec {
	if spec.Settings != nil {
		st := *spec.Settings
		st.ExternalPolicy = strings.ToLower(strings.TrimSpace(st.ExternalPolicy))
		if st.ExternalPolicy == "" {
			st.ExternalPolicy = directory.IRMExternalAllowHeaders
		}
		st.WatermarkText = strings.TrimSpace(st.WatermarkText)
		if st.WatermarkText == "" {
			st.WatermarkText = directory.DefaultIRMWatermarkText
		}
		if st.WatermarkOpacity == 0 {
			st.WatermarkOpacity = directory.DefaultIRMWatermarkOpacity
		}
		spec.Settings = &st
	}
	if spec.Templates != nil {
		tpls := make([]IRMTemplateSpec, len(spec.Templates))
		copy(tpls, spec.Templates)
		for i := range tpls {
			tpls[i].TemplateUUID = strings.ToLower(strings.TrimSpace(tpls[i].TemplateUUID))
			tpls[i].Name = strings.TrimSpace(tpls[i].Name)
			tpls[i].Description = strings.TrimSpace(tpls[i].Description)
			tpls[i].WatermarkText = strings.TrimSpace(tpls[i].WatermarkText)
		}
		sort.Slice(tpls, func(i, j int) bool { return tpls[i].TemplateUUID < tpls[j].TemplateUUID })
		spec.Templates = tpls
	}
	return spec
}

func canonicalizeRoles(in []RBACRoleSpec) []RBACRoleSpec {
	out := make([]RBACRoleSpec, len(in))
	copy(out, in)
	for i := range out {
		out[i].Name = strings.TrimSpace(out[i].Name)
		out[i].Members = sortedUniqueLower(out[i].Members)
		perms := make([]RolePermissionSpec, len(out[i].Permissions))
		copy(perms, out[i].Permissions)
		sort.Slice(perms, func(a, b int) bool {
			return perms[a].Name+"\x00"+perms[a].Params < perms[b].Name+"\x00"+perms[b].Params
		})
		out[i].Permissions = perms
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func canonicalizeWebhooks(in []WebhookSpec) []WebhookSpec {
	out := make([]WebhookSpec, len(in))
	copy(out, in)
	for i := range out {
		out[i].Name = strings.TrimSpace(out[i].Name)
		out[i].ScopeType = strings.ToLower(strings.TrimSpace(out[i].ScopeType))
		out[i].Domain = strings.ToLower(strings.TrimSpace(out[i].Domain))
		out[i].Events = sortedUniqueTrim(out[i].Events)
		if out[i].MaxAttempts == 0 {
			out[i].MaxAttempts = directory.DefaultWebhookMaxAttempts
		}
	}
	sort.Slice(out, func(i, j int) bool { return webhookKey(out[i]) < webhookKey(out[j]) })
	return out
}

func canonicalizeEgressPools(in []EgressPoolSpec) []EgressPoolSpec {
	out := make([]EgressPoolSpec, len(in))
	copy(out, in)
	for i := range out {
		out[i].Name = strings.TrimSpace(out[i].Name)
		out[i].AssignedOrgs = sortedUniqueTrim(out[i].AssignedOrgs)
		ips := make([]EgressIPSpec, len(out[i].IPs))
		copy(ips, out[i].IPs)
		for j := range ips {
			ips[j].IP = strings.TrimSpace(ips[j].IP)
			if ips[j].Weight == 0 {
				ips[j].Weight = 100
			}
			if ips[j].WarmupProfile == "" {
				ips[j].WarmupProfile = directory.WarmupProfileStandard
			}
			if ips[j].WarmupErrorThresholdPct == 0 {
				ips[j].WarmupErrorThresholdPct = 25
			}
		}
		sort.Slice(ips, func(a, b int) bool { return ips[a].IP < ips[b].IP })
		out[i].IPs = ips
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func sortedUniqueTrim(in []string) []string {
	return sortedUniqueMap(in, strings.TrimSpace)
}

func sortedUniqueLower(in []string) []string {
	return sortedUniqueMap(in, func(s string) string { return strings.ToLower(strings.TrimSpace(s)) })
}

func sortedUniqueUpper(in []string) []string {
	return sortedUniqueMap(in, func(s string) string { return strings.ToUpper(strings.TrimSpace(s)) })
}

func sortedUniqueMap(in []string, fn func(string) string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for i := range in {
		v := fn(in[i])
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func transportRuleKey(r TransportRuleSpec) string {
	return strings.ToLower(strings.TrimSpace(r.ScopeType)) + ":" + strings.ToLower(strings.TrimSpace(r.ScopeTarget)) + ":" + strings.ToLower(strings.TrimSpace(r.Name))
}

func dlpRuleKey(r DLPRuleSpec) string {
	return strings.ToLower(strings.TrimSpace(r.ScopeType)) + ":" + strings.ToLower(strings.TrimSpace(r.ScopeTarget)) + ":" + strings.ToLower(strings.TrimSpace(r.Name))
}

func webhookKey(w WebhookSpec) string {
	return strings.ToLower(strings.TrimSpace(w.ScopeType)) + ":" + strings.ToLower(strings.TrimSpace(w.Domain)) + ":" + strings.ToLower(strings.TrimSpace(w.Name))
}
