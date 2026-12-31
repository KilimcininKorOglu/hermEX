package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	mysqldriver "github.com/go-sql-driver/mysql"
)

// SafeReloadFields lists config.json keys that may be applied in-process on SIGHUP
// without restarting the daemon.
var SafeReloadFields = []string{
	"log_level",
	"tls_cert",
	"tls_key",
	"read_replica_dsn",
}

// ValidLogLevel reports whether level is empty or one of debug, info, warn, error.
func ValidLogLevel(level string) bool {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "debug", "info", "warn", "error":
		return true
	default:
		return false
	}
}

// NormalizeLogLevel returns the canonical lowercase log level, defaulting empty to "info".
func NormalizeLogLevel(level string) string {
	v := strings.ToLower(strings.TrimSpace(level))
	if v == "" {
		return "info"
	}
	return v
}

func (c *Config) checkReloadable() error {
	if !ValidLogLevel(c.LogLevel) {
		return fmt.Errorf("config: invalid log_level %q (want debug, info, warn, or error)", c.LogLevel)
	}
	if err := validateTLSPair(c.TLSCert, c.TLSKey); err != nil {
		return err
	}
	return validateReadReplicaDSN(c.ReadReplicaDSN)
}

func validateTLSPair(certPath, keyPath string) error {
	cEmpty := strings.TrimSpace(certPath) == ""
	kEmpty := strings.TrimSpace(keyPath) == ""
	if cEmpty != kEmpty {
		return fmt.Errorf("config: tls_cert and tls_key must both be set or both be empty")
	}
	return nil
}

func validateReadReplicaDSN(dsn string) error {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return nil
	}
	if _, err := mysqldriver.ParseDSN(trimmed); err != nil {
		return fmt.Errorf("config: invalid read_replica_dsn: %w", err)
	}
	return nil
}

// ReloadResult summarizes a non-destructive SIGHUP reload attempt.
type ReloadResult struct {
	Config          *Config
	ChangedSafe     []string
	RestartRequired []string
}

// Reload reads path, validates it, merges only safe reloadable fields onto a copy
// of current, and reports any changed keys that require a full daemon restart.
// Secrets and raw DSN values are never included in the returned field name lists.
func Reload(path string, current *Config) (ReloadResult, error) {
	parsed, err := Load(path)
	if err != nil {
		return ReloadResult{}, err
	}
	merged := cloneConfig(current)
	changedSafe := applySafeReloadFields(&merged, parsed)
	restartReq, err := diffRestartRequired(current, parsed)
	if err != nil {
		return ReloadResult{}, err
	}
	return ReloadResult{
		Config:          &merged,
		ChangedSafe:     changedSafe,
		RestartRequired: restartReq,
	}, nil
}

func cloneConfig(src *Config) Config {
	if src == nil {
		return Config{}
	}
	cp := *src
	if src.DataPartitions != nil {
		cp.DataPartitions = append([]string(nil), src.DataPartitions...)
	}
	if src.HealthAddrs != nil {
		cp.HealthAddrs = make(map[string]string, len(src.HealthAddrs))
		for k, v := range src.HealthAddrs {
			cp.HealthAddrs[k] = v
		}
	}
	if src.ProxyProtocolTrustedProxies != nil {
		cp.ProxyProtocolTrustedProxies = append([]string(nil), src.ProxyProtocolTrustedProxies...)
	}
	if src.LegacyHealthTargets != nil {
		cp.LegacyHealthTargets = append([]HealthTarget(nil), src.LegacyHealthTargets...)
	}
	if src.NodeID != nil {
		id := *src.NodeID
		cp.NodeID = &id
	}
	return cp
}

func applySafeReloadFields(dst, next *Config) []string {
	var changed []string
	curLvl := NormalizeLogLevel(dst.LogLevel)
	nextLvl := NormalizeLogLevel(next.LogLevel)
	if curLvl != nextLvl {
		dst.LogLevel = nextLvl
		changed = append(changed, "log_level")
	}
	if dst.TLSCert != next.TLSCert {
		dst.TLSCert = next.TLSCert
		changed = append(changed, "tls_cert")
	}
	if dst.TLSKey != next.TLSKey {
		dst.TLSKey = next.TLSKey
		changed = append(changed, "tls_key")
	}
	curRep := strings.TrimSpace(dst.ReadReplicaDSN)
	nextRep := strings.TrimSpace(next.ReadReplicaDSN)
	if curRep != nextRep {
		dst.ReadReplicaDSN = nextRep
		changed = append(changed, "read_replica_dsn")
	}
	sort.Strings(changed)
	return changed
}

func diffRestartRequired(cur, next *Config) ([]string, error) {
	if cur == nil {
		return nil, nil
	}
	cm, err := configJSONMap(cur)
	if err != nil {
		return nil, err
	}
	nm, err := configJSONMap(next)
	if err != nil {
		return nil, err
	}
	safe := map[string]bool{
		"log_level":        true,
		"tls_cert":         true,
		"tls_key":          true,
		"read_replica_dsn": true,
	}
	seen := map[string]bool{}
	var diff []string
	diff = appendChangedKeys(diff, seen, cm, nm, safe)
	diff = appendChangedKeys(diff, seen, nm, cm, safe)
	sort.Strings(diff)
	return diff, nil
}

func appendChangedKeys(diff []string, seen map[string]bool, primary, other map[string]any, safe map[string]bool) []string {
	for k := range primary {
		if safe[k] || seen[k] {
			continue
		}
		seen[k] = true
		if !reflect.DeepEqual(primary[k], other[k]) {
			diff = append(diff, k)
		}
	}
	return diff
}

func configJSONMap(c *Config) (map[string]any, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("config: marshal diff: %w", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("config: unmarshal diff: %w", err)
	}
	return out, nil
}
