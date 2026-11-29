package main

import (
	"log"
	"strconv"
	"strings"

	"hermex/internal/authlimit"
	"hermex/internal/connlimit"
	"hermex/internal/directory"
	"hermex/internal/httplimit"
)

var policyCommands = []command{
	{
		name:    "set-conn-limits",
		args:    "[options]...",
		note:    "configure connection limits: --enable, --disable, --max-total=N, --max-per-client=N",
		minArgs: 1, maxArgs: 0,
		run: runSetConnLimits,
	},
	{
		name:    "set-http-limits",
		args:    "[options]...",
		note:    "configure HTTP rate limits: --enable, --disable, --burst=N, --window=N",
		minArgs: 1, maxArgs: 0,
		run: runSetHTTPLimits,
	},
	{
		name:    "set-login-lockout",
		args:    "[options]...",
		note:    "configure login failure lockout: --max-fails=N, --window=N, --lockout=N",
		minArgs: 1, maxArgs: 0,
		run: runSetLoginLockout,
	},
	{
		name:    "set-password-policy",
		args:    "[length]",
		note:    "get or set minimum password length policy across all domains",
		minArgs: 1, maxArgs: 2,
		run: runSetPasswordPolicy,
	},
	{
		name:    "set-log-retention",
		args:    "<days>",
		note:    "set central MongoDB audit log retention period in days (0 for no pruning)",
		minArgs: 2, maxArgs: 2,
		run: runSetLogRetention,
	},
	{
		name:    "set-dumpster-retention",
		args:    "[days]",
		note:    "get or set dumpster (recoverable items) retention in days (0 for no purge)",
		minArgs: 1, maxArgs: 2,
		run: runSetDumpsterRetention,
	},
}

func init() {
	commands = append(commands, policyCommands...)
}

func parseConnLimitFlag(a string, s *directory.ConnLimitSettings) {
	switch {
	case a == "--enable":
		s.Enabled = true
	case a == "--disable":
		s.Enabled = false
	case strings.HasPrefix(a, "--max-total="):
		if val, err := strconv.Atoi(strings.TrimPrefix(a, "--max-total=")); err == nil && val > 0 {
			s.MaxTotal = val
		}
	case strings.HasPrefix(a, "--max-per-client="):
		if val, err := strconv.Atoi(strings.TrimPrefix(a, "--max-per-client=")); err == nil && val > 0 {
			s.MaxPerClient = val
		}
	}
}

func runSetConnLimits(c *cmdContext) {
	st, found, err := c.dir.GetConnLimitSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-conn-limits: get: %v", err)
	}
	if !found {
		st = directory.ConnLimitSettings{
			MaxTotal:     connlimit.DefaultMaxTotal,
			MaxPerClient: connlimit.DefaultMaxPerClient,
		}
	}
	if len(c.args) == 1 {
		outf("connection limits: enabled=%t, max_total=%d, max_per_client=%d\n", st.Enabled, st.MaxTotal, st.MaxPerClient)
		return
	}
	for idx := range c.args[1:] {
		parseConnLimitFlag(c.args[1+idx], &st)
	}
	if err := c.dir.SetConnLimitSettings(st); err != nil {
		log.Fatalf("hermex-admin: set-conn-limits: set: %v", err)
	}
	outf("connection limits updated: enabled=%t, max_total=%d, max_per_client=%d\n", st.Enabled, st.MaxTotal, st.MaxPerClient)
}

func parseHTTPRateLimitFlag(a string, s *directory.HTTPRateLimitSettings) {
	switch {
	case a == "--enable":
		s.Enabled = true
	case a == "--disable":
		s.Enabled = false
	case strings.HasPrefix(a, "--burst="):
		if val, err := strconv.Atoi(strings.TrimPrefix(a, "--burst=")); err == nil && val > 0 {
			s.Burst = val
		}
	case strings.HasPrefix(a, "--window="):
		if val, err := strconv.Atoi(strings.TrimPrefix(a, "--window=")); err == nil && val > 0 {
			s.WindowSeconds = val
		}
	}
}

func runSetHTTPLimits(c *cmdContext) {
	st, found, err := c.dir.GetHTTPRateLimitSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-http-limits: get: %v", err)
	}
	if !found {
		st = directory.HTTPRateLimitSettings{
			Burst:         httplimit.DefaultBurst,
			WindowSeconds: int(httplimit.DefaultWindow.Seconds()),
		}
	}
	if len(c.args) == 1 {
		outf("HTTP rate limits: enabled=%t, burst=%d, window=%ds\n", st.Enabled, st.Burst, st.WindowSeconds)
		return
	}
	for idx := range c.args[1:] {
		parseHTTPRateLimitFlag(c.args[1+idx], &st)
	}
	if err := c.dir.SetHTTPRateLimitSettings(st); err != nil {
		log.Fatalf("hermex-admin: set-http-limits: set: %v", err)
	}
	outf("HTTP rate limits updated: enabled=%t, burst=%d, window=%ds\n", st.Enabled, st.Burst, st.WindowSeconds)
}

func parseLoginLockoutFlag(a string, s *directory.LoginLockoutSettings) {
	switch {
	case strings.HasPrefix(a, "--max-fails="):
		if val, err := strconv.Atoi(strings.TrimPrefix(a, "--max-fails=")); err == nil && val > 0 {
			s.MaxFails = val
		}
	case strings.HasPrefix(a, "--window="):
		if val, err := strconv.Atoi(strings.TrimPrefix(a, "--window=")); err == nil && val > 0 {
			s.WindowSeconds = val
		}
	case strings.HasPrefix(a, "--lockout="):
		if val, err := strconv.Atoi(strings.TrimPrefix(a, "--lockout=")); err == nil && val > 0 {
			s.LockoutSeconds = val
		}
	}
}

func runSetLoginLockout(c *cmdContext) {
	st, found, err := c.dir.GetLoginLockoutSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-login-lockout: get: %v", err)
	}
	if !found {
		st = directory.LoginLockoutSettings{
			MaxFails:       authlimit.DefaultMaxFails,
			WindowSeconds:  int(authlimit.DefaultWindow.Seconds()),
			LockoutSeconds: int(authlimit.DefaultLockout.Seconds()),
		}
	}
	if len(c.args) == 1 {
		outf("login lockout: max_fails=%d, window=%ds, lockout=%ds\n", st.MaxFails, st.WindowSeconds, st.LockoutSeconds)
		return
	}
	for idx := range c.args[1:] {
		parseLoginLockoutFlag(c.args[1+idx], &st)
	}
	if err := c.dir.SetLoginLockoutSettings(st); err != nil {
		log.Fatalf("hermex-admin: set-login-lockout: set: %v", err)
	}
	outf("login lockout updated: max_fails=%d, window=%ds, lockout=%ds\n", st.MaxFails, st.WindowSeconds, st.LockoutSeconds)
}

func runSetPasswordPolicy(c *cmdContext) {
	if len(c.args) == 1 {
		n, found, err := c.dir.GetMinPasswordLength()
		if err != nil {
			log.Fatalf("hermex-admin: set-password-policy: %v", err)
		}
		outf("minimum password length: %d (configured=%t)\n", n, found)
		return
	}
	n, err := strconv.Atoi(c.args[1])
	if err != nil || n < 1 || n > directory.MaxMinPasswordLength {
		log.Fatalf("hermex-admin: set-password-policy: length must be between 1 and %d", directory.MaxMinPasswordLength)
	}
	if err := c.dir.SetMinPasswordLength(n); err != nil {
		log.Fatalf("hermex-admin: set-password-policy: %v", err)
	}
	outf("minimum password length set to %d\n", n)
}

func runSetLogRetention(c *cmdContext) {
	days, err := strconv.Atoi(c.args[1])
	if err != nil || days < 0 {
		log.Fatalf("hermex-admin: set-log-retention: invalid days %q", c.args[1])
	}
	if err := c.dir.SetLogRetentionDays(days); err != nil {
		log.Fatalf("hermex-admin: set-log-retention: %v", err)
	}
	outf("audit log retention set to %d days\n", days)
}

func runSetDumpsterRetention(c *cmdContext) {
	if len(c.args) == 1 {
		st, found, err := c.dir.GetRecoverableSettings()
		if err != nil {
			log.Fatalf("hermex-admin: set-dumpster-retention: %v", err)
		}
		outf("dumpster retention: %d days (configured=%t)\n", st.RetentionDays, found)
		return
	}
	days, err := strconv.Atoi(c.args[1])
	if err != nil || days < 0 {
		log.Fatalf("hermex-admin: set-dumpster-retention: invalid days %q", c.args[1])
	}
	st := directory.RecoverableSettings{RetentionDays: days}
	if err := c.dir.SetRecoverableSettings(st); err != nil {
		log.Fatalf("hermex-admin: set-dumpster-retention: %v", err)
	}
	outf("dumpster retention set to %d days\n", days)
}
