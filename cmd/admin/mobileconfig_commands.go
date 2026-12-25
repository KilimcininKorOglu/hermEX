package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
	"hermex/internal/mobileconfig"
)

var mobileConfigCommands = []command{
	{
		name:    "mobileconfig-settings",
		note:    "show global Apple .mobileconfig signing policy",
		minArgs: 0, maxArgs: 0,
		run: runShowMobileConfigSettings,
	},
	{
		name:    "set-mobileconfig-settings",
		args:    "--allow-unsigned=on|off",
		note:    "update global Apple .mobileconfig signing policy",
		minArgs: 2, maxArgs: 2,
		run: runSetMobileConfigSettings,
	},
	{
		name:    "generate-mobileconfig",
		args:    "<email> [--mode=suite|eas] [--components=LIST] [--auth=auto|password|oauth2] [--platform=ios|macos] [--out=PATH]",
		note:    "generate a signed (or policy-allowed unsigned) Apple .mobileconfig profile",
		minArgs: 2, maxArgs: 7,
		run: runGenerateMobileConfig,
	},
}

func init() {
	commands = append(commands, mobileConfigCommands...)
}

func runShowMobileConfigSettings(c *cmdContext) {
	st, found, err := c.dir.GetMobileConfigSettings()
	if err != nil {
		log.Fatalf("hermex-admin: mobileconfig-settings: %v", err)
	}
	if !found {
		st = directory.MobileConfigSettings{AllowUnsigned: false}
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: mobileconfig-settings: %v", err)
	}
	outln(string(raw))
}

func runSetMobileConfigSettings(c *cmdContext) {
	val, ok := strings.CutPrefix(c.args[1], "--allow-unsigned=")
	if !ok {
		log.Fatalf("hermex-admin: set-mobileconfig-settings: unknown option %q", c.args[1])
	}
	parsed, err := parseOnOffFlag(val)
	if err != nil {
		log.Fatalf("hermex-admin: set-mobileconfig-settings: %v", err)
	}
	cfg := directory.MobileConfigSettings{AllowUnsigned: *parsed}
	if err := c.dir.SetMobileConfigSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-mobileconfig-settings: %v", err)
	}
	outf("mobileconfig allow_unsigned=%t\n", cfg.AllowUnsigned)
}

type genMobileConfigOpts struct {
	mode       string
	components []string
	authMode   string
	platform   string
	outPath    string
}

func parseGenerateMobileConfigOpts(args []string) (genMobileConfigOpts, error) {
	var opts genMobileConfigOpts
	for _, a := range args {
		if err := applyGenMobileConfigFlag(a, &opts); err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func applyGenMobileConfigFlag(a string, opts *genMobileConfigOpts) error {
	switch {
	case strings.HasPrefix(a, "--mode="):
		opts.mode = strings.TrimPrefix(a, "--mode=")
	case strings.HasPrefix(a, "--components="):
		opts.components = []string{strings.TrimPrefix(a, "--components=")}
	case strings.HasPrefix(a, "--auth="):
		opts.authMode = strings.TrimPrefix(a, "--auth=")
	case strings.HasPrefix(a, "--platform="):
		opts.platform = strings.TrimPrefix(a, "--platform=")
	case strings.HasPrefix(a, "--out="):
		opts.outPath = strings.TrimPrefix(a, "--out=")
	default:
		return fmt.Errorf("unknown option %q", a)
	}
	return nil
}

func runGenerateMobileConfig(c *cmdContext) {
	email := strings.TrimSpace(c.args[1])
	opts, err := parseGenerateMobileConfigOpts(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: generate-mobileconfig: %v", err)
	}
	res, err := buildCLIMobileConfig(c, email, opts)
	if err != nil {
		log.Fatalf("hermex-admin: generate-mobileconfig: %v", err)
	}
	if opts.outPath != "" {
		if err := atomicfile.WriteFile(opts.outPath, res.Bytes, 0o600); err != nil {
			log.Fatalf("hermex-admin: generate-mobileconfig: write %s: %v", opts.outPath, err)
		}
		outf("wrote %s (%d bytes, signed=%t, sha256=%s)\n", opts.outPath, len(res.Bytes), res.Signed, res.SHA256)
		return
	}
	if n, err := os.Stdout.Write(res.Bytes); err != nil || n < 0 {
		log.Fatalf("hermex-admin: generate-mobileconfig: write stdout: %v", err)
	}
}

func buildCLIMobileConfig(c *cmdContext, email string, opts genMobileConfigOpts) (mobileconfig.BuildResult, error) {
	idx := strings.LastIndexByte(email, '@')
	if idx <= 0 || idx >= len(email)-1 {
		return mobileconfig.BuildResult{}, fmt.Errorf("invalid email address %q", email)
	}
	domain := strings.ToLower(email[idx+1:])
	domains, err := c.dir.ListDomains()
	if err != nil {
		return mobileconfig.BuildResult{}, err
	}
	targetDom, enabled := findMobileConfigDomain(domains, domain)
	if targetDom == "" {
		return mobileconfig.BuildResult{}, fmt.Errorf("domain %q not found or suspended", domain)
	}
	if !enabled {
		return mobileconfig.BuildResult{}, fmt.Errorf("mobileconfig is disabled for domain %q", targetDom)
	}
	st, _, err := c.dir.GetMobileConfigSettings()
	if err != nil {
		return mobileconfig.BuildResult{}, err
	}
	certPEM, keyPEM, found, err := mobileconfig.ResolveSigningCert(c.dir, c.cfg.Hostname, c.cfg.TLSCert, c.cfg.TLSKey)
	if err != nil {
		return mobileconfig.BuildResult{}, err
	}
	if !found {
		certPEM, keyPEM = "", ""
	}
	avail, reqOAuth := c.dir.OAuthDomainStatus(targetDom)
	in := mobileconfig.ProfileInput{
		Email:             email,
		Domain:            domain,
		Hostname:          c.cfg.Hostname,
		Organization:      domain,
		Mode:              opts.mode,
		Components:        opts.components,
		AuthMode:          opts.authMode,
		Platform:          opts.platform,
		OAuthAvailable:    avail,
		OAuthRequired:     reqOAuth,
		OAuthAuthorizeURL: "https://" + c.cfg.Hostname + "/oauth2/authorize",
		OAuthTokenURL:     "https://" + c.cfg.Hostname + "/oauth2/token",
	}
	return mobileconfig.BuildProfile(in, certPEM, keyPEM, st.AllowUnsigned)
}

func findMobileConfigDomain(domains []directory.DomainInfo, domain string) (name string, enabled bool) {
	for _, d := range domains {
		if d.Status == 0 && strings.EqualFold(d.Name, domain) {
			return d.Name, d.MobileConfigEnabled
		}
	}
	return "", false
}
