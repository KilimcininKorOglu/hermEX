package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/doctor"
	"hermex/internal/podbridge"
)

var doctorCommands = []command{
	{
		name:    "doctor",
		args:    "[options]...",
		note:    "run read-only system diagnostics (--format=text|json --domain=DOMAIN --skip-dns --skip-ntp --ntp-server=HOST:PORT --timeout=SEC --strict)",
		minArgs: 1, maxArgs: 0,
		run: runDoctorCLI,
	},
}

func init() {
	commands = append(commands, doctorCommands...)
}

type doctorCLIOpts struct {
	format string
	strict bool
	opts   doctor.Options
}

func parseDoctorFlags(args []string) (doctorCLIOpts, error) {
	out := doctorCLIOpts{
		format: "text",
		opts:   doctor.Options{Timeout: doctor.DefaultTimeout},
	}
	for i := range args {
		if err := applyDoctorFlag(args[i], &out); err != nil {
			return out, err
		}
	}
	if out.format != "text" && out.format != "json" {
		return out, fmt.Errorf("invalid format %q (want text or json)", out.format)
	}
	return out, nil
}

func applyDoctorFlag(arg string, dst *doctorCLIOpts) error {
	if applyDoctorBoolFlag(arg, dst) {
		return nil
	}
	if handled, err := applyDoctorValueFlag(arg, dst); handled {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyDoctorBoolFlag(arg string, dst *doctorCLIOpts) bool {
	switch arg {
	case "--skip-dns":
		dst.opts.SkipDNS = true
	case "--skip-ntp":
		dst.opts.SkipNTP = true
	case "--strict":
		dst.strict = true
	default:
		return false
	}
	return true
}

func applyDoctorValueFlag(arg string, dst *doctorCLIOpts) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--format="):
		dst.format = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(arg, "--format=")))
		return true, nil
	case strings.HasPrefix(arg, "--domain="):
		dst.opts.Domain = strings.TrimSpace(strings.TrimPrefix(arg, "--domain="))
		return true, nil
	case strings.HasPrefix(arg, "--ntp-server="):
		dst.opts.NTPServer = strings.TrimSpace(strings.TrimPrefix(arg, "--ntp-server="))
		return true, nil
	case strings.HasPrefix(arg, "--timeout="):
		sec, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(arg, "--timeout=")))
		if err != nil || sec < 1 || sec > 60 {
			return true, fmt.Errorf("invalid timeout %q (want 1..60 seconds)", arg)
		}
		dst.opts.Timeout = time.Duration(sec) * time.Second
		return true, nil
	default:
		return false, nil
	}
}

func newDoctorHook(
	dir *directory.SQLDirectory,
	db *sql.DB,
	cfg *config.Config,
	cfgPath string,
	bridge *podbridge.Client,
) func(ctx context.Context, opts doctor.Options, dnsCheck doctor.DNSCheckFunc) (doctor.Report, error) {
	return func(ctx context.Context, opts doctor.Options, dnsCheck doctor.DNSCheckFunc) (doctor.Report, error) {
		if dnsCheck == nil {
			dnsCheck = admin.DoctorDNSCheckFunc(dir, cfg, net.DefaultResolver)
		}
		deps := doctor.Deps{
			ConfigPath:            cfgPath,
			Cfg:                   cfg,
			DB:                    db,
			Dir:                   dir,
			Bridge:                bridge,
			ExpectedSchemaVersion: directory.ExpectedSchemaVersion(),
			DNSCheck:              dnsCheck,
		}
		return doctor.Run(ctx, deps, opts), nil
	}
}

func runDoctorCLI(c *cmdContext) {
	cliOpts, err := parseDoctorFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: doctor: %v", err)
	}
	hook := newDoctorHook(c.dir, c.db, c.cfg, c.cfgPath, c.bridge)
	rep, err := hook(context.Background(), cliOpts.opts, nil)
	if err != nil {
		log.Fatalf("hermex-admin: doctor: %v", err)
	}
	if cliOpts.format == "json" {
		raw, mErr := json.MarshalIndent(rep, "", "  ")
		if mErr != nil {
			log.Fatalf("hermex-admin: doctor: %v", mErr)
		}
		outln(string(raw))
	} else {
		outln(doctor.FormatText(rep))
	}
	if code := doctor.ExitCode(rep, cliOpts.strict); code != 0 {
		if err := outputErr(); err != nil {
			log.Printf("hermex-admin: doctor output: %v", err)
		}
		os.Exit(code)
	}
}
