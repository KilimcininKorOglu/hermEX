package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/admin"
)

var offboardingCommands = []command{
	{
		name:    "offboard-user",
		args:    "<email> [--manager=<addr>] [--dry-run] [--actor=<addr>] [--eas-action=delete|wipe|wipe-account|none] [--revoke-sessions=true|false] [--revoke-admin=true|false] [--clear-2fa-push=true|false] [--reset-password=true|false] [--disable-protocols=true|false] [--convert-shared=true|false] [--hide-gal=true|false] [--grant-store-owner=true|false] [--grant-delegate=true|false] [--grant-send-as=true|false] [--grant-send-on-behalf=true|false] [--remove-mlists=true|false] [--remove-workspaces=true|false] [--transfer-ownership=true|false] [--oof-enabled=true|false] [--oof-internal=<text>] [--oof-external=<text>] [--forward-to=<addr>] [--forward-type=cc|redirect] [--litigation-hold=true|false] [--hold-reason=<text>] [--enable-archive=true|false] [--archive-quota-mb=<n>]",
		note:    "run or preview the employee offboarding wizard for a departing account",
		minArgs: 2, maxArgs: 29,
		run: runOffboardUserCLI,
	},
}

func init() {
	commands = append(commands, offboardingCommands...)
}

func runOffboardUserCLI(c *cmdContext) {
	req, err := parseOffboardCLIArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: offboard-user: %v", err)
	}
	rep, err := admin.ExecuteOffboarding(c.dir, c.mailboxStore(), c.cfg.ArchiveMaildirFor, req)
	if err != nil {
		log.Fatalf("hermex-admin: offboard-user: %v", err)
	}
	printJSONCLI("offboard-user", rep)
}

func parseOffboardCLIArgs(args []string) (admin.OffboardingRequest, error) {
	if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
		return admin.OffboardingRequest{}, fmt.Errorf("target email is required")
	}
	req := admin.OffboardingRequest{Email: args[0], Actor: "cli"}
	for _, arg := range args[1:] {
		if err := applyOffboardCLIArg(arg, &req); err != nil {
			return admin.OffboardingRequest{}, err
		}
	}
	return req, nil
}

func applyOffboardCLIArg(arg string, req *admin.OffboardingRequest) error {
	if arg == "--dry-run" {
		req.DryRun = true
		return nil
	}
	if matched, err := applyOffboardStringFlag(arg, req); matched {
		return err
	}
	if matched, err := applyOffboardBoolPtrFlag(arg, req); matched {
		return err
	}
	return applyOffboardExtraFlag(arg, req)
}

func applyOffboardStringFlag(arg string, req *admin.OffboardingRequest) (bool, error) {
	strs := []struct {
		prefix string
		dst    *string
	}{
		{"--manager=", &req.Manager},
		{"--actor=", &req.Actor},
		{"--eas-action=", &req.EASAction},
		{"--oof-internal=", &req.OOFInternal},
		{"--oof-external=", &req.OOFExternal},
		{"--forward-to=", &req.ForwardTo},
		{"--forward-type=", &req.ForwardType},
		{"--hold-reason=", &req.HoldReason},
	}
	for _, sp := range strs {
		if val, ok := strings.CutPrefix(arg, sp.prefix); ok {
			*sp.dst = val
			return true, nil
		}
	}
	return false, nil
}

func applyOffboardBoolPtrFlag(arg string, req *admin.OffboardingRequest) (bool, error) {
	bools := []struct {
		prefix string
		dst    **bool
	}{
		{"--revoke-sessions=", &req.RevokeSessions},
		{"--revoke-admin=", &req.RevokeAdmin},
		{"--clear-2fa-push=", &req.Clear2FAPush},
		{"--reset-password=", &req.ResetPassword},
		{"--disable-protocols=", &req.DisableProtocols},
		{"--convert-shared=", &req.ConvertShared},
		{"--hide-gal=", &req.HideGAL},
		{"--grant-store-owner=", &req.GrantStoreOwner},
		{"--grant-delegate=", &req.GrantDelegate},
		{"--grant-send-as=", &req.GrantSendAs},
		{"--grant-send-on-behalf=", &req.GrantSendOnBehalf},
		{"--remove-mlists=", &req.RemoveMLists},
		{"--remove-workspaces=", &req.RemoveWorkspaces},
		{"--transfer-ownership=", &req.TransferOwnership},
		{"--litigation-hold=", &req.LitigationHold},
	}
	for _, sp := range bools {
		if val, ok := strings.CutPrefix(arg, sp.prefix); ok {
			b, err := strconv.ParseBool(strings.TrimSpace(val))
			if err != nil {
				return true, fmt.Errorf("invalid boolean for %s: %q", sp.prefix, val)
			}
			*sp.dst = &b
			return true, nil
		}
	}
	return false, nil
}

func applyOffboardExtraFlag(arg string, req *admin.OffboardingRequest) error {
	if val, ok := strings.CutPrefix(arg, "--oof-enabled="); ok {
		b, err := strconv.ParseBool(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("invalid boolean for --oof-enabled=: %q", val)
		}
		req.OOFEnabled = b
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--enable-archive="); ok {
		b, err := strconv.ParseBool(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("invalid boolean for --enable-archive=: %q", val)
		}
		req.EnableArchive = b
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--archive-quota-mb="); ok {
		n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
		if err != nil {
			return fmt.Errorf("invalid integer for --archive-quota-mb=: %q", val)
		}
		req.ArchiveQuotaMB = n
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}
