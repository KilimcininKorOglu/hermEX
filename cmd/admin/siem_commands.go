package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/siem"
)

var siemCommands = []command{
	{
		name:    "list-siem-sinks",
		note:    "list configured real-time SIEM streaming sinks (secrets redacted)",
		minArgs: 0, maxArgs: 0,
		run: runListSIEMSinksCLI,
	},
	{
		name:    "show-siem-sink",
		args:    "<id>",
		note:    "show one SIEM streaming sink by id (secrets redacted)",
		minArgs: 2, maxArgs: 2,
		run: runShowSIEMSinkCLI,
	},
	{
		name:    "create-siem-sink",
		args:    "[options]...",
		note:    "create a SIEM sink (--name= --kind=syslog_tls|splunk_hec --format=rfc5424|cef|leef|splunk_json --endpoint= --framing=octet_counting|newline --facility= --app-name= --hec-token= --hec-index= --hec-source= --hec-sourcetype= --ca-cert-file= --client-cert-file= --client-key-file= --sources= --categories= --outcomes= --batch-size= --start-from=now|beginning --enabled= --allow-internal= --insecure-skip-verify=)",
		minArgs: 1, maxArgs: 0,
		run: runCreateSIEMSinkCLI,
	},
	{
		name:    "update-siem-sink",
		args:    "<id> [options]...",
		note:    "update an existing SIEM sink by id",
		minArgs: 2, maxArgs: 0,
		run: runUpdateSIEMSinkCLI,
	},
	{
		name:    "delete-siem-sink",
		args:    "<id>",
		note:    "delete a SIEM streaming sink by id",
		minArgs: 2, maxArgs: 2,
		run: runDeleteSIEMSinkCLI,
	},
	{
		name:    "pause-siem-sink",
		args:    "<id> [options]...",
		note:    "pause streaming to a SIEM sink (--reason=...)",
		minArgs: 2, maxArgs: 0,
		run: runPauseSIEMSinkCLI,
	},
	{
		name:    "resume-siem-sink",
		args:    "<id>",
		note:    "resume streaming to a paused SIEM sink",
		minArgs: 2, maxArgs: 2,
		run: runResumeSIEMSinkCLI,
	},
	{
		name:    "test-siem-sink",
		args:    "<id>",
		note:    "send one synthetic audit event to verify a SIEM sink",
		minArgs: 2, maxArgs: 2,
		run: runTestSIEMSinkCLI,
	},
	{
		name:    "flush-siem",
		note:    "run an immediate SIEM audit streaming sweep across all due sinks",
		minArgs: 0, maxArgs: 0,
		run: runFlushSIEMCLI,
	},
}

func init() {
	commands = append(commands, siemCommands...)
}

func redactSIEMCLI(s directory.SIEMSink) directory.SIEMSink {
	s.HECTokenSet = s.HECTokenSet || s.HECToken != ""
	s.HECToken = ""
	s.ClientCertSet = s.ClientCertSet || (strings.TrimSpace(s.ClientCertPEM) != "" && s.ClientKeyPEM != "")
	s.ClientKeyPEM = ""
	s.CACertSet = s.CACertSet || strings.TrimSpace(s.CACertPEM) != ""
	return s
}

func runListSIEMSinksCLI(c *cmdContext) {
	sinks, err := c.dir.ListSIEMSinks()
	if err != nil {
		log.Fatalf("hermex-admin: list-siem-sinks: %v", err)
	}
	for i := range sinks {
		sinks[i] = redactSIEMCLI(sinks[i])
	}
	printCLIJSON(sinks)
}

func runShowSIEMSinkCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-siem-sink")
	sink, found, err := c.dir.GetSIEMSink(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-siem-sink: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-siem-sink: sink %d not found", id)
	}
	printCLIJSON(redactSIEMCLI(sink))
}

type siemCLIOpts struct {
	sink      directory.SIEMSink
	startFrom string
}

func runCreateSIEMSinkCLI(c *cmdContext) {
	opts := siemCLIOpts{
		sink: directory.SIEMSink{
			Framing:   directory.SIEMFramingOctetCounting,
			Facility:  directory.DefaultSIEMFacility,
			AppName:   directory.DefaultSIEMAppName,
			BatchSize: directory.DefaultSIEMBatchSize,
			Enabled:   true,
		},
		startFrom: "now",
	}
	for _, arg := range c.args[1:] {
		if err := applySIEMFlag(arg, &opts); err != nil {
			log.Fatalf("hermex-admin: create-siem-sink: %v", err)
		}
	}
	if err := siem.ValidateSinkConfig(opts.sink); err != nil {
		log.Fatalf("hermex-admin: create-siem-sink: %v", err)
	}
	if strings.ToLower(strings.TrimSpace(opts.startFrom)) != "beginning" {
		maxID, err := c.dir.MaxAuditEventID()
		if err != nil {
			log.Fatalf("hermex-admin: create-siem-sink: %v", err)
		}
		opts.sink.LastSentAuditID = maxID
	}
	id, err := c.dir.CreateSIEMSink(opts.sink)
	if err != nil {
		log.Fatalf("hermex-admin: create-siem-sink: %v", err)
	}
	created, ok, gerr := c.dir.GetSIEMSink(id)
	if gerr != nil || !ok {
		opts.sink.ID = id
		printCLIJSON(redactSIEMCLI(opts.sink))
		return
	}
	printCLIJSON(redactSIEMCLI(created))
}

func runUpdateSIEMSinkCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-siem-sink")
	cur, found, err := c.dir.GetSIEMSink(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-siem-sink: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-siem-sink: sink %d not found", id)
	}
	opts := siemCLIOpts{sink: cur}
	for _, arg := range c.args[2:] {
		if ferr := applySIEMFlag(arg, &opts); ferr != nil {
			log.Fatalf("hermex-admin: update-siem-sink: %v", ferr)
		}
	}
	if verr := siem.ValidateSinkConfig(opts.sink); verr != nil {
		log.Fatalf("hermex-admin: update-siem-sink: %v", verr)
	}
	if _, uerr := c.dir.UpdateSIEMSink(opts.sink); uerr != nil {
		log.Fatalf("hermex-admin: update-siem-sink: %v", uerr)
	}
	updated, ok, gerr := c.dir.GetSIEMSink(id)
	if gerr != nil || !ok {
		printCLIJSON(redactSIEMCLI(opts.sink))
		return
	}
	printCLIJSON(redactSIEMCLI(updated))
}

func applySIEMFlag(arg string, opts *siemCLIOpts) error {
	if handled, err := applySIEMStrFlag(arg, opts); handled || err != nil {
		return err
	}
	if handled, err := applySIEMFileAndFilterFlag(arg, opts); handled || err != nil {
		return err
	}
	return applySIEMNumericBoolFlag(arg, opts)
}

func applySIEMStrFlag(arg string, opts *siemCLIOpts) (bool, error) {
	if val, ok := strings.CutPrefix(arg, "--name="); ok {
		opts.sink.Name = strings.TrimSpace(val)
	} else if val, ok := strings.CutPrefix(arg, "--kind="); ok {
		opts.sink.Kind = strings.ToLower(strings.TrimSpace(val))
	} else if val, ok := strings.CutPrefix(arg, "--format="); ok {
		opts.sink.Format = strings.ToLower(strings.TrimSpace(val))
	} else if val, ok := strings.CutPrefix(arg, "--endpoint="); ok {
		opts.sink.Endpoint = strings.TrimSpace(val)
	} else if val, ok := strings.CutPrefix(arg, "--framing="); ok {
		opts.sink.Framing = strings.ToLower(strings.TrimSpace(val))
	} else if val, ok := strings.CutPrefix(arg, "--app-name="); ok {
		opts.sink.AppName = strings.TrimSpace(val)
	} else {
		return applySIEMHECStrFlag(arg, opts)
	}
	return true, nil
}

func applySIEMHECStrFlag(arg string, opts *siemCLIOpts) (bool, error) {
	if val, ok := strings.CutPrefix(arg, "--hec-token="); ok {
		opts.sink.HECToken = strings.TrimSpace(val)
		opts.sink.HECTokenSet = opts.sink.HECToken != ""
	} else if val, ok := strings.CutPrefix(arg, "--hec-index="); ok {
		opts.sink.HECIndex = strings.TrimSpace(val)
	} else if val, ok := strings.CutPrefix(arg, "--hec-source="); ok {
		opts.sink.HECSource = strings.TrimSpace(val)
	} else if val, ok := strings.CutPrefix(arg, "--hec-sourcetype="); ok {
		opts.sink.HECSourcetype = strings.TrimSpace(val)
	} else if val, ok := strings.CutPrefix(arg, "--start-from="); ok {
		opts.startFrom = strings.ToLower(strings.TrimSpace(val))
	} else {
		return false, nil
	}
	return true, nil
}

func applySIEMFileAndFilterFlag(arg string, opts *siemCLIOpts) (bool, error) {
	if val, ok := strings.CutPrefix(arg, "--ca-cert-file="); ok {
		return readPEMInto(val, &opts.sink.CACertPEM)
	}
	if val, ok := strings.CutPrefix(arg, "--client-cert-file="); ok {
		return readPEMInto(val, &opts.sink.ClientCertPEM)
	}
	if val, ok := strings.CutPrefix(arg, "--client-key-file="); ok {
		return readPEMInto(val, &opts.sink.ClientKeyPEM)
	}
	if val, ok := strings.CutPrefix(arg, "--sources="); ok {
		opts.sink.Sources = splitWebhookEventsCLI(val)
		return true, nil
	}
	if val, ok := strings.CutPrefix(arg, "--categories="); ok {
		opts.sink.Categories = splitWebhookEventsCLI(val)
		return true, nil
	}
	if val, ok := strings.CutPrefix(arg, "--outcomes="); ok {
		opts.sink.Outcomes = splitWebhookEventsCLI(val)
		return true, nil
	}
	return false, nil
}

func readPEMInto(path string, dst *string) (bool, error) {
	raw, err := os.ReadFile(filepath.Clean(strings.TrimSpace(path)))
	if err != nil {
		return true, err
	}
	*dst = strings.TrimSpace(string(raw))
	return true, nil
}

func applySIEMNumericBoolFlag(arg string, opts *siemCLIOpts) error {
	if val, ok := strings.CutPrefix(arg, "--facility="); ok {
		return parseIntIntoCLI(val, &opts.sink.Facility, "facility")
	}
	if val, ok := strings.CutPrefix(arg, "--batch-size="); ok {
		return parseIntIntoCLI(val, &opts.sink.BatchSize, "batch-size")
	}
	if val, ok := strings.CutPrefix(arg, "--enabled="); ok {
		return parseBoolIntoCLI(val, &opts.sink.Enabled)
	}
	if val, ok := strings.CutPrefix(arg, "--allow-internal="); ok {
		return parseBoolIntoCLI(val, &opts.sink.AllowInternal)
	}
	if val, ok := strings.CutPrefix(arg, "--insecure-skip-verify="); ok {
		return parseBoolIntoCLI(val, &opts.sink.InsecureSkipVerify)
	}
	if arg == "--clear-ca-cert" {
		opts.sink.CACertPEM = ""
		opts.sink.CACertSet = false
		return nil
	}
	if arg == "--clear-client-cert" {
		opts.sink.ClientCertPEM = ""
		opts.sink.ClientKeyPEM = ""
		opts.sink.ClientCertSet = false
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runDeleteSIEMSinkCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-siem-sink")
	deleted, err := c.dir.DeleteSIEMSink(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-siem-sink: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-siem-sink: sink %d not found", id)
	}
	outln(fmt.Sprintf("deleted siem sink %d", id))
}

func runPauseSIEMSinkCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "pause-siem-sink")
	reason := "paused by administrator"
	for _, arg := range c.args[2:] {
		if val, ok := strings.CutPrefix(arg, "--reason="); ok {
			reason = strings.TrimSpace(val)
			continue
		}
		log.Fatalf("hermex-admin: pause-siem-sink: unknown option %q", arg)
	}
	ok, err := c.dir.SetSIEMSinkPaused(id, true, reason)
	if err != nil {
		log.Fatalf("hermex-admin: pause-siem-sink: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: pause-siem-sink: sink %d not found", id)
	}
	outln(fmt.Sprintf("paused siem sink %d", id))
}

func runResumeSIEMSinkCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "resume-siem-sink")
	ok, err := c.dir.SetSIEMSinkPaused(id, false, "")
	if err != nil {
		log.Fatalf("hermex-admin: resume-siem-sink: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: resume-siem-sink: sink %d not found", id)
	}
	outln(fmt.Sprintf("resumed siem sink %d", id))
}

func runTestSIEMSinkCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "test-siem-sink")
	sink, found, err := c.dir.GetSIEMSink(id)
	if err != nil {
		log.Fatalf("hermex-admin: test-siem-sink: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: test-siem-sink: sink %d not found", id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := siem.SendTest(ctx, sink, siemHostFromConfig(c.cfg)); err != nil {
		log.Fatalf("hermex-admin: test-siem-sink failed: %v", err)
	}
	printCLIJSON(map[string]any{"ok": true, "id": id})
}

func runFlushSIEMCLI(c *cmdContext) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rep, err := siem.StreamDue(ctx, c.dir, siemHostFromConfig(c.cfg), time.Now().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: flush-siem: %v", err)
	}
	printCLIJSON(rep)
}
