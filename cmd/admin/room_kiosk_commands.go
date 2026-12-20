package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var roomKioskCommands = []command{
	{name: "room-kiosk-settings", args: "[--enabled=on|off] [--checkin-open=N] [--auto-release=N] [--hide-private=on|off] [--book-now-max=N] [--allow-services=on|off] [--notify-release=on|off] [--notify-email=ADDR]", note: "show or update global room kiosk settings", minArgs: 1, maxArgs: 9, run: runRoomKioskSettings},
	{name: "show-room-kiosk", args: "<room-email>", note: "show kiosk config for one room", minArgs: 2, maxArgs: 2, run: runShowRoomKiosk},
	{name: "set-room-kiosk", args: "<room-email> [options]...", note: "update room kiosk config (--slug, --enabled, --pin, --clear-pin, --location, --floor, --building, --amenities, --equipment, --checkin-required, --checkin-open, --auto-release, --hide-private, --book-now-max, --notify-release, --notify-email)", minArgs: 2, maxArgs: 0, run: runSetRoomKiosk},
	{name: "rotate-room-kiosk-token", args: "<room-email>", note: "rotate a room kiosk pairing token", minArgs: 2, maxArgs: 2, run: runRotateRoomKioskToken},
	{name: "list-catering-items", args: "[--active]", note: "list catering catalog items", minArgs: 1, maxArgs: 2, run: runListCateringItems},
	{name: "create-catering-item", args: "<name> [--category=V] [--unit=V] [--description=V] [--notify-email=ADDR] [--sort=N]", note: "create a catering catalog item", minArgs: 2, maxArgs: 7, run: runCreateCateringItem},
	{name: "delete-catering-item", args: "<id>", note: "delete a catering catalog item", minArgs: 2, maxArgs: 2, run: runDeleteCateringItem},
	{name: "list-room-requests", args: "[--room=ADDR] [--status=S] [--limit=N]", note: "list catering and equipment service requests", minArgs: 1, maxArgs: 4, run: runListRoomRequests},
	{name: "set-room-request-status", args: "<id> <status>", note: "update a room service request status", minArgs: 3, maxArgs: 3, run: runSetRoomRequestStatus},
	{name: "list-room-checkins", args: "[--room=ADDR] [--limit=N]", note: "list recent room kiosk check-in and release events", minArgs: 1, maxArgs: 3, run: runListRoomCheckins},
}

func init() {
	commands = append(commands, roomKioskCommands...)
}

func loadRoomKioskSettingsCLI(dir *directory.SQLDirectory) (directory.RoomKioskSettings, error) {
	cur, found, err := dir.GetRoomKioskSettings()
	if err != nil {
		return directory.RoomKioskSettings{}, err
	}
	if !found {
		return directory.DefaultRoomKioskSettings(), nil
	}
	return cur, nil
}

func applyRoomKioskSettingsFlags(args []string, cur directory.RoomKioskSettings) (directory.RoomKioskSettings, error) {
	for i := range args {
		if err := applyOneRoomKioskSettingsFlag(args[i], &cur); err != nil {
			return directory.RoomKioskSettings{}, err
		}
	}
	if err := directory.ValidateRoomKioskSettings(cur); err != nil {
		return directory.RoomKioskSettings{}, err
	}
	return cur, nil
}

func applyOneRoomKioskSettingsFlag(arg string, dst *directory.RoomKioskSettings) error {
	if handled, err := applyRoomKioskSettingsBool(arg, dst); handled || err != nil {
		return err
	}
	if handled, err := applyRoomKioskSettingsVal(arg, dst); handled || err != nil {
		return err
	}
	return fmt.Errorf("unknown flag %q", arg)
}

func applyRoomKioskSettingsBool(arg string, dst *directory.RoomKioskSettings) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--enabled="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--enabled="))
		if v != nil {
			dst.Enabled = *v
		}
		return true, err
	case strings.HasPrefix(arg, "--hide-private="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--hide-private="))
		if v != nil {
			dst.DefaultHidePrivate = *v
		}
		return true, err
	case strings.HasPrefix(arg, "--allow-services="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--allow-services="))
		if v != nil {
			dst.AllowServiceRequests = *v
		}
		return true, err
	case strings.HasPrefix(arg, "--notify-release="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--notify-release="))
		if v != nil {
			dst.NotifyOrganizerOnRelease = *v
		}
		return true, err
	default:
		return false, nil
	}
}

func applyRoomKioskSettingsVal(arg string, dst *directory.RoomKioskSettings) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--checkin-open="):
		v, err := strconv.Atoi(strings.TrimPrefix(arg, "--checkin-open="))
		dst.DefaultCheckinOpenMin = v
		return true, err
	case strings.HasPrefix(arg, "--auto-release="):
		v, err := strconv.Atoi(strings.TrimPrefix(arg, "--auto-release="))
		dst.DefaultAutoReleaseMin = v
		return true, err
	case strings.HasPrefix(arg, "--book-now-max="):
		v, err := strconv.Atoi(strings.TrimPrefix(arg, "--book-now-max="))
		dst.DefaultBookNowMaxMin = v
		return true, err
	case strings.HasPrefix(arg, "--notify-email="):
		dst.CateringNotifyEmail = strings.TrimSpace(strings.TrimPrefix(arg, "--notify-email="))
		return true, nil
	default:
		return false, nil
	}
}

func runRoomKioskSettings(c *cmdContext) {
	cur, err := loadRoomKioskSettingsCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: room-kiosk-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, err := applyRoomKioskSettingsFlags(c.args[1:], cur)
		if err != nil {
			log.Fatalf("hermex-admin: room-kiosk-settings: %v", err)
		}
		if err := c.dir.SetRoomKioskSettings(next); err != nil {
			log.Fatalf("hermex-admin: room-kiosk-settings: %v", err)
		}
		cur = next
	}
	outf("enabled=%t checkin_open=%d auto_release=%d hide_private=%t book_now_max=%d allow_services=%t notify_release=%t notify_email=%s\n",
		cur.Enabled, cur.DefaultCheckinOpenMin, cur.DefaultAutoReleaseMin, cur.DefaultHidePrivate,
		cur.DefaultBookNowMaxMin, cur.AllowServiceRequests, cur.NotifyOrganizerOnRelease, cur.CateringNotifyEmail)
}

func runShowRoomKiosk(c *cmdContext) {
	cfg, found, err := c.dir.GetRoomKioskConfig(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: show-room-kiosk: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-room-kiosk: %q not configured", c.args[1])
	}
	outf("room=%s slug=%s enabled=%t has_pin=%t checkin_required=%t open_min=%d release_min=%d book_now_max=%d hide_private=%t amenities=%s equipment=%s token=%s\n",
		cfg.RoomEmail, cfg.Slug, cfg.KioskEnabled, cfg.HasPIN, cfg.CheckinRequired,
		cfg.CheckinOpenMinutes, cfg.AutoReleaseMinutes, cfg.BookNowMaxMinutes, cfg.HidePrivateSubjects,
		strings.Join(cfg.BuiltInAmenities, ","), strings.Join(cfg.LinkedEquipment, ","), cfg.KioskToken)
}

func applyRoomKioskConfigFlag(arg string, cfg *directory.RoomKioskConfig) error {
	if handled, err := applyRoomKioskConfigBool(arg, cfg); handled || err != nil {
		return err
	}
	if handled, err := applyRoomKioskConfigText(arg, cfg); handled || err != nil {
		return err
	}
	return fmt.Errorf("unknown flag %q", arg)
}

func applyRoomKioskConfigBool(arg string, cfg *directory.RoomKioskConfig) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--enabled="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--enabled="))
		if v != nil {
			cfg.KioskEnabled = *v
		}
		return true, err
	case strings.HasPrefix(arg, "--checkin-required="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--checkin-required="))
		if v != nil {
			cfg.CheckinRequired = *v
		}
		return true, err
	case strings.HasPrefix(arg, "--hide-private="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--hide-private="))
		if v != nil {
			cfg.HidePrivateSubjects = *v
		}
		return true, err
	case strings.HasPrefix(arg, "--notify-release="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--notify-release="))
		if v != nil {
			cfg.NotifyOrganizerOnRelease = *v
		}
		return true, err
	case arg == "--clear-pin":
		cfg.PINHash = ""
		return true, nil
	default:
		return false, nil
	}
}

func applyRoomKioskConfigText(arg string, cfg *directory.RoomKioskConfig) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--slug="):
		cfg.Slug = strings.TrimPrefix(arg, "--slug=")
		return true, nil
	case strings.HasPrefix(arg, "--location="):
		cfg.LocationLabel = strings.TrimPrefix(arg, "--location=")
		return true, nil
	case strings.HasPrefix(arg, "--floor="):
		cfg.Floor = strings.TrimPrefix(arg, "--floor=")
		return true, nil
	case strings.HasPrefix(arg, "--building="):
		cfg.Building = strings.TrimPrefix(arg, "--building=")
		return true, nil
	case strings.HasPrefix(arg, "--amenities="):
		cfg.BuiltInAmenities = splitCLICSV(strings.TrimPrefix(arg, "--amenities="))
		return true, nil
	case strings.HasPrefix(arg, "--equipment="):
		cfg.LinkedEquipment = splitCLICSV(strings.TrimPrefix(arg, "--equipment="))
		return true, nil
	case strings.HasPrefix(arg, "--notify-email="):
		cfg.CateringNotifyEmail = strings.TrimPrefix(arg, "--notify-email=")
		return true, nil
	case strings.HasPrefix(arg, "--pin="):
		h, err := directory.HashRoomKioskPIN(strings.TrimPrefix(arg, "--pin="))
		cfg.PINHash = h
		return true, err
	default:
		return applyRoomKioskConfigInt(arg, cfg)
	}
}

func applyRoomKioskConfigInt(arg string, cfg *directory.RoomKioskConfig) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--checkin-open="):
		v, err := strconv.Atoi(strings.TrimPrefix(arg, "--checkin-open="))
		cfg.CheckinOpenMinutes = v
		return true, err
	case strings.HasPrefix(arg, "--auto-release="):
		v, err := strconv.Atoi(strings.TrimPrefix(arg, "--auto-release="))
		cfg.AutoReleaseMinutes = v
		return true, err
	case strings.HasPrefix(arg, "--book-now-max="):
		v, err := strconv.Atoi(strings.TrimPrefix(arg, "--book-now-max="))
		cfg.BookNowMaxMinutes = v
		return true, err
	default:
		return false, nil
	}
}

func splitCLICSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for i := range parts {
		if t := strings.TrimSpace(parts[i]); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func runSetRoomKiosk(c *cmdContext) {
	email := strings.ToLower(strings.TrimSpace(c.args[1]))
	cfg, found, err := c.dir.GetRoomKioskConfig(email)
	if err != nil {
		log.Fatalf("hermex-admin: set-room-kiosk: %v", err)
	}
	if !found {
		cfg = directory.RoomKioskConfig{
			RoomEmail:                email,
			Slug:                     directory.DefaultRoomSlug(email),
			KioskEnabled:             true,
			CheckinRequired:          true,
			HidePrivateSubjects:      true,
			NotifyOrganizerOnRelease: true,
		}
	}
	for i := 2; i < len(c.args); i++ {
		if err := applyRoomKioskConfigFlag(c.args[i], &cfg); err != nil {
			log.Fatalf("hermex-admin: set-room-kiosk: %v", err)
		}
	}
	saved, err := c.dir.UpsertRoomKioskConfig(cfg)
	if err != nil {
		log.Fatalf("hermex-admin: set-room-kiosk: %v", err)
	}
	outf("room=%s slug=%s enabled=%t token=%s\n", saved.RoomEmail, saved.Slug, saved.KioskEnabled, saved.KioskToken)
}

func runRotateRoomKioskToken(c *cmdContext) {
	tok, ok, err := c.dir.RotateRoomKioskToken(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: rotate-room-kiosk-token: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: rotate-room-kiosk-token: %q not found", c.args[1])
	}
	outf("room=%s token=%s\n", strings.ToLower(strings.TrimSpace(c.args[1])), tok)
}

func runListCateringItems(c *cmdContext) {
	activeOnly := len(c.args) > 1 && c.args[1] == "--active"
	items, err := c.dir.ListCateringCatalogItems(0, activeOnly)
	if err != nil {
		log.Fatalf("hermex-admin: list-catering-items: %v", err)
	}
	for i := range items {
		it := items[i]
		outf("%-4d %-24s %-12s %-8s active=%t %s\n", it.ID, it.Name, it.Category, it.Unit, it.Active, it.DefaultNotifyEmail)
	}
}

func runCreateCateringItem(c *cmdContext) {
	item := directory.CateringCatalogItem{Name: c.args[1], Category: "beverage", Unit: "unit", Active: true}
	for i := 2; i < len(c.args); i++ {
		arg := c.args[i]
		if v, ok := strings.CutPrefix(arg, "--category="); ok {
			item.Category = v
		} else if v, ok := strings.CutPrefix(arg, "--unit="); ok {
			item.Unit = v
		} else if v, ok := strings.CutPrefix(arg, "--description="); ok {
			item.Description = v
		} else if v, ok := strings.CutPrefix(arg, "--notify-email="); ok {
			item.DefaultNotifyEmail = v
		} else if v, ok := strings.CutPrefix(arg, "--sort="); ok {
			n, err := strconv.Atoi(v)
			if err != nil {
				log.Fatalf("hermex-admin: create-catering-item: invalid sort %q", v)
			}
			item.SortOrder = n
		} else {
			log.Fatalf("hermex-admin: create-catering-item: unknown flag %q", arg)
		}
	}
	id, err := c.dir.CreateCateringCatalogItem(item)
	if err != nil {
		log.Fatalf("hermex-admin: create-catering-item: %v", err)
	}
	outf("id=%d name=%s\n", id, item.Name)
}

func runDeleteCateringItem(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-catering-item: invalid id %q", c.args[1])
	}
	ok, err := c.dir.DeleteCateringCatalogItem(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-catering-item: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: delete-catering-item: id %d not found", id)
	}
	outf("deleted id=%d\n", id)
}

func runListRoomRequests(c *cmdContext) {
	room, status, limit := "", "", 100
	for i := 1; i < len(c.args); i++ {
		arg := c.args[i]
		if v, ok := strings.CutPrefix(arg, "--room="); ok {
			room = v
		} else if v, ok := strings.CutPrefix(arg, "--status="); ok {
			status = v
		} else if v, ok := strings.CutPrefix(arg, "--limit="); ok {
			n, err := strconv.Atoi(v)
			if err != nil {
				log.Fatalf("hermex-admin: list-room-requests: invalid limit %q", v)
			}
			limit = n
		}
	}
	reqs, err := c.dir.ListRoomServiceRequests(room, "", status, limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-room-requests: %v", err)
	}
	for i := range reqs {
		r := reqs[i]
		outf("%-4d %-28s %-10s %-20s qty=%-3d status=%-14s %s\n", r.ID, r.RoomEmail, r.RequestType, r.ItemName, r.Quantity, r.Status, r.RequesterEmail)
	}
}

func runSetRoomRequestStatus(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: set-room-request-status: invalid id %q", c.args[1])
	}
	ok, err := c.dir.UpdateRoomServiceRequestStatus(id, c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: set-room-request-status: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: set-room-request-status: id %d not found", id)
	}
	outf("id=%d status=%s\n", id, c.args[2])
}

func runListRoomCheckins(c *cmdContext) {
	room, limit := "", 100
	for i := 1; i < len(c.args); i++ {
		arg := c.args[i]
		if v, ok := strings.CutPrefix(arg, "--room="); ok {
			room = v
		} else if v, ok := strings.CutPrefix(arg, "--limit="); ok {
			n, err := strconv.Atoi(v)
			if err != nil {
				log.Fatalf("hermex-admin: list-room-checkins: invalid limit %q", v)
			}
			limit = n
		}
	}
	items, err := c.dir.ListRoomMeetingCheckins(room, limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-room-checkins: %v", err)
	}
	for i := range items {
		it := items[i]
		outf("%-28s %-20s status=%-12s actor=%s\n", it.RoomEmail, it.ICalUID, it.Status, it.Actor)
	}
}
