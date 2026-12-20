package imap

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// MobilePushStore is the optional directory capability enabling IMAP XAPPLEPUSHSERVICE
// device registration and Inbox APPEND push wake notifications.
type MobilePushStore interface {
	ResolveEffectiveAPNSConfig(username string) (enabled bool, topic string, err error)
	UpsertMobilePushDevice(dev directory.MobilePushDevice) (directory.MobilePushDevice, error)
	EnqueueMobilePushNotification(username, mailbox, sender, subject string, unread int, now int64) (int, error)
}

func (c *conn) xapplePushEnabled() bool {
	if c.srv.MobilePush == nil {
		return false
	}
	enabled, _, err := c.srv.MobilePush.ResolveEffectiveAPNSConfig(c.user)
	return err == nil && enabled
}

func (c *conn) notifyMobilePushAppend(tgt appendTarget) {
	if !c.shouldNotifyMobilePushAppend(tgt) {
		return
	}
	unread := targetUnreadCount(tgt.st)
	if _, err := c.srv.MobilePush.EnqueueMobilePushNotification(c.user, "INBOX", "", "", unread, time.Now().Unix()); err != nil {
		c.event(logging.LevelWarn, "mobile_push.append.fail", logging.Fields{"error": err.Error()})
	}
}

func (c *conn) shouldNotifyMobilePushAppend(tgt appendTarget) bool {
	if c.srv.MobilePush == nil || c.user == "" || tgt.fid != int64(mapi.PrivateFIDInbox) {
		return false
	}
	return !tgt.isPublic && !tgt.isArchive && !tgt.isShared && !tgt.remote
}

func targetUnreadCount(st *objectstore.Store) int {
	if st == nil {
		return 0
	}
	_, u, err := st.CountMessages(mapi.PrivateFIDInbox)
	if err != nil {
		return 0
	}
	return u
}

// cmdXApplePushService handles Apple Mail's XAPPLEPUSHSERVICE command to register
// an iOS/macOS device token for silent wakeup pushes.
func (c *conn) cmdXApplePushService(tag string, args []token) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	if c.srv.MobilePush == nil {
		c.no(tag, "XAPPLEPUSHSERVICE unavailable")
		return
	}
	enabled, cfgTopic, err := c.srv.MobilePush.ResolveEffectiveAPNSConfig(c.user)
	if err != nil || !enabled {
		c.no(tag, "XAPPLEPUSHSERVICE disabled")
		return
	}
	parsed, perr := parseXApplePushArgs(args)
	if perr != nil {
		c.bad(tag, perr.Error())
		return
	}
	if err := validateXAppleDeviceToken(parsed.deviceToken); err != nil {
		c.bad(tag, err.Error())
		return
	}
	mailboxes := parsed.mailboxes
	if len(mailboxes) == 0 {
		mailboxes = []string{"INBOX"}
	}
	_, uerr := c.srv.MobilePush.UpsertMobilePushDevice(directory.MobilePushDevice{
		Username:    c.user,
		Provider:    directory.MobilePushProviderAPNs,
		Protocol:    directory.MobilePushProtocolIMAPXApple,
		DeviceName:  "Apple Mail",
		DeviceToken: strings.ToLower(parsed.deviceToken),
		AccountID:   parsed.accountID,
		Subtopic:    parsed.subtopic,
		Topic:       cfgTopic,
		Mailboxes:   mailboxes,
	})
	if uerr != nil {
		c.no(tag, fmt.Sprintf("registration failed: %s", uerr.Error()))
		return
	}
	ver := parsed.version
	if ver == "" {
		ver = "2"
	}
	c.untagged(`XAPPLEPUSHSERVICE aps-version %s aps-topic %s`, quoteIMAP(ver), quoteIMAP(cfgTopic))
	c.ok(tag, "XAPPLEPUSHSERVICE completed")
}

type xapplePushParams struct {
	version     string
	accountID   string
	deviceToken string
	subtopic    string
	mailboxes   []string
}

func parseXApplePushArgs(args []token) (xapplePushParams, error) {
	var out xapplePushParams
	cur := &tokenCursor{toks: args}
	pairs := 0
	for !cur.empty() {
		tok, ok := cur.next()
		if !ok {
			break
		}
		key, kok := tok.str()
		if !kok {
			return xapplePushParams{}, fmt.Errorf("invalid XAPPLEPUSHSERVICE key")
		}
		if err := readXAppleKV(&out, strings.ToLower(strings.TrimSpace(key)), cur); err != nil {
			return xapplePushParams{}, err
		}
		pairs++
	}
	if pairs == 0 {
		return xapplePushParams{}, fmt.Errorf("XAPPLEPUSHSERVICE requires key-value pairs")
	}
	if out.accountID == "" {
		return xapplePushParams{}, fmt.Errorf("aps-account-id is required")
	}
	return out, nil
}

func readXAppleKV(out *xapplePushParams, key string, cur *tokenCursor) error {
	if key == "mailboxes" {
		mboxes, err := readXAppleMailboxes(cur)
		if err != nil {
			return err
		}
		out.mailboxes = mboxes
		return nil
	}
	valTok, ok := cur.next()
	if !ok {
		return fmt.Errorf("missing value for %s", key)
	}
	s, sok := valTok.str()
	if !sok {
		return fmt.Errorf("invalid value for %s", key)
	}
	assignXAppleField(out, key, strings.TrimSpace(s))
	return nil
}

func assignXAppleField(out *xapplePushParams, key, val string) {
	switch key {
	case "aps-version":
		out.version = val
	case "aps-account-id":
		out.accountID = val
	case "aps-device-token":
		out.deviceToken = val
	case "aps-subtopic":
		out.subtopic = val
	}
}

func readXAppleMailboxes(cur *tokenCursor) ([]string, error) {
	openTok, ok := cur.next()
	if !ok || openTok.kind != tLParen {
		return nil, fmt.Errorf("mailboxes must be a parenthesized list")
	}
	var out []string
	for {
		tok, ok := cur.next()
		if !ok {
			return nil, fmt.Errorf("unterminated mailboxes list")
		}
		if tok.kind == tRParen {
			return out, nil
		}
		name, sok := tok.str()
		if !sok {
			return nil, fmt.Errorf("invalid mailbox name in mailboxes list")
		}
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			out = append(out, trimmed)
		}
	}
}

func validateXAppleDeviceToken(raw string) error {
	tok := strings.TrimSpace(raw)
	if len(tok) < 16 || len(tok) > 512 || len(tok)%2 != 0 {
		return fmt.Errorf("invalid aps-device-token length")
	}
	if _, err := hex.DecodeString(tok); err != nil {
		return fmt.Errorf("aps-device-token must be hex encoded")
	}
	return nil
}

func quoteIMAP(v string) string {
	esc := strings.ReplaceAll(v, `\`, `\\`)
	esc = strings.ReplaceAll(esc, `"`, `\"`)
	return `"` + esc + `"`
}
