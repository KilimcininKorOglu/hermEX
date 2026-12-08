package ews

import (
	"net/http"
	"strings"
	"testing"
)

// TestGetFolderResolvesTheDesktopFolders covers the folders a desktop client
// asks for by name on connect. Answering "no such folder" for the recipient
// cache makes the client create one of its own, and the two never agree on
// which addresses it has autocompleted.
func TestGetFolderResolvesTheDesktopFolders(t *testing.T) {
	ts, _ := seededEWS(t)
	for _, c := range []struct{ id, name string }{
		{"archive", "Archive"},
		{"snoozed", "Snoozed"},
		{"conversationhistory", "Conversation History"},
		{"recipientcache", "Recipient Cache"},
		// The rest of the built-in hierarchy. Every mailbox holds these, so a client
		// that resolves the distinguished set must find each one.
		{"searchfolders", "Finder"},
		{"syncissues", "Sync Issues"},
		{"conflicts", "Conflicts"},
		{"localfailures", "Local Failures"},
		{"serverfailures", "Server Failures"},
		{"quickcontacts", "Quick Contacts"},
		{"imcontactlist", "IM Contacts List"},
	} {
		resp, out := soapPost(t, ts, distinguishedGetFolder(c.id), true)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: status = %d: %s", c.id, resp.StatusCode, out)
		}
		if !strings.Contains(out, `ResponseClass="Success"`) {
			t.Errorf("%s was not resolved: %s", c.id, out)
			continue
		}
		if !strings.Contains(out, c.name) {
			t.Errorf("%s did not carry the display name %q: %s", c.id, c.name, out)
		}
	}
}

// TestGetFolderRefusesAFolderTheMailboxLacks is the negative control: a name is
// resolved because the mailbox holds that folder, not because the name is known.
// An unprovisioned archive mailbox reports ErrorArchiveMailboxNotEnabled
// ([MS-OXWSCDATA] §2.2.5.24); unmapped folders such as voicemail stay ErrorFolderNotFound.
func TestGetFolderRefusesAFolderTheMailboxLacks(t *testing.T) {
	ts, _ := seededEWS(t)
	resp, before := soapPost(t, ts, findFolderReq("msgfolderroot", "Deep"), true)
	wantEq(t, "before FindFolder status", resp.StatusCode, http.StatusOK)
	for _, tc := range []struct {
		id, code string
	}{
		{"archivemsgfolderroot", "ErrorArchiveMailboxNotEnabled"},
		{"voicemail", "ErrorFolderNotFound"},
		{"favorites", "ErrorFolderNotFound"},
		{"", "ErrorFolderNotFound"},
		{"../../etc/passwd", "ErrorFolderNotFound"},
	} {
		resp, out := soapPost(t, ts, distinguishedGetFolder(tc.id), true)
		wantEq(t, tc.id+" status", resp.StatusCode, http.StatusOK)
		if !strings.Contains(out, tc.code) {
			t.Errorf("%s expected %s: %s", tc.id, tc.code, out)
		}
	}
	resp, after := soapPost(t, ts, findFolderReq("msgfolderroot", "Deep"), true)
	wantEq(t, "after FindFolder status", resp.StatusCode, http.StatusOK)
	wantEq(t, "folder tree after missing folder probes", after, before)
}
