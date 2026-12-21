package activesync

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/wbxml"
)

func seedForwardableMeeting(t *testing.T, dir, organizer, subject string, recurring bool) int64 {
	t.Helper()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	defer closeStore(t, st)
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{
		mapi.NameAppointmentStartWhole,
		mapi.NameAppointmentEndWhole,
		mapi.NameAppointmentLocation,
	})
	mustNoErr(t, "resolve props", err)
	start := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	props := mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Appointment"},
		{Tag: mapi.PrSubject, Value: subject},
		{Tag: mapi.PrBody, Value: "Quarterly review details"},
		{Tag: mapi.PrSentRepresentingSmtpAddress, Value: organizer},
		{Tag: mapi.PrSenderSmtpAddress, Value: organizer},
		{Tag: mapi.MakeTag(ids[0], mapi.PtSysTime), Value: mapi.UnixToNTTime(start)},
		{Tag: mapi.MakeTag(ids[1], mapi.PtSysTime), Value: mapi.UnixToNTTime(start.Add(time.Hour))},
		{Tag: mapi.MakeTag(ids[2], mapi.PtUnicode), Value: "Boardroom"},
	}
	if recurring {
		ical := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//hermEX//Test//EN\r\n" +
			"BEGIN:VEVENT\r\nUID:rec-fwd-1@hermex.test\r\nDTSTAMP:20261220T090000Z\r\n" +
			"DTSTART:20261228T100000Z\r\nDTEND:20261228T110000Z\r\n" +
			"RRULE:FREQ=WEEKLY;COUNT=3\r\nSUMMARY:" + subject + "\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
		props.Set(mapi.PrIcalOriginal, []byte(ical))
	}
	id, err := st.CreateMessage(int64(mapi.PrivateFIDCalendar), &oxcmail.Message{Props: props})
	mustNoErr(t, "create appointment", err)
	_, _, err = st.CreateManagedAttachment(id, "deck.txt", "text/plain", "", []byte("slides data"))
	mustNoErr(t, "attach deck", err)
	return id
}

func postSmartForwardProto(t *testing.T, url, proto string, body *wbxml.Node) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost,
		url+"/Microsoft-Server-ActiveSync?Cmd=SmartForward&User="+testUser+"&DeviceId=dev1&DeviceType=iPhone",
		bytes.NewReader(wbxml.Marshal(body)))
	mustNoErr(t, "new req", err)
	req.SetBasicAuth(testUser, testPass)
	req.Header.Set("Content-Type", "application/vnd.ms-sync.wbxml")
	req.Header.Set("MS-ASProtocolVersion", proto)
	resp, err := http.DefaultClient.Do(req)
	mustNoErr(t, "do SmartForward", err)
	raw, err := io.ReadAll(resp.Body)
	mustNoErr(t, "read resp", err)
	mustNoErr(t, "close resp", resp.Body.Close())
	return resp.StatusCode, raw
}

// TestCalendarForwardDeliversITIPAndAttachments verifies EAS 16.1 SmartForward
// sends an iTIP REQUEST, user body, and calendar attachments to Forwardees, and
// stamps NoteVerbForward on the source item ([MS-ASCMD] 2.2.1.19).
func TestCalendarForwardDeliversITIPAndAttachments(t *testing.T) {
	ts, aliceDir, bobDir := sendServer(t)
	id := seedForwardableMeeting(t, aliceDir, "org@hermex.test", "Q4 Review", false)

	req := wbxml.Elem(wbxml.CMSmartForward,
		wbxml.Elem(wbxml.CMSource,
			wbxml.Str(wbxml.CMFolderID, strconv.FormatInt(int64(mapi.PrivateFIDCalendar), 10)),
			wbxml.Str(wbxml.CMItemID, strconv.FormatInt(id, 10))),
		wbxml.Elem(wbxml.CMForwardees,
			wbxml.Elem(wbxml.CMForwardee,
				wbxml.Str(wbxml.CMName, "Bob Demir"),
				wbxml.Str(wbxml.CMEmail, bobUser))),
		wbxml.Elem(wbxml.ABBody,
			wbxml.Str(wbxml.ABType, "1"),
			wbxml.Str(wbxml.ABData, "Please join on my behalf.")))

	code, raw := postSmartForwardProto(t, ts.URL, "16.1", req)
	if code != http.StatusOK || len(raw) != 0 {
		t.Fatalf("SmartForward HTTP %d body=%q", code, raw)
	}
	got := firstRaw(t, bobDir, int64(mapi.PrivateFIDInbox))
	for _, want := range []string{"Fw: Q4 Review", "Please join on my behalf.", "text/calendar", "method=REQUEST", "deck.txt"} {
		if !strings.Contains(got, want) {
			t.Errorf("forwarded meeting missing %q:\n%s", want, got)
		}
	}
	calPart := extractCalendarPart(t, got)
	if !strings.Contains(calPart, "METHOD:REQUEST") {
		t.Errorf("decoded text/calendar part missing METHOD:REQUEST:\n%s", calPart)
	}
	st, err := objectstore.OpenExisting(aliceDir)
	mustNoErr(t, "open alice store", err)
	defer closeStore(t, st)
	pv, err := st.GetMessageProperties(id, mapi.PrLastVerbExecuted)
	mustNoErr(t, "read verb", err)
	if v, ok := pv.Get(mapi.PrLastVerbExecuted); !ok || v != mapi.NoteVerbForward {
		t.Fatalf("PrLastVerbExecuted = %v (ok=%v), want NoteVerbForward", v, ok)
	}
}

func extractCalendarPart(t *testing.T, raw string) string {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	mustNoErr(t, "read mail", err)
	mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	mustNoErr(t, "parse root media type", err)
	if !strings.HasPrefix(mediaType, "multipart/") {
		return ""
	}
	return walkCalendarPart(t, msg.Body, params["boundary"])
}

func walkCalendarPart(t *testing.T, r io.Reader, boundary string) string {
	t.Helper()
	mr := multipart.NewReader(r, boundary)
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			return ""
		}
		mustNoErr(t, "next part", err)
		mt, params, err := mime.ParseMediaType(p.Header.Get("Content-Type"))
		if err != nil {
			continue
		}
		if strings.HasPrefix(mt, "multipart/") {
			if found := walkCalendarPart(t, p, params["boundary"]); found != "" {
				return found
			}
			continue
		}
		if mt == "text/calendar" {
			return readCalendarPartPayload(t, p)
		}
	}
}

func readCalendarPartPayload(t *testing.T, p *multipart.Part) string {
	t.Helper()
	data, err := io.ReadAll(p)
	mustNoErr(t, "read calendar part", err)
	if strings.EqualFold(strings.TrimSpace(p.Header.Get("Content-Transfer-Encoding")), "base64") {
		dec, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.ReplaceAll(string(data), "\r", ""), "\n", ""))
		mustNoErr(t, "decode base64 calendar part", err)
		return string(dec)
	}
	return string(data)
}

// TestCalendarForwardValidationStatuses verifies [MS-ASCMD] SmartForward status
// codes: 103 (pre-16.0), 178 (MIME mixed with Forwardees), 179 (missing/bad
// Forwardees), 104 (bad InstanceId), 146 (InstanceId on non-recurring), and
// 150 (missing source item).
func TestCalendarForwardValidationStatuses(t *testing.T) {
	ts, aliceDir, bobDir := sendServer(t)
	if bobDir == "" {
		t.Fatal("sendServer returned empty bob mailbox dir")
	}
	nonRecID := seedForwardableMeeting(t, aliceDir, testUser, "Single Event", false)
	recID := seedForwardableMeeting(t, aliceDir, testUser, "Weekly Sync", true)
	calID := strconv.FormatInt(int64(mapi.PrivateFIDCalendar), 10)

	cases := []struct {
		name  string
		proto string
		node  *wbxml.Node
		want  string
	}{
		{
			name:  "pre-16.0 rejected",
			proto: "14.1",
			node: wbxml.Elem(wbxml.CMSmartForward,
				wbxml.Elem(wbxml.CMSource, wbxml.Str(wbxml.CMFolderID, calID), wbxml.Str(wbxml.CMItemID, strconv.FormatInt(nonRecID, 10))),
				wbxml.Elem(wbxml.CMForwardees, wbxml.Elem(wbxml.CMForwardee, wbxml.Str(wbxml.CMEmail, bobUser)))),
			want: "103",
		},
		{
			name:  "MIME mixed with Forwardees",
			proto: "16.1",
			node: wbxml.Elem(wbxml.CMSmartForward,
				wbxml.Elem(wbxml.CMSource, wbxml.Str(wbxml.CMFolderID, calID), wbxml.Str(wbxml.CMItemID, strconv.FormatInt(nonRecID, 10))),
				wbxml.Elem(wbxml.CMForwardees, wbxml.Elem(wbxml.CMForwardee, wbxml.Str(wbxml.CMEmail, bobUser))),
				wbxml.Opaque(wbxml.CMMIME, []byte("Subject: x\r\n\r\ny"))),
			want: "178",
		},
		{
			name:  "invalid forwardee email",
			proto: "16.1",
			node: wbxml.Elem(wbxml.CMSmartForward,
				wbxml.Elem(wbxml.CMSource, wbxml.Str(wbxml.CMFolderID, calID), wbxml.Str(wbxml.CMItemID, strconv.FormatInt(nonRecID, 10))),
				wbxml.Elem(wbxml.CMForwardees, wbxml.Elem(wbxml.CMForwardee, wbxml.Str(wbxml.CMEmail, "not-an-email")))),
			want: "179",
		},
		{
			name:  "invalid InstanceId",
			proto: "16.1",
			node: wbxml.Elem(wbxml.CMSmartForward,
				wbxml.Elem(wbxml.CMSource, wbxml.Str(wbxml.CMFolderID, calID), wbxml.Str(wbxml.CMItemID, strconv.FormatInt(recID, 10)), wbxml.Str(wbxml.CMInstanceID, "bad-date")),
				wbxml.Elem(wbxml.CMForwardees, wbxml.Elem(wbxml.CMForwardee, wbxml.Str(wbxml.CMEmail, bobUser)))),
			want: "104",
		},
		{
			name:  "InstanceId on non-recurring",
			proto: "16.1",
			node: wbxml.Elem(wbxml.CMSmartForward,
				wbxml.Elem(wbxml.CMSource, wbxml.Str(wbxml.CMFolderID, calID), wbxml.Str(wbxml.CMItemID, strconv.FormatInt(nonRecID, 10)), wbxml.Str(wbxml.CMInstanceID, "2026-12-28T10:00:00Z")),
				wbxml.Elem(wbxml.CMForwardees, wbxml.Elem(wbxml.CMForwardee, wbxml.Str(wbxml.CMEmail, bobUser)))),
			want: "146",
		},
		{
			name:  "missing source item",
			proto: "16.1",
			node: wbxml.Elem(wbxml.CMSmartForward,
				wbxml.Elem(wbxml.CMSource, wbxml.Str(wbxml.CMFolderID, calID), wbxml.Str(wbxml.CMItemID, "999999")),
				wbxml.Elem(wbxml.CMForwardees, wbxml.Elem(wbxml.CMForwardee, wbxml.Str(wbxml.CMEmail, bobUser)))),
			want: "150",
		},
	}
	for _, tc := range cases {
		code, raw := postSmartForwardProto(t, ts.URL, tc.proto, tc.node)
		if code != http.StatusOK {
			t.Fatalf("%s: HTTP %d, want 200", tc.name, code)
		}
		root, err := wbxml.Unmarshal(raw)
		mustNoErr(t, tc.name+" unmarshal", err)
		wantEq(t, tc.name+" status", root.ChildText(wbxml.CMStatus), tc.want)
	}
}
