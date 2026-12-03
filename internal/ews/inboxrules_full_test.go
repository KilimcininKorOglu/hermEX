package ews

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxews"
)

type fullWireAddr struct {
	Name         string `xml:"Name"`
	EmailAddress string `xml:"EmailAddress"`
	RoutingType  string `xml:"RoutingType"`
}

type fullWirePredicates struct {
	Categories                   []string       `xml:"Categories>String"`
	ContainsBodyStrings          []string       `xml:"ContainsBodyStrings>String"`
	ContainsHeaderStrings        []string       `xml:"ContainsHeaderStrings>String"`
	ContainsRecipientStrings     []string       `xml:"ContainsRecipientStrings>String"`
	ContainsSenderStrings        []string       `xml:"ContainsSenderStrings>String"`
	ContainsSubjectOrBodyStrings []string       `xml:"ContainsSubjectOrBodyStrings>String"`
	ContainsSubjectStrings       []string       `xml:"ContainsSubjectStrings>String"`
	FlaggedForAction             string         `xml:"FlaggedForAction"`
	FromAddresses                []fullWireAddr `xml:"FromAddresses>Address"`
	HasAttachments               bool           `xml:"HasAttachments"`
	Importance                   string         `xml:"Importance"`
	IsApprovalRequest            bool           `xml:"IsApprovalRequest"`
	IsAutomaticForward           bool           `xml:"IsAutomaticForward"`
	IsAutomaticReply             bool           `xml:"IsAutomaticReply"`
	IsEncrypted                  bool           `xml:"IsEncrypted"`
	IsMeetingRequest             bool           `xml:"IsMeetingRequest"`
	IsMeetingResponse            bool           `xml:"IsMeetingResponse"`
	IsNDR                        bool           `xml:"IsNDR"`
	IsReadReceipt                bool           `xml:"IsReadReceipt"`
	IsSigned                     bool           `xml:"IsSigned"`
	IsVoicemail                  bool           `xml:"IsVoicemail"`
	ItemClasses                  []string       `xml:"ItemClasses>String"`
	NotSentToMe                  bool           `xml:"NotSentToMe"`
	SentCcMe                     bool           `xml:"SentCcMe"`
	SentOnlyToMe                 bool           `xml:"SentOnlyToMe"`
	SentToAddresses              []fullWireAddr `xml:"SentToAddresses>Address"`
	SentToMe                     bool           `xml:"SentToMe"`
	SentToOrCcMe                 bool           `xml:"SentToOrCcMe"`
	Sensitivity                  string         `xml:"Sensitivity"`
	WithinDateRange              *struct {
		StartDateTime string `xml:"StartDateTime"`
		EndDateTime   string `xml:"EndDateTime"`
	} `xml:"WithinDateRange"`
	WithinSizeRange *struct {
		MinimumSize *int `xml:"MinimumSize"`
		MaximumSize *int `xml:"MaximumSize"`
	} `xml:"WithinSizeRange"`
}

type fullWireActions struct {
	AssignCategories []string `xml:"AssignCategories>String"`
	CopyToFolder     *struct {
		FolderID struct {
			ID string `xml:"Id,attr"`
		} `xml:"FolderId"`
	} `xml:"CopyToFolder"`
	Delete                          bool           `xml:"Delete"`
	ForwardAsAttachmentToRecipients []fullWireAddr `xml:"ForwardAsAttachmentToRecipients>Address"`
	ForwardToRecipients             []fullWireAddr `xml:"ForwardToRecipients>Address"`
	MarkImportance                  string         `xml:"MarkImportance"`
	MarkAsRead                      bool           `xml:"MarkAsRead"`
	MoveToFolder                    *struct {
		FolderID struct {
			ID string `xml:"Id,attr"`
		} `xml:"FolderId"`
	} `xml:"MoveToFolder"`
	PermanentDelete        bool           `xml:"PermanentDelete"`
	RedirectToRecipients   []fullWireAddr `xml:"RedirectToRecipients>Address"`
	ServerReplyWithMessage *struct {
		ID string `xml:"Id,attr"`
	} `xml:"ServerReplyWithMessage"`
	StopProcessingRules bool `xml:"StopProcessingRules"`
}

type fullWireRule struct {
	RuleID         string              `xml:"RuleId"`
	DisplayName    string              `xml:"DisplayName"`
	Priority       int                 `xml:"Priority"`
	IsEnabled      bool                `xml:"IsEnabled"`
	IsNotSupported bool                `xml:"IsNotSupported"`
	IsInError      bool                `xml:"IsInError"`
	Conditions     *fullWirePredicates `xml:"Conditions"`
	Exceptions     *fullWirePredicates `xml:"Exceptions"`
	Actions        *fullWireActions    `xml:"Actions"`
}

func getFullInboxRules(t *testing.T, ts *httptest.Server) []fullWireRule {
	t.Helper()
	resp, out := soapPost(t, ts, getInboxRulesReq(), true)
	wantEq(t, "GetInboxRules status", resp.StatusCode, http.StatusOK)
	var env struct {
		Rules []fullWireRule `xml:"Body>GetInboxRulesResponse>InboxRules>Rule"`
	}
	mustNoErr(t, "unmarshal full GetInboxRules", xml.Unmarshal([]byte(out), &env))
	return env.Rules
}

func mustSuccessUpdate(t *testing.T, ts *httptest.Server, ops string) {
	t.Helper()
	resp, out := soapPost(t, ts, updateInboxRulesReq(ops), true)
	wantEq(t, "UpdateInboxRules status", resp.StatusCode, http.StatusOK)
	wantContains(t, "UpdateInboxRules success", out, `ResponseClass="Success"`)
}

// TestInboxRulesExceptionsAndEvaluation verifies Exceptions creation, round-trip,
// exceptions-only rules, empty Exceptions, and actual store evaluation suppression.
func TestInboxRulesExceptionsAndEvaluation(t *testing.T) {
	ts, dir := seededEWS(t)
	ruleCondExc := `<t:DisplayName>ExceptVIP</t:DisplayName><t:Priority>1</t:Priority><t:IsEnabled>true</t:IsEnabled>` +
		`<t:Conditions>` + subjectCond("report") + `</t:Conditions>` +
		`<t:Exceptions><t:ContainsSenderStrings><t:String>vip@</t:String></t:ContainsSenderStrings><t:Sensitivity>Confidential</t:Sensitivity></t:Exceptions>` +
		`<t:Actions><t:MarkAsRead>true</t:MarkAsRead></t:Actions>`
	ruleExcOnly := `<t:DisplayName>ExcOnly</t:DisplayName><t:Priority>2</t:Priority><t:IsEnabled>true</t:IsEnabled>` +
		`<t:Conditions/><t:Exceptions><t:HasAttachments>true</t:HasAttachments></t:Exceptions>` +
		`<t:Actions><t:Delete>true</t:Delete></t:Actions>`
	mustSuccessUpdate(t, ts, createRuleOp(ruleCondExc)+createRuleOp(ruleExcOnly))

	got := getFullInboxRules(t, ts)
	wantEq(t, "rule count", len(got), 2)
	wantEq(t, "first rule unsupported", got[0].IsNotSupported, false)
	if got[0].Exceptions == nil || len(got[0].Exceptions.ContainsSenderStrings) != 1 || got[0].Exceptions.Sensitivity != "Confidential" {
		t.Fatalf("exceptions round-trip mismatch: %+v", got[0].Exceptions)
	}
	if got[1].Exceptions == nil || !got[1].Exceptions.HasAttachments {
		t.Fatalf("exceptions-only rule mismatch: %+v", got[1].Exceptions)
	}

	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	defer mustCloseStore(t, st)
	inbox := int64(mapi.PrivateFIDInbox)
	attachMime := "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b1\r\n\r\n" +
		"--b1\r\nContent-Type: text/plain\r\n\r\nhi\r\n" +
		"--b1\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"a.bin\"\r\n\r\nxyz\r\n--b1--\r\n"
	mVIP, err := st.AppendMessage(inbox, []byte("From: vip@ext.com\r\nSubject: Q1 report\r\n"+attachMime), time.Now(), 0)
	mustNoErr(t, "append vip", err)
	mHit, err := st.AppendMessage(inbox, []byte("From: user@ext.com\r\nSubject: Q1 report\r\n"+attachMime), time.Now(), 0)
	mustNoErr(t, "append hit", err)
	mNorm, err := st.AppendMessage(inbox, []byte("From: other@ext.com\r\nSubject: plain\r\n\r\nhi\r\n"), time.Now(), 0)
	mustNoErr(t, "append normal", err)

	resVIP, err := st.ApplyInboxRules(mVIP, time.Now().Unix())
	mustNoErr(t, "eval vip", err)
	wantEq(t, "vip outbound actions", len(resVIP.Forwards)+len(resVIP.Bounces)+len(resVIP.AutoReplies), 0)
	resHit, err := st.ApplyInboxRules(mHit, time.Now().Unix())
	mustNoErr(t, "eval hit", err)
	wantEq(t, "hit outbound actions", len(resHit.Forwards)+len(resHit.Bounces)+len(resHit.AutoReplies), 0)
	resNorm, err := st.ApplyInboxRules(mNorm, time.Now().Unix())
	mustNoErr(t, "eval normal", err)
	wantEq(t, "normal outbound actions", len(resNorm.Forwards)+len(resNorm.Bounces)+len(resNorm.AutoReplies), 0)

	vipInfo, err := st.MessageByUID(inbox, mVIP.UID)
	mustNoErr(t, "vip info", err)
	wantEq(t, "vip stays unread (excepted)", vipInfo.Flags&objectstore.FlagSeen != 0, false)
	hitInfo, err := st.MessageByUID(inbox, mHit.UID)
	mustNoErr(t, "hit info", err)
	wantEq(t, "non-vip report marked read", hitInfo.Flags&objectstore.FlagSeen != 0, true)
	normInfo, err := st.MessageByUID(inbox, mNorm.UID)
	if err == nil || normInfo.UID != 0 {
		t.Error("normal message without attachment should be deleted by ExcOnly rule")
	}
}

// TestInboxRulesAllPredicatesRoundTrip verifies all 30 supported predicates
// round-trip through UpdateInboxRules and GetInboxRules.
func TestInboxRulesAllPredicatesRoundTrip(t *testing.T) {
	ts, predsDir := seededEWS(t)
	if predsDir == "" {
		t.Fatal("missing test store dir")
	}
	condsA := `<t:Categories><t:String>Finance</t:String></t:Categories>` +
		`<t:ContainsBodyStrings><t:String>wire</t:String></t:ContainsBodyStrings>` +
		`<t:ContainsHeaderStrings><t:String>X-Tag</t:String></t:ContainsHeaderStrings>` +
		`<t:ContainsRecipientStrings><t:String>team@</t:String></t:ContainsRecipientStrings>` +
		`<t:ContainsSenderStrings><t:String>sender@</t:String></t:ContainsSenderStrings>` +
		`<t:ContainsSubjectOrBodyStrings><t:String>urgent</t:String></t:ContainsSubjectOrBodyStrings>` +
		`<t:ContainsSubjectStrings><t:String>sub</t:String></t:ContainsSubjectStrings>` +
		`<t:FlaggedForAction>FollowUp</t:FlaggedForAction>` +
		`<t:FromAddresses><t:Address><t:Name>Boss</t:Name><t:EmailAddress>boss@ext.com</t:EmailAddress><t:RoutingType>SMTP</t:RoutingType></t:Address></t:FromAddresses>` +
		`<t:HasAttachments>true</t:HasAttachments>` +
		`<t:Importance>High</t:Importance>` +
		`<t:IsApprovalRequest>true</t:IsApprovalRequest>` +
		`<t:IsAutomaticForward>true</t:IsAutomaticForward>` +
		`<t:IsAutomaticReply>true</t:IsAutomaticReply>` +
		`<t:IsEncrypted>true</t:IsEncrypted>`
	condsB := `<t:IsMeetingRequest>true</t:IsMeetingRequest>` +
		`<t:IsMeetingResponse>true</t:IsMeetingResponse>` +
		`<t:IsNDR>true</t:IsNDR>` +
		`<t:IsReadReceipt>true</t:IsReadReceipt>` +
		`<t:IsSigned>true</t:IsSigned>` +
		`<t:IsVoicemail>true</t:IsVoicemail>` +
		`<t:ItemClasses><t:String>IPM.Note.Custom</t:String></t:ItemClasses>` +
		`<t:NotSentToMe>true</t:NotSentToMe>` +
		`<t:SentCcMe>true</t:SentCcMe>` +
		`<t:SentOnlyToMe>true</t:SentOnlyToMe>` +
		`<t:SentToAddresses><t:Address><t:EmailAddress>rcpt@ext.com</t:EmailAddress><t:RoutingType>SMTP</t:RoutingType></t:Address></t:SentToAddresses>` +
		`<t:SentToMe>true</t:SentToMe>` +
		`<t:SentToOrCcMe>true</t:SentToOrCcMe>` +
		`<t:Sensitivity>Private</t:Sensitivity>` +
		`<t:WithinDateRange><t:StartDateTime>2026-01-01T00:00:00Z</t:StartDateTime><t:EndDateTime>2026-12-31T23:59:59Z</t:EndDateTime></t:WithinDateRange>` +
		`<t:WithinSizeRange><t:MinimumSize>10</t:MinimumSize><t:MaximumSize>500</t:MaximumSize></t:WithinSizeRange>`

	mustSuccessUpdate(t, ts,
		createRuleOp(ruleBody("PredsA", 1, condsA, `<t:MarkAsRead>true</t:MarkAsRead>`))+
			createRuleOp(ruleBody("PredsB", 2, condsB, `<t:Delete>true</t:Delete>`)))

	got := getFullInboxRules(t, ts)
	wantEq(t, "two predicate rules", len(got), 2)
	verifyPredsA(t, got[0].Conditions)
	verifyPredsB(t, got[1].Conditions)
}

func verifyPredsA(t *testing.T, c *fullWirePredicates) {
	t.Helper()
	if c == nil {
		t.Fatal("PredsA conditions missing")
	}
	wantEq(t, "Categories", strings.Join(c.Categories, ","), "Finance")
	wantEq(t, "ContainsBodyStrings", strings.Join(c.ContainsBodyStrings, ","), "wire")
	wantEq(t, "ContainsHeaderStrings", strings.Join(c.ContainsHeaderStrings, ","), "X-Tag")
	wantEq(t, "ContainsRecipientStrings", strings.Join(c.ContainsRecipientStrings, ","), "team@")
	wantEq(t, "ContainsSenderStrings", strings.Join(c.ContainsSenderStrings, ","), "sender@")
	wantEq(t, "ContainsSubjectOrBodyStrings", strings.Join(c.ContainsSubjectOrBodyStrings, ","), "urgent")
	wantEq(t, "ContainsSubjectStrings", strings.Join(c.ContainsSubjectStrings, ","), "sub")
	wantEq(t, "FlaggedForAction", c.FlaggedForAction, "FollowUp")
	wantEq(t, "HasAttachments", c.HasAttachments, true)
	wantEq(t, "Importance", c.Importance, "High")
	wantEq(t, "IsApprovalRequest", c.IsApprovalRequest, true)
	wantEq(t, "IsAutomaticForward", c.IsAutomaticForward, true)
	wantEq(t, "IsAutomaticReply", c.IsAutomaticReply, true)
	wantEq(t, "IsEncrypted", c.IsEncrypted, true)
	if len(c.FromAddresses) != 1 || c.FromAddresses[0].EmailAddress != "boss@ext.com" {
		t.Errorf("FromAddresses = %+v", c.FromAddresses)
	}
}

func verifyPredsB(t *testing.T, c *fullWirePredicates) {
	t.Helper()
	if c == nil {
		t.Fatal("PredsB conditions missing")
	}
	boolChecks := []struct {
		name string
		got  bool
	}{
		{"IsMeetingRequest", c.IsMeetingRequest},
		{"IsMeetingResponse", c.IsMeetingResponse},
		{"IsNDR", c.IsNDR},
		{"IsReadReceipt", c.IsReadReceipt},
		{"IsSigned", c.IsSigned},
		{"IsVoicemail", c.IsVoicemail},
		{"NotSentToMe", c.NotSentToMe},
		{"SentCcMe", c.SentCcMe},
		{"SentOnlyToMe", c.SentOnlyToMe},
		{"SentToMe", c.SentToMe},
		{"SentToOrCcMe", c.SentToOrCcMe},
	}
	for _, bc := range boolChecks {
		wantEq(t, bc.name, bc.got, true)
	}
	verifyPredsBMetaAndRanges(t, c)
}

func verifyPredsBMetaAndRanges(t *testing.T, c *fullWirePredicates) {
	t.Helper()
	wantEq(t, "ItemClasses", strings.Join(c.ItemClasses, ","), "IPM.Note.Custom")
	wantEq(t, "Sensitivity", c.Sensitivity, "Private")
	checkSingleAddr(t, "SentToAddresses", c.SentToAddresses, "rcpt@ext.com")
	verifyPredsBRanges(t, c)
}

func verifyPredsBRanges(t *testing.T, c *fullWirePredicates) {
	t.Helper()
	if c.WithinDateRange == nil || c.WithinDateRange.StartDateTime != "2026-01-01T00:00:00Z" || c.WithinDateRange.EndDateTime != "2026-12-31T23:59:59Z" {
		t.Errorf("WithinDateRange = %+v", c.WithinDateRange)
	}
	if c.WithinSizeRange == nil || c.WithinSizeRange.MinimumSize == nil || *c.WithinSizeRange.MinimumSize != 10 || c.WithinSizeRange.MaximumSize == nil || *c.WithinSizeRange.MaximumSize != 500 {
		t.Errorf("WithinSizeRange = %+v", c.WithinSizeRange)
	}
}

// TestInboxRulesAllActionsRoundTrip verifies all 12 supported actions plus
// standalone StopProcessingRules.
func TestInboxRulesAllActionsRoundTrip(t *testing.T) {
	ts, dir := seededEWS(t)
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	drafts := int64(mapi.PrivateFIDDraft)
	tplID, err := st.CreateMessage(drafts, &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrSubject, Value: "ReplyTpl"},
		{Tag: mapi.PrBody, Value: "Template body"},
	}})
	mustNoErr(t, "create template", err)
	tplItemID := oxews.EncodeItemID(oxews.ItemID{FolderID: drafts, MessageID: tplID})
	mustCloseStore(t, st)

	actsA := `<t:AssignCategories><t:String>Red</t:String><t:String>VIP</t:String></t:AssignCategories>` +
		`<t:CopyToFolder><t:DistinguishedFolderId Id="drafts"/></t:CopyToFolder>` +
		`<t:ForwardAsAttachmentToRecipients><t:Address><t:EmailAddress>att@ext.com</t:EmailAddress></t:Address></t:ForwardAsAttachmentToRecipients>` +
		`<t:ForwardToRecipients><t:Address><t:EmailAddress>fwd@ext.com</t:EmailAddress></t:Address></t:ForwardToRecipients>` +
		`<t:MarkImportance>High</t:MarkImportance>` +
		`<t:MarkAsRead>true</t:MarkAsRead>` +
		`<t:MoveToFolder><t:DistinguishedFolderId Id="archive"/></t:MoveToFolder>` +
		`<t:RedirectToRecipients><t:Address><t:EmailAddress>red@ext.com</t:EmailAddress></t:Address></t:RedirectToRecipients>` +
		`<t:ServerReplyWithMessage Id="` + tplItemID + `"/>`
	actsB := `<t:PermanentDelete>true</t:PermanentDelete><t:StopProcessingRules>true</t:StopProcessingRules>`
	actsStopOnly := `<t:StopProcessingRules>true</t:StopProcessingRules>`

	mustSuccessUpdate(t, ts,
		createRuleOp(ruleBody("ActsA", 1, subjectCond("a"), actsA))+
			createRuleOp(ruleBody("ActsB", 2, subjectCond("b"), actsB))+
			createRuleOp(ruleBody("StopOnly", 3, subjectCond("c"), actsStopOnly)))

	got := getFullInboxRules(t, ts)
	wantEq(t, "action rules count", len(got), 3)
	verifyActsA(t, got[0].Actions)
	wantEq(t, "PermanentDelete", got[1].Actions.PermanentDelete, true)
	wantEq(t, "ActsB StopProcessingRules", got[1].Actions.StopProcessingRules, true)
	wantEq(t, "StopOnly StopProcessingRules", got[2].Actions.StopProcessingRules, true)
	wantEq(t, "StopOnly Delete", got[2].Actions.Delete, false)
}

func verifyActsA(t *testing.T, a *fullWireActions) {
	t.Helper()
	if a == nil {
		t.Fatal("ActsA actions missing")
	}
	wantEq(t, "AssignCategories", strings.Join(a.AssignCategories, ","), "Red,VIP")
	wantEq(t, "MarkImportance", a.MarkImportance, "High")
	wantEq(t, "MarkAsRead", a.MarkAsRead, true)
	checkActFolder(t, "CopyToFolder", a.CopyToFolder, int64(mapi.PrivateFIDDraft))
	checkActFolder(t, "MoveToFolder", a.MoveToFolder, int64(mapi.PrivateFIDArchive))
	checkSingleAddr(t, "ForwardAsAttachmentToRecipients", a.ForwardAsAttachmentToRecipients, "att@ext.com")
	checkSingleAddr(t, "ForwardToRecipients", a.ForwardToRecipients, "fwd@ext.com")
	checkSingleAddr(t, "RedirectToRecipients", a.RedirectToRecipients, "red@ext.com")
	if a.ServerReplyWithMessage == nil || a.ServerReplyWithMessage.ID == "" {
		t.Errorf("ServerReplyWithMessage = %+v", a.ServerReplyWithMessage)
	}
}

func checkActFolder(t *testing.T, name string, got *struct {
	FolderID struct {
		ID string `xml:"Id,attr"`
	} `xml:"FolderId"`
}, fid int64) {
	t.Helper()
	want := oxews.EncodeFolderID(fid)
	if got == nil || got.FolderID.ID != want {
		t.Errorf("%s = %+v, want %q", name, got, want)
	}
}

func checkSingleAddr(t *testing.T, name string, list []fullWireAddr, wantEmail string) {
	t.Helper()
	if len(list) != 1 || list[0].EmailAddress != wantEmail {
		t.Errorf("%s = %+v, want [%s]", name, list, wantEmail)
	}
}

type aliasDir struct {
	directory.StaticAccounts
}

func (a aliasDir) Identities(user string) ([]string, error) {
	return []string{testUser, "alias@hermex.test"}, nil
}

// TestInboxRulesValidationSecurityAndIsInError tests MailboxSmtpAddress access
// control, the 4 explicit UnsupportedRule fields, MS-OXWSRULES error codes,
// hostile inputs, and IsInError emission.
func TestInboxRulesValidationSecurityAndIsInError(t *testing.T) {
	dir := provisionedDir(t)
	bobDir := provisionedDir(t)
	accs := aliasDir{StaticAccounts: directory.StaticAccounts{
		testUser:            {Password: testPass, MailboxPath: dir},
		"alias@hermex.test": {Password: testPass, MailboxPath: dir},
		"bob@hermex.test":   {Password: testPass, MailboxPath: bobDir},
	}}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	t.Cleanup(ts.Close)

	seedRule(t, dir, objectstore.Rule{
		Name: "ErroredRule", Sequence: 1, State: mapi.RuleStateEnabled | mapi.RuleStateError,
		Condition: objectstore.RuleSubjectContains("err"),
		Actions:   mapi.RuleActions{Blocks: []mapi.ActionBlock{objectstore.RuleMarkReadAction()}},
	})
	rules := getFullInboxRules(t, ts)
	wantEq(t, "IsInError", rules[0].IsInError, true)

	// Foreign MailboxSmtpAddress denied; alias allowed.
	resp, out := soapPost(t, ts, wrapRequest(`<GetInboxRules xmlns="`+nsMessages+`"><MailboxSmtpAddress>bob@hermex.test</MailboxSmtpAddress></GetInboxRules>`), true)
	wantEq(t, "foreign get status", resp.StatusCode, http.StatusOK)
	wantContains(t, "foreign get code", out, "ErrorAccessDenied")

	respAlias, outAlias := soapPost(t, ts, wrapRequest(`<GetInboxRules xmlns="`+nsMessages+`"><MailboxSmtpAddress>alias@hermex.test</MailboxSmtpAddress></GetInboxRules>`), true)
	wantEq(t, "alias get status", respAlias.StatusCode, http.StatusOK)
	wantContains(t, "alias get code", outAlias, `ResponseClass="Success"`)

	respForeignUpd, outForeignUpd := soapPost(t, ts, wrapRequest(`<UpdateInboxRules xmlns="`+nsMessages+`"><MailboxSmtpAddress>bob@hermex.test</MailboxSmtpAddress><Operations/></UpdateInboxRules>`), true)
	wantEq(t, "foreign update status", respForeignUpd.StatusCode, http.StatusOK)
	wantContains(t, "foreign update code", outForeignUpd, "ErrorAccessDenied")

	verifyValidationErrorCases(t, ts, rules[0].RuleID)
}

func verifyValidationErrorCases(t *testing.T, ts *httptest.Server, existingRuleID string) {
	t.Helper()
	badFolder := oxews.EncodeFolderID(999999)
	badTpl := oxews.EncodeItemID(oxews.ItemID{FolderID: int64(mapi.PrivateFIDDraft), MessageID: 999999})
	foreignTpl := oxews.EncodeItemID(oxews.ItemID{FolderID: int64(mapi.PrivateFIDDraft), MessageID: 1, Mailbox: "bob@hermex.test"})
	cases := []struct {
		name     string
		opXML    string
		wantCode string
		wantURI  string
	}{
		{"FromConnectedAccounts", createRuleOp(ruleBody("u1", 2, `<t:FromConnectedAccounts><t:String>a</t:String></t:FromConnectedAccounts>`, `<t:Delete>true</t:Delete>`)), "UnsupportedRule", "Condition:FromConnectedAccounts"},
		{"MessageClassifications", createRuleOp(ruleBody("u2", 2, `<t:MessageClassifications><t:String>a</t:String></t:MessageClassifications>`, `<t:Delete>true</t:Delete>`)), "UnsupportedRule", "Condition:MessageClassifications"},
		{"SendSMSAlert", createRuleOp(ruleBody("u3", 2, subjectCond("x"), `<t:SendSMSAlertToRecipients><t:Address><t:EmailAddress>123</t:EmailAddress></t:Address></t:SendSMSAlertToRecipients>`)), "UnsupportedRule", "Action:SendSMSAlertToRecipients"},
		{"ExceptionIsPermissionControlled", createRuleOp(`<t:DisplayName>u4</t:DisplayName><t:Priority>2</t:Priority><t:IsEnabled>true</t:IsEnabled><t:Exceptions><t:IsPermissionControlled>true</t:IsPermissionControlled></t:Exceptions><t:Actions><t:Delete>true</t:Delete></t:Actions>`), "UnsupportedRule", "Exception:IsPermissionControlled"},
		{"CreateWithRuleId", createRuleOp(`<t:RuleId>1</t:RuleId>` + ruleBody("c1", 2, subjectCond("x"), `<t:Delete>true</t:Delete>`)), "CreateWithRuleId", "RuleId"},
		{"RuleNotFound", deleteRuleOp("999999"), "RuleNotFound", "RuleId"},
		{"DuplicateOpSameRule", deleteRuleOp(existingRuleID) + deleteRuleOp(existingRuleID), "DuplicatedOperationOnTheSameRule", "RuleId"},
		{"EmptyDisplayName", createRuleOp(ruleBody("   ", 2, subjectCond("x"), `<t:Delete>true</t:Delete>`)), "EmptyValueFound", "DisplayName"},
		{"FolderDoesNotExist", createRuleOp(ruleBody("f1", 2, subjectCond("x"), `<t:MoveToFolder><t:FolderId Id="`+badFolder+`"/></t:MoveToFolder>`)), "FolderDoesNotExist", "Action:MoveToFolder"},
		{"InvalidDateRange", createRuleOp(ruleBody("d1", 2, `<t:WithinDateRange><t:StartDateTime>2026-12-31T00:00:00Z</t:StartDateTime><t:EndDateTime>2026-01-01T00:00:00Z</t:EndDateTime></t:WithinDateRange>`, `<t:Delete>true</t:Delete>`)), "InvalidDateRange", "Condition:WithinDateRange"},
		{"SizeLessThanZero", createRuleOp(ruleBody("s1", 2, `<t:WithinSizeRange><t:MinimumSize>-1</t:MinimumSize></t:WithinSizeRange>`, `<t:Delete>true</t:Delete>`)), "SizeLessThanZero", "Condition:WithinSizeRange"},
		{"InvalidSizeRange", createRuleOp(ruleBody("s2", 2, `<t:WithinSizeRange><t:MinimumSize>100</t:MinimumSize><t:MaximumSize>50</t:MaximumSize></t:WithinSizeRange>`, `<t:Delete>true</t:Delete>`)), "InvalidSizeRange", "Condition:WithinSizeRange"},
		{"InvalidAddressCRLF", createRuleOp(ruleBody("a1", 2, subjectCond("x"), `<t:ForwardToRecipients><t:Address><t:EmailAddress>bad`+"\n"+`@ext.com</t:EmailAddress></t:Address></t:ForwardToRecipients>`)), "InvalidAddress", "Action:ForwardToRecipients"},
		{"UnsupportedAddressMAPIPDL", createRuleOp(ruleBody("a2", 2, subjectCond("x"), `<t:RedirectToRecipients><t:Address><t:EmailAddress>list@ext.com</t:EmailAddress><t:RoutingType>MAPIPDL</t:RoutingType></t:Address></t:RedirectToRecipients>`)), "UnsupportedAddress", "Action:RedirectToRecipients"},
		{"InvalidTemplateItemId", createRuleOp(ruleBody("r1", 2, subjectCond("x"), `<t:ServerReplyWithMessage Id="not-a-valid-id"/>`)), "InvalidValue", "Action:ServerReplyWithMessage"},
		{"MissingTemplateItemId", createRuleOp(ruleBody("r2", 2, subjectCond("x"), `<t:ServerReplyWithMessage Id="`+badTpl+`"/>`)), "InvalidValue", "Action:ServerReplyWithMessage"},
		{"ForeignTemplateItemId", createRuleOp(ruleBody("r3", 2, subjectCond("x"), `<t:ServerReplyWithMessage Id="`+foreignTpl+`"/>`)), "InvalidValue", "Action:ServerReplyWithMessage"},
		{"MissingAction", createRuleOp(ruleBody("m1", 2, subjectCond("x"), ``)), "MissingAction", "Actions"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, out := soapPost(t, ts, updateInboxRulesReq(tc.opXML), true)
			wantEq(t, "validation HTTP status", resp.StatusCode, http.StatusOK)
			wantContains(t, "validation ErrorCode", out, "<ErrorCode>"+tc.wantCode+"</ErrorCode>")
			wantContains(t, "validation FieldURI", out, "<FieldURI>"+tc.wantURI+"</FieldURI>")
		})
	}
}
