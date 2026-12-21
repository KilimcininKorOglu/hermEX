package activesync

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/easpolicy"
	"hermex/internal/irm"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

type fakeIRMProvider struct {
	enabled   bool
	templates []directory.IRMTemplate
}

func (f *fakeIRMProvider) GetIRMSettings() (directory.IRMSettings, bool, error) {
	return directory.IRMSettings{Enabled: f.enabled}, true, nil
}

func (f *fakeIRMProvider) ListEnabledIRMTemplates() ([]directory.IRMTemplate, error) {
	var out []directory.IRMTemplate
	for _, tpl := range f.templates {
		if tpl.Enabled {
			out = append(out, tpl)
		}
	}
	return out, nil
}

func (f *fakeIRMProvider) GetIRMTemplateByUUID(uuid string) (directory.IRMTemplate, bool, error) {
	for _, tpl := range f.templates {
		if strings.EqualFold(tpl.TemplateUUID, uuid) {
			return tpl, true, nil
		}
	}
	return directory.IRMTemplate{}, false, nil
}

func TestSettingsAndProvisionDeviceInfoPersistence(t *testing.T) {
	ts, dir := seededServer(t)

	// Phase 1 Provision carrying Settings:DeviceInformation:Set.
	provReq := wbxml.Elem(wbxml.PVProvision,
		wbxml.Elem(wbxml.STDeviceInformation, wbxml.Elem(wbxml.STSet,
			wbxml.Str(wbxml.STModel, "Pixel 9"),
			wbxml.Str(wbxml.STIMEI, "123456789012345"),
			wbxml.Str(wbxml.STFriendlyName, "Kerem Phone"),
			wbxml.Str(wbxml.STOS, "Android 15"),
			wbxml.Str(wbxml.STOSLanguage, "tr-TR"),
			wbxml.Str(wbxml.STPhoneNumber, "+905551112233"),
			wbxml.Str(wbxml.STUserAgent, "AndroidMail/16.1"),
			wbxml.Str(wbxml.STEnableOutboundSMS, "1"),
			wbxml.Str(wbxml.STMobileOperator, "Turkcell"),
		)),
		wbxml.Elem(wbxml.PVPolicies, wbxml.Elem(wbxml.PVPolicy, wbxml.Str(wbxml.PVPolicyType, provisionPolicyType))),
	)
	provResp := postCommandProto(t, ts, "Provision", "16.1", provReq)
	diStatus := provResp.Child(wbxml.STDeviceInformation)
	if diStatus == nil || diStatus.ChildText(wbxml.STStatus) != "1" {
		t.Fatalf("Provision DeviceInformation Status not 1: %+v", diStatus)
	}

	// Update just Model via Settings; prior fields must be preserved.
	setInfo := settingsReq(wbxml.Elem(wbxml.STDeviceInformation, wbxml.Elem(wbxml.STSet,
		wbxml.Str(wbxml.STModel, "Pixel 9 Pro"),
	)))
	setResp := postCommandProto(t, ts, "Settings", "16.1", setInfo)
	wantEq(t, "Settings DeviceInformation Status", setResp.Child(wbxml.STDeviceInformation).ChildText(wbxml.STStatus), "1")

	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	devs, err := Devices(st)
	mustNoErr(t, "Devices", err)
	mustClose(t, st)
	wantEq(t, "devices len", len(devs), 1)
	d := devs[0]
	wantEq(t, "Model merged", d.Model, "Pixel 9 Pro")
	wantEq(t, "IMEI persisted", d.IMEI, "123456789012345")
	wantEq(t, "FriendlyName persisted", d.FriendlyName, "Kerem Phone")
	wantEq(t, "OS persisted", d.OS, "Android 15")
	wantEq(t, "OSLanguage persisted", d.OSLanguage, "tr-TR")
	wantEq(t, "PhoneNumber persisted", d.PhoneNumber, "+905551112233")
	wantEq(t, "UserAgent persisted", d.UserAgent, "AndroidMail/16.1")
	wantEq(t, "EnableOutboundSMS persisted", d.EnableOutboundSMS, "1")
	wantEq(t, "MobileOperator persisted", d.MobileOperator, "Turkcell")
}

func provisionPolicyKeyForTest(t *testing.T, ts *httptest.Server) string {
	t.Helper()
	p1 := wbxml.Elem(wbxml.PVProvision,
		wbxml.Elem(wbxml.PVPolicies, wbxml.Elem(wbxml.PVPolicy, wbxml.Str(wbxml.PVPolicyType, provisionPolicyType))))
	r1 := postCommandProto(t, ts, "Provision", "16.1", p1)
	tempKey := r1.Child(wbxml.PVPolicies).Child(wbxml.PVPolicy).ChildText(wbxml.PVPolicyKey)

	p2 := wbxml.Elem(wbxml.PVProvision,
		wbxml.Elem(wbxml.PVPolicies, wbxml.Elem(wbxml.PVPolicy,
			wbxml.Str(wbxml.PVPolicyType, provisionPolicyType),
			wbxml.Str(wbxml.PVPolicyKey, tempKey),
			wbxml.Str(wbxml.PVStatus, "1"),
		)))
	r2 := postCommandProto(t, ts, "Provision", "16.1", p2)
	return r2.Child(wbxml.PVPolicies).Child(wbxml.PVPolicy).ChildText(wbxml.PVPolicyKey)
}

func postCommandWithPolicyKey(t *testing.T, ts *httptest.Server, cmd, policyKey string, body *wbxml.Node) *wbxml.Node {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost,
		ts.URL+"/Microsoft-Server-ActiveSync?Cmd="+cmd+"&User="+testUser+"&DeviceId=dev1&DeviceType=iPhone",
		strings.NewReader(string(wbxml.Marshal(body))))
	mustNoErr(t, "new policy req", err)
	req.SetBasicAuth(testUser, testPass)
	req.Header.Set("Content-Type", "application/vnd.ms-sync.wbxml")
	req.Header.Set("MS-ASProtocolVersion", "16.1")
	req.Header.Set("X-MS-PolicyKey", policyKey)
	resp, err := ts.Client().Do(req)
	mustNoErr(t, "do policy req", err)
	defer mustClose(t, resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s with policyKey=%s: HTTP %d", cmd, policyKey, resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	mustNoErr(t, "read policy resp", err)
	node, err := wbxml.Unmarshal(raw)
	mustNoErr(t, "unmarshal policy resp", err)
	return node
}

func TestSettingsDevicePasswordRecoveryPolicyAndWrapping(t *testing.T) {
	ts, dir := seededServerWithSecret(t, []byte("test-wrap-secret-32-bytes-long!!"))

	// Disallow password recovery in per-mailbox EAS policy -> Status 7.
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	pol := easpolicy.Policy{}
	pol.SetInt("PasswordRecoveryEnabled", 0)
	mustNoErr(t, "set disallow recovery policy", st.SetSyncPolicy(pol))
	mustClose(t, st)

	key1 := provisionPolicyKeyForTest(t, ts)
	pwReq := settingsReq(wbxml.Elem(wbxml.STDevicePassword, wbxml.Elem(wbxml.STSet, wbxml.Str(wbxml.STPassword, "SecretRec123"))))
	deniedResp := postCommandWithPolicyKey(t, ts, "Settings", key1, pwReq)
	wantEq(t, "disallowed DevicePassword Status", deniedResp.Child(wbxml.STDevicePassword).Child(wbxml.STSet).ChildText(wbxml.STStatus), "7")

	// Allow recovery -> Status 1, wrapped, never plaintext in store.
	st2, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	pol2 := easpolicy.Policy{}
	pol2.SetInt("PasswordRecoveryEnabled", 1)
	mustNoErr(t, "set allow recovery policy", st2.SetSyncPolicy(pol2))
	mustClose(t, st2)

	key2 := provisionPolicyKeyForTest(t, ts)
	okResp := postCommandWithPolicyKey(t, ts, "Settings", key2, pwReq)
	wantEq(t, "allowed DevicePassword Status", okResp.Child(wbxml.STDevicePassword).Child(wbxml.STSet).ChildText(wbxml.STStatus), "1")

	st3, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	rawMeta, err := st3.GetActiveSyncDevices()
	mustNoErr(t, "GetActiveSyncDevices", err)
	if strings.Contains(rawMeta, "SecretRec123") {
		t.Fatal("plaintext recovery password leaked in PrActiveSyncDevices")
	}
	devs, err := Devices(st3)
	mustNoErr(t, "Devices", err)
	mustClose(t, st3)
	wantEq(t, "HasRecoveryPassword", devs[0].HasRecoveryPassword, true)
}

func seededServerWithSecret(t *testing.T, secret []byte) (*httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open seeded store", err)
	mustClose(t, st)
	accs := directory.StaticAccounts{testUser: {Password: testPass, MailboxPath: dir}}
	srv := NewServer(accs, accs, "mail.hermex.test")
	srv.KeySecret = secret
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, dir
}

func TestSettingsAndSyncRightsManagementInformation(t *testing.T) {
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	mustClose(t, st)

	accs := directory.StaticAccounts{testUser: {Password: testPass, MailboxPath: dir}}
	srv := NewServer(accs, accs, "mail.hermex.test")
	irm := &fakeIRMProvider{
		enabled: false,
		templates: []directory.IRMTemplate{
			{
				ID:           1,
				TemplateUUID: "11111111-2222-4333-8444-555555555555",
				Name:         "Confidential",
				Description:  "Internal eyes only",
				ReplyAllowed: true,
				PrintAllowed: false,
				Enabled:      true,
				CreatedAt:    time.Now().Unix(),
			},
		},
	}
	srv.IRM = irm
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	req := settingsReq(wbxml.Elem(wbxml.STRightsManagementInformation, wbxml.Empty(wbxml.STGet)))
	offResp := postCommandProto(t, ts, "Settings", "16.1", req)
	rmOff := offResp.Child(wbxml.STRightsManagementInformation)
	wantEq(t, "disabled IRM Status", rmOff.ChildText(wbxml.STStatus), "168")

	irm.enabled = true
	onResp := postCommandProto(t, ts, "Settings", "16.1", req)
	rmOn := onResp.Child(wbxml.STRightsManagementInformation)
	wantEq(t, "enabled IRM Status", rmOn.ChildText(wbxml.STStatus), "1")
	tplNode := rmOn.Child(wbxml.STGet).Child(wbxml.RMRightsManagementTemplates).Child(wbxml.RMRightsManagementTemplate)
	wantEq(t, "TemplateID", tplNode.ChildText(wbxml.RMTemplateID), "11111111-2222-4333-8444-555555555555")
	wantEq(t, "TemplateName", tplNode.ChildText(wbxml.RMTemplateName), "Confidential")

	// Draft protected with RMTemplateID emits RightsManagementLicense when synced with RightsManagementSupport=1.
	postCommandProto(t, ts, "Sync", "16.1", syncReqColl(draftsID(), "0", nil))
	addProtected := wbxml.Elem(wbxml.ASAdd,
		wbxml.Str(wbxml.ASClientID, "prot-1"),
		wbxml.Elem(wbxml.ASData,
			wbxml.Str(wbxml.EMSubject, "Protected"),
			wbxml.Str(wbxml.RMTemplateID, "11111111-2222-4333-8444-555555555555"),
		),
	)
	postCommandProto(t, ts, "Sync", "16.1", syncReqColl(draftsID(), "1", nil, addProtected))

	// Second device syncs Drafts with RightsManagementSupport=1 and sees the license.
	postCommandProtoDev2(t, ts, syncReqColl(draftsID(), "0", nil))
	syncDev2 := postCommandProtoDev2(t, ts, syncReqColl(draftsID(), "1",
		wbxml.Elem(wbxml.ASOptions, wbxml.Str(wbxml.RMRightsManagementSupport, "1"))))
	lic := respColl(t, syncDev2).Child(wbxml.ASCommands).Child(wbxml.ASAdd).Child(wbxml.ASData).Child(wbxml.RMRightsManagementLicense)
	if lic == nil {
		t.Fatalf("missing RightsManagementLicense in Sync Add for protected draft")
	}
	wantEq(t, "License TemplateName", lic.ChildText(wbxml.RMTemplateName), "Confidential")
	wantEq(t, "License Owner", lic.ChildText(wbxml.RMOwner), "1")
	wantEq(t, "License PrintAllowed", lic.ChildText(wbxml.RMPrintAllowed), "1")
	wantEq(t, "License ReplyAllowed", lic.ChildText(wbxml.RMReplyAllowed), "1")
	wantEq(t, "Draft FolderID sanity", draftsID() != strconv.Itoa(int(mapi.PrivateFIDInbox)), true)
	assertNonOwnerSyncRMLicense(t, ts, dir)
}

func assertNonOwnerSyncRMLicense(t *testing.T, ts *httptest.Server, dir string) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store for non-owner IRM msg", err)
	raw := []byte("From: other@hermex.test\r\nTo: " + testUser + "\r\nSubject: FromOther\r\n\r\nBody\r\n")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0)
	mustNoErr(t, "append non-owner IRM msg", err)
	mustNoErr(t, "stamp non-owner IRM metadata", irm.SetMessageIRM(st, info.ID, irm.Metadata{
		TemplateUUID: "11111111-2222-4333-8444-555555555555",
		Owner:        "other@hermex.test",
	}))
	mustClose(t, st)

	inboxID := strconv.Itoa(int(mapi.PrivateFIDInbox))
	postCommandProtoDev2(t, ts, syncReqColl(inboxID, "0", nil))
	syncInbox := postCommandProtoDev2(t, ts, syncReqColl(inboxID, "1",
		wbxml.Elem(wbxml.ASOptions, wbxml.Str(wbxml.RMRightsManagementSupport, "1"))))
	lic := respColl(t, syncInbox).Child(wbxml.ASCommands).Child(wbxml.ASAdd).Child(wbxml.ASData).Child(wbxml.RMRightsManagementLicense)
	if lic == nil {
		t.Fatalf("missing RightsManagementLicense in non-owner Inbox Sync")
	}
	wantEq(t, "non-owner Owner", lic.ChildText(wbxml.RMOwner), "0")
	wantEq(t, "non-owner PrintAllowed", lic.ChildText(wbxml.RMPrintAllowed), "0")
	wantEq(t, "non-owner ForwardAllowed", lic.ChildText(wbxml.RMForwardAllowed), "0")
	wantEq(t, "non-owner ReplyAllowed", lic.ChildText(wbxml.RMReplyAllowed), "1")
}

func postCommandProtoDev2(t *testing.T, ts *httptest.Server, body *wbxml.Node) *wbxml.Node {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost,
		ts.URL+"/Microsoft-Server-ActiveSync?Cmd=Sync&User="+testUser+"&DeviceId=dev2&DeviceType=iPhone",
		strings.NewReader(string(wbxml.Marshal(body))))
	mustNoErr(t, "new dev2 req", err)
	req.SetBasicAuth(testUser, testPass)
	req.Header.Set("Content-Type", "application/vnd.ms-sync.wbxml")
	req.Header.Set("MS-ASProtocolVersion", "16.1")
	resp, err := ts.Client().Do(req)
	mustNoErr(t, "do dev2 req", err)
	defer mustClose(t, resp.Body)
	raw, err := io.ReadAll(resp.Body)
	mustNoErr(t, "read dev2 resp", err)
	node, err := wbxml.Unmarshal(raw)
	mustNoErr(t, "decode dev2 WBXML", err)
	return node
}
