package phishsim

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

type fakeSimStore struct {
	tpl        directory.PhishingSimTemplate
	camp       directory.PhishingSimCampaign
	domainList []string
	orgList    []string
	groupMap   map[string][]string
	inserted   []directory.PhishingSimTarget
	events     []string
	status     string
}

func (f *fakeSimStore) GetPhishingSimTemplate(id int64) (directory.PhishingSimTemplate, bool, error) {
	if f.tpl.ID != id {
		return directory.PhishingSimTemplate{}, false, nil
	}
	return f.tpl, true, nil
}

func (f *fakeSimStore) GetPhishingSimCampaign(id int64) (directory.PhishingSimCampaign, bool, error) {
	if f.camp.ID != id {
		return directory.PhishingSimCampaign{}, false, nil
	}
	return f.camp, true, nil
}

func (f *fakeSimStore) MarkPhishingSimCampaignStatus(_ int64, status string, _, _ int64, _, _, _ int) error {
	f.status = status
	return nil
}

func (f *fakeSimStore) InsertPhishingSimTargets(_ int64, targets []directory.PhishingSimTarget) ([]directory.PhishingSimTarget, error) {
	for i := range targets {
		targets[i].ID = int64(i + 1)
	}
	f.inserted = append([]directory.PhishingSimTarget(nil), targets...)
	return targets, nil
}

func (f *fakeSimStore) MarkPhishingSimTargetDelivery(_ int64, _ string, delivered bool, _ string, _ int64) error {
	if delivered {
		f.events = append(f.events, "sent")
	} else {
		f.events = append(f.events, "failed")
	}
	return nil
}

func (f *fakeSimStore) ListActiveDomainUsersForSim(int64) ([]string, error) {
	return f.domainList, nil
}

func (f *fakeSimStore) ListActiveOrgUsersForSim(int64) ([]string, error) {
	return f.orgList, nil
}

func (f *fakeSimStore) BrowseMListMembers(listAddr string) ([]string, bool, error) {
	m, ok := f.groupMap[listAddr]
	return m, ok, nil
}

func (f *fakeSimStore) UserID(login string) (int64, bool, error) {
	if login == "alice@a.test" {
		return 10, true, nil
	}
	return 0, false, nil
}

func TestResolveTargetsEnforcesScopeIsolation(t *testing.T) {
	st := &fakeSimStore{
		domainList: []string{"alice@a.test", "bob@a.test"},
		groupMap: map[string][]string{
			"mixed@a.test": {"alice@a.test", "mallory@other.test", "ALICE@A.TEST"},
		},
	}
	camp := directory.PhishingSimCampaign{
		ScopeType: directory.PhishingSimScopeDomain, ScopeID: 1,
		TargetType: directory.PhishingSimTargetGroup, TargetValue: "mixed@a.test",
	}
	got, err := ResolveTargets(st, camp)
	if err != nil {
		t.Fatalf("ResolveTargets: %v", err)
	}
	if len(got) != 1 || got[0] != "alice@a.test" {
		t.Fatalf("scope leak or duplicate in ResolveTargets: got=%v", got)
	}
}

func TestBuildSimulationEmailEscapesAndStripsCRLF(t *testing.T) {
	tok := strings.Repeat("b", 64)
	tmpl := directory.PhishingSimTemplate{
		SenderName: "IT\r\nBcc: evil@x.test", SenderEmail: "sec@sim.example",
		Subject: "Urgent\r\nInjected: 1", HTMLBody: `<p>{{RECIPIENT}} <a href="{{LINK}}">Go</a></p>`,
		TextBody: `{{RECIPIENT}} {{LINK}}`,
	}
	camp := directory.PhishingSimCampaign{ID: 7}
	raw, msgID, err := BuildSimulationEmail(tmpl, camp, tok, `a<script>@a.test`, "https://mail.a.test", "mail.a.test", time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("BuildSimulationEmail: %v", err)
	}
	body := string(raw)
	if !strings.HasPrefix(msgID, "<phishsim-7-") || !strings.Contains(body, "X-Hermex-Simulation: "+tok) {
		t.Fatalf("missing simulation headers: msgID=%q", msgID)
	}
	if strings.Contains(body, "\r\nBcc:") || strings.Contains(body, "\r\nInjected:") {
		t.Fatalf("header injection leaked into email")
	}
	if strings.Contains(body, "a<script>@a.test\r\n") && strings.Contains(body, "text/html") {
		if !strings.Contains(body, "a&lt;script&gt;@a.test") {
			t.Fatalf("HTML recipient was not escaped")
		}
	}
}

func TestLaunchCampaignAndPages(t *testing.T) {
	st := &fakeSimStore{
		tpl: directory.PhishingSimTemplate{
			ID: 1, Mode: directory.PhishingSimModeCredentialHarvest, Lang: "tr",
			SenderEmail: "sec@sim.example", Subject: "Check",
			HTMLBody: `<a href="{{LINK}}">Open</a>`, TextBody: `{{LINK}}`,
			TrainingTitle: "Eğitim", TrainingBody: "Açıklama", RedFlags: []string{"<script>flag</script>"},
		},
		camp: directory.PhishingSimCampaign{
			ID: 2, TemplateID: 1, ScopeType: directory.PhishingSimScopeDomain, ScopeID: 1,
			TargetType: directory.PhishingSimTargetUsers, TargetUsers: []string{"alice@a.test", "bob@a.test"},
			Status: directory.PhishingSimStatusDraft,
		},
		domainList: []string{"alice@a.test", "bob@a.test"},
	}
	var sentTo []string
	res, err := LaunchCampaign(context.Background(), Deps{
		Store: st, DefaultHost: "mail.a.test",
		Deliver: func(_ context.Context, rcpt string, _ []byte) error {
			sentTo = append(sentTo, rcpt)
			if rcpt == "bob@a.test" {
				return errors.New("delivery failed")
			}
			return nil
		},
	}, 2)
	if err != nil || res.TotalTargets != 2 || res.SentCount != 1 || res.FailedCount != 1 || st.status != directory.PhishingSimStatusRunning {
		t.Fatalf("unexpected LaunchCampaign result: res=%+v status=%q err=%v", res, st.status, err)
	}
	if len(sentTo) != 2 {
		t.Fatalf("sentTo = %v", sentTo)
	}
	if IsValidToken("short") || IsValidToken(strings.Repeat("Z", 64)) {
		t.Fatalf("IsValidToken accepted malformed token")
	}
	assertRenderedSimPages(t)
}

func assertRenderedSimPages(t *testing.T) {
	t.Helper()
	lookup := directory.PhishingSimTargetLookup{
		Token: strings.Repeat("c", 64), RecipientEmail: "alice@a.test", Lang: "tr",
		Mode: directory.PhishingSimModeCredentialHarvest, TrainingTitle: "Başlık",
		TrainingBody: "Gövde", RedFlags: []string{"<img src=x onerror=alert(1)>"},
	}
	credPage := RenderCredentialLandingPage(lookup)
	if !strings.Contains(credPage, `autocomplete="off"`) || !strings.Contains(credPage, "/submit") {
		t.Fatalf("credential page missing autocomplete=off or submit action")
	}
	trainPage := RenderTrainingPage(lookup, directory.PhishingSimModeCredentialHarvest)
	if strings.Contains(trainPage, "<img src=x") || !strings.Contains(trainPage, "saklanmadı") {
		t.Fatalf("training page XSS or missing TR reassurance")
	}
}
