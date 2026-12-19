package execbrief

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
	"time"
)

type labels struct {
	Badge         string
	Subtitle      string
	Period        string
	Scope         string
	BlockedKPI    string
	DeliveryKPI   string
	DLPKPI        string
	ComplianceKPI string
	QuotaKPI      string
	PrevCompare   string
	ThreatsTitle  string
	TargetsTitle  string
	VirusesTitle  string
	DLPTitle      string
	AuthTitle     string
	QuotaTitle    string
	NoData        string
	NotesTitle    string
	ColRecipient  string
	ColSpam       string
	ColAV         string
	ColBEC        string
	ColZAP        string
	ColTotal      string
	ColDomain     string
	ColScore      string
	ColSPF        string
	ColDKIM       string
	ColDMARC      string
	ColBIMI       string
	ColTLS        string
	ColUser       string
	ColUsed       string
	ColLimit      string
	ColPct        string
	ColDate       string
	ColMailboxes  string
	ColOver80     string
	Footer        string
	Block         string
	Quarantine    string
	Warn          string
	Allow         string
	Bounce        string
	Phishing      string
	Yes           string
	No            string
}

func labelsFor(lang string) labels {
	if strings.EqualFold(lang, "tr") {
		return labels{
			Badge: "GÜVENLİK ÖZETİ", Subtitle: "Haftalık Güvenlik ve Teslimat Özet Raporu",
			Period: "Dönem", Scope: "Kapsam", BlockedKPI: "Engellenen Tehdit",
			DeliveryKPI: "Teslimat Oranı", DLPKPI: "DLP Olayı", ComplianceKPI: "Uyum Puanı",
			QuotaKPI: "Depolama Kullanımı", PrevCompare: "önceki döneme göre",
			ThreatsTitle: "Tehdit Özeti", TargetsTitle: "En Çok Hedef Alınan Kullanıcılar",
			VirusesTitle: "En Sık Tespit Edilen Zararlılar", DLPTitle: "DLP Olay Dağılımı",
			AuthTitle: "SPF / DKIM / DMARC / BIMI Uyum Puanı", QuotaTitle: "Kota Kullanımı ve Trend",
			NoData: "Bu dönemde kayıt bulunmadı.", NotesTitle: "Notlar",
			ColRecipient: "Alıcı", ColSpam: "Spam", ColAV: "AV", ColBEC: "Anti-BEC", ColZAP: "ZAP", ColTotal: "Toplam",
			ColDomain: "Domain", ColScore: "Puan", ColSPF: "SPF", ColDKIM: "DKIM", ColDMARC: "DMARC", ColBIMI: "BIMI", ColTLS: "TLS",
			ColUser: "Posta Kutusu", ColUsed: "Kullanılan", ColLimit: "Kota", ColPct: "Oran",
			ColDate: "Tarih", ColMailboxes: "Kutu", ColOver80: "%80+",
			Footer: "hermEX Yönetici Haftalık Güvenlik Raporu",
			Block:  "Engellendi", Quarantine: "Karantina", Warn: "Uyarı", Allow: "İzin",
			Bounce: "Bounce / Hata", Phishing: "Phishing Bildirimi", Yes: "OK", No: "Eksik",
		}
	}
	return labels{
		Badge: "SECURITY BRIEF", Subtitle: "Automated Weekly Security & Delivery Summary",
		Period: "Period", Scope: "Scope", BlockedKPI: "Blocked Threats",
		DeliveryKPI: "Delivery Rate", DLPKPI: "DLP Incidents", ComplianceKPI: "Compliance Score",
		QuotaKPI: "Storage Used", PrevCompare: "vs prior period",
		ThreatsTitle: "Threat Summary", TargetsTitle: "Top Targeted Users",
		VirusesTitle: "Top Malware Signatures", DLPTitle: "DLP Incident Breakdown",
		AuthTitle: "SPF / DKIM / DMARC / BIMI Compliance", QuotaTitle: "Quota Utilization & Trend",
		NoData: "No records observed in this period.", NotesTitle: "Notes",
		ColRecipient: "Recipient", ColSpam: "Spam", ColAV: "AV", ColBEC: "Anti-BEC", ColZAP: "ZAP", ColTotal: "Total",
		ColDomain: "Domain", ColScore: "Score", ColSPF: "SPF", ColDKIM: "DKIM", ColDMARC: "DMARC", ColBIMI: "BIMI", ColTLS: "TLS",
		ColUser: "Mailbox", ColUsed: "Used", ColLimit: "Quota", ColPct: "Usage",
		ColDate: "Date", ColMailboxes: "Mailboxes", ColOver80: "80%+",
		Footer: "hermEX Automated Executive Security Brief",
		Block:  "Blocked", Quarantine: "Quarantined", Warn: "Warned", Allow: "Allowed",
		Bounce: "Bounces / Failures", Phishing: "Phishing Reports", Yes: "OK", No: "Missing",
	}
}

type htmlView struct {
	Lang       string
	L          labels
	R          Report
	PeriodText string
	GenText    string
	UsedText   string
	LimitText  string
	ThreatRows []namedBarRow
	DLPRows    []namedBarRow
	Targets    []targetViewRow
	Domains    []domainViewRow
	Trend      []trendViewRow
	Alerts     []alertViewRow
}

type namedBarRow struct {
	Label string
	Count int
	Pct   int
	Color string
}

type targetViewRow struct {
	Recipient string
	Spam      int
	AV        int
	BEC       int
	ZAP       int
	Total     int
}

type domainViewRow struct {
	Domain string
	Score  int
	Grade  string
	SPF    string
	DKIM   string
	DMARC  string
	BIMI   string
	TLS    string
}

type trendViewRow struct {
	Date      string
	Used      string
	Limit     string
	Pct       int
	Mailboxes int
	Over80    int
}

type alertViewRow struct {
	Username string
	Used     string
	Limit    string
	Pct      int
}

func buildView(rep Report, lang string) htmlView {
	l := labelsFor(lang)
	normLang := "en"
	if strings.EqualFold(lang, "tr") {
		normLang = "tr"
	}
	v := htmlView{
		Lang:       normLang,
		L:          l,
		R:          rep,
		PeriodText: formatDate(rep.PeriodStart) + " - " + formatDate(rep.PeriodEnd),
		GenText:    time.Unix(rep.GeneratedAt, 0).UTC().Format("2006-01-02 15:04 UTC"),
		UsedText:   formatBytes(rep.Quota.TotalUsedBytes),
		LimitText:  formatBytes(rep.Quota.TotalQuotaBytes),
		ThreatRows: buildThreatBars(rep.Threats, l),
		DLPRows:    buildDLPBars(rep.DLP, l),
		Targets:    buildTargetRows(rep),
		Domains:    buildDomainRows(rep, l),
		Trend:      buildTrendRows(rep),
		Alerts:     buildAlertRows(rep),
	}
	return v
}

func buildThreatBars(t ThreatSummary, l labels) []namedBarRow {
	maxV := maxInt(t.SpamBlocked, t.AVQuarantined, t.AntiBECEvents, t.ZAPRemediated, t.PhishingReports, 1)
	return []namedBarRow{
		{Label: "Spam", Count: t.SpamBlocked, Pct: (t.SpamBlocked * 100) / maxV, Color: "#d97706"},
		{Label: "Antivirus", Count: t.AVQuarantined, Pct: (t.AVQuarantined * 100) / maxV, Color: "#dc2626"},
		{Label: "Anti-BEC", Count: t.AntiBECEvents, Pct: (t.AntiBECEvents * 100) / maxV, Color: "#7c3aed"},
		{Label: "ZAP", Count: t.ZAPRemediated, Pct: (t.ZAPRemediated * 100) / maxV, Color: "#0284c7"},
		{Label: l.Phishing, Count: t.PhishingReports, Pct: (t.PhishingReports * 100) / maxV, Color: "#0f766e"},
	}
}

func buildDLPBars(d DLPSummary, l labels) []namedBarRow {
	maxV := maxInt(d.Block, d.Quarantine, d.Warn, d.Allow, 1)
	return []namedBarRow{
		{Label: l.Block, Count: d.Block, Pct: (d.Block * 100) / maxV, Color: "#dc2626"},
		{Label: l.Quarantine, Count: d.Quarantine, Pct: (d.Quarantine * 100) / maxV, Color: "#d97706"},
		{Label: l.Warn, Count: d.Warn, Pct: (d.Warn * 100) / maxV, Color: "#2563eb"},
		{Label: l.Allow, Count: d.Allow, Pct: (d.Allow * 100) / maxV, Color: "#16a34a"},
	}
}

func buildTargetRows(rep Report) []targetViewRow {
	out := make([]targetViewRow, 0, len(rep.TopTargets))
	for i := range rep.TopTargets {
		t := rep.TopTargets[i]
		out = append(out, targetViewRow{
			Recipient: t.Recipient, Spam: t.SpamBlocked, AV: t.AVBlocked,
			BEC: t.AntiBECHits, ZAP: t.ZAPRemediated, Total: t.Total,
		})
	}
	return out
}

func buildDomainRows(rep Report, l labels) []domainViewRow {
	out := make([]domainViewRow, 0, len(rep.Compliance.Domains))
	for i := range rep.Compliance.Domains {
		d := rep.Compliance.Domains[i]
		spf := boolLabel(d.SPFRecordOK, d.DNSChecked, l)
		dkim := boolLabel(d.DKIMRecordOK || (!d.DNSChecked && d.DKIMActive), true, l)
		bimi := boolLabel(d.BIMIRecordOK, d.DNSChecked, l)
		tls := "-"
		if d.TLSSessions > 0 {
			tls = fmt.Sprintf("%.1f%%", d.TLSPassPct)
		}
		out = append(out, domainViewRow{
			Domain: d.Domain, Score: d.Score, Grade: d.Grade,
			SPF: spf, DKIM: dkim, DMARC: d.DMARCPolicy, BIMI: bimi, TLS: tls,
		})
	}
	return out
}

func buildTrendRows(rep Report) []trendViewRow {
	out := make([]trendViewRow, 0, len(rep.Quota.Trend))
	for i := range rep.Quota.Trend {
		p := rep.Quota.Trend[i]
		out = append(out, trendViewRow{
			Date: p.Date, Used: formatBytes(p.UsedBytes), Limit: formatBytes(p.QuotaBytes),
			Pct: p.UsagePct, Mailboxes: p.MailboxCount, Over80: p.Over80PctCount,
		})
	}
	return out
}

func buildAlertRows(rep Report) []alertViewRow {
	out := make([]alertViewRow, 0, len(rep.Quota.TopMailboxes))
	for i := range rep.Quota.TopMailboxes {
		a := rep.Quota.TopMailboxes[i]
		out = append(out, alertViewRow{
			Username: a.Username, Used: formatBytes(a.UsedBytes), Limit: formatBytes(a.QuotaBytes), Pct: a.UsagePct,
		})
	}
	return out
}

var briefHTMLTmpl = template.Must(template.New("execbrief").Parse(`<!DOCTYPE html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.R.Title}}</title>
</head>
<body style="margin:0;padding:0;background:#f3f4f6;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#111827;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f3f4f6;padding:24px 12px;">
<tr><td align="center">
<table role="presentation" width="760" cellspacing="0" cellpadding="0" style="max-width:760px;width:100%;background:#ffffff;border:1px solid #e5e7eb;border-radius:10px;overflow:hidden;">
<tr><td style="background:#0f172a;color:#ffffff;padding:24px 28px;">
  <div style="font-size:11px;letter-spacing:0.12em;color:#38bdf8;font-weight:700;">{{.L.Badge}}</div>
  <h1 style="margin:6px 0 4px 0;font-size:22px;font-weight:700;color:#ffffff;">{{.R.Title}}</h1>
  <div style="font-size:13px;color:#cbd5e1;">{{.L.Subtitle}}</div>
  <div style="margin-top:10px;font-size:12px;color:#94a3b8;">{{.L.Scope}}: <strong style="color:#f8fafc;">{{.R.ScopeLabel}}</strong> &middot; {{.L.Period}}: <strong style="color:#f8fafc;">{{.PeriodText}}</strong></div>
</td></tr>
<tr><td style="padding:20px 28px;">
  <table role="presentation" width="100%" cellspacing="8" cellpadding="0" style="margin:-8px;">
  <tr>
    <td width="25%" style="background:#fef2f2;border:1px solid #fecaca;border-radius:8px;padding:12px;vertical-align:top;">
      <div style="font-size:11px;color:#991b1b;font-weight:600;">{{.L.BlockedKPI}}</div>
      <div style="font-size:24px;font-weight:700;color:#7f1d1d;margin-top:4px;">{{.R.Threats.TotalBlocked}}</div>
      <div style="font-size:11px;color:#991b1b;margin-top:2px;">{{printf "%+d%%" .R.Threats.BlockedDeltaPct}} {{.L.PrevCompare}}</div>
    </td>
    <td width="25%" style="background:#f0fdf4;border:1px solid #bbf7d0;border-radius:8px;padding:12px;vertical-align:top;">
      <div style="font-size:11px;color:#166534;font-weight:600;">{{.L.DeliveryKPI}}</div>
      <div style="font-size:24px;font-weight:700;color:#14532d;margin-top:4px;">{{.R.Threats.DeliveryRatePct}}%</div>
      <div style="font-size:11px;color:#166534;margin-top:2px;">{{.R.Threats.DeliveredMessages}} / {{.R.Threats.TotalMessages}}</div>
    </td>
    <td width="25%" style="background:#eff6ff;border:1px solid #bfdbfe;border-radius:8px;padding:12px;vertical-align:top;">
      <div style="font-size:11px;color:#1e40af;font-weight:600;">{{.L.ComplianceKPI}}</div>
      <div style="font-size:24px;font-weight:700;color:#1e3a8a;margin-top:4px;">{{.R.Compliance.AverageScore}} <span style="font-size:14px;">({{.R.Compliance.Grade}})</span></div>
      <div style="font-size:11px;color:#1e40af;margin-top:2px;">{{.R.DomainCount}} domain</div>
    </td>
    <td width="25%" style="background:#fffbeb;border:1px solid #fde68a;border-radius:8px;padding:12px;vertical-align:top;">
      <div style="font-size:11px;color:#92400e;font-weight:600;">{{.L.QuotaKPI}}</div>
      <div style="font-size:22px;font-weight:700;color:#78350f;margin-top:4px;">{{.UsedText}}</div>
      <div style="font-size:11px;color:#92400e;margin-top:2px;">{{.R.Quota.UsagePct}}% / {{.LimitText}}</div>
    </td>
  </tr>
  </table>

  <h2 style="margin:24px 0 10px 0;font-size:15px;border-bottom:1px solid #e5e7eb;padding-bottom:6px;">{{.L.ThreatsTitle}}</h2>
  <table role="presentation" width="100%" cellspacing="0" cellpadding="5" style="font-size:13px;">
  {{range .ThreatRows}}
    <tr>
      <td width="160" style="color:#374151;">{{.Label}}</td>
      <td><div style="background:#e5e7eb;border-radius:4px;height:10px;width:100%;"><div style="background:{{.Color}};height:10px;border-radius:4px;width:{{.Pct}}%;"></div></div></td>
      <td width="56" align="right" style="font-weight:600;">{{.Count}}</td>
    </tr>
  {{end}}
  </table>

  <h2 style="margin:22px 0 10px 0;font-size:15px;border-bottom:1px solid #e5e7eb;padding-bottom:6px;">{{.L.DLPTitle}} ({{.R.DLP.Total}})</h2>
  <table role="presentation" width="100%" cellspacing="0" cellpadding="5" style="font-size:13px;">
  {{range .DLPRows}}
    <tr>
      <td width="160" style="color:#374151;">{{.Label}}</td>
      <td><div style="background:#e5e7eb;border-radius:4px;height:10px;width:100%;"><div style="background:{{.Color}};height:10px;border-radius:4px;width:{{.Pct}}%;"></div></div></td>
      <td width="56" align="right" style="font-weight:600;">{{.Count}}</td>
    </tr>
  {{end}}
  </table>

  <h2 style="margin:22px 0 10px 0;font-size:15px;border-bottom:1px solid #e5e7eb;padding-bottom:6px;">{{.L.TargetsTitle}}</h2>
  {{if .Targets}}
  <table role="presentation" width="100%" cellspacing="0" cellpadding="6" style="font-size:12px;border-collapse:collapse;">
    <tr style="background:#f9fafb;border-bottom:1px solid #e5e7eb;">
      <th align="left">{{.L.ColRecipient}}</th><th align="right">{{.L.ColSpam}}</th><th align="right">{{.L.ColAV}}</th><th align="right">{{.L.ColBEC}}</th><th align="right">{{.L.ColZAP}}</th><th align="right">{{.L.ColTotal}}</th>
    </tr>
    {{range .Targets}}
    <tr style="border-bottom:1px solid #f3f4f6;">
      <td>{{.Recipient}}</td><td align="right">{{.Spam}}</td><td align="right">{{.AV}}</td><td align="right">{{.BEC}}</td><td align="right">{{.ZAP}}</td><td align="right" style="font-weight:700;">{{.Total}}</td>
    </tr>
    {{end}}
  </table>
  {{else}}<p style="font-size:13px;color:#6b7280;">{{.L.NoData}}</p>{{end}}

  <h2 style="margin:22px 0 10px 0;font-size:15px;border-bottom:1px solid #e5e7eb;padding-bottom:6px;">{{.L.AuthTitle}}</h2>
  {{if .Domains}}
  <table role="presentation" width="100%" cellspacing="0" cellpadding="6" style="font-size:12px;border-collapse:collapse;">
    <tr style="background:#f9fafb;border-bottom:1px solid #e5e7eb;">
      <th align="left">{{.L.ColDomain}}</th><th align="right">{{.L.ColScore}}</th><th align="center">{{.L.ColSPF}}</th><th align="center">{{.L.ColDKIM}}</th><th align="center">{{.L.ColDMARC}}</th><th align="center">{{.L.ColBIMI}}</th><th align="right">{{.L.ColTLS}}</th>
    </tr>
    {{range .Domains}}
    <tr style="border-bottom:1px solid #f3f4f6;">
      <td>{{.Domain}}</td><td align="right" style="font-weight:700;">{{.Score}} ({{.Grade}})</td><td align="center">{{.SPF}}</td><td align="center">{{.DKIM}}</td><td align="center">{{.DMARC}}</td><td align="center">{{.BIMI}}</td><td align="right">{{.TLS}}</td>
    </tr>
    {{end}}
  </table>
  {{else}}<p style="font-size:13px;color:#6b7280;">{{.L.NoData}}</p>{{end}}

  <h2 style="margin:22px 0 10px 0;font-size:15px;border-bottom:1px solid #e5e7eb;padding-bottom:6px;">{{.L.QuotaTitle}}</h2>
  {{if .Alerts}}
  <table role="presentation" width="100%" cellspacing="0" cellpadding="6" style="font-size:12px;border-collapse:collapse;margin-bottom:12px;">
    <tr style="background:#f9fafb;border-bottom:1px solid #e5e7eb;">
      <th align="left">{{.L.ColUser}}</th><th align="right">{{.L.ColUsed}}</th><th align="right">{{.L.ColLimit}}</th><th align="right">{{.L.ColPct}}</th>
    </tr>
    {{range .Alerts}}
    <tr style="border-bottom:1px solid #f3f4f6;">
      <td>{{.Username}}</td><td align="right">{{.Used}}</td><td align="right">{{.Limit}}</td><td align="right">{{.Pct}}%</td>
    </tr>
    {{end}}
  </table>
  {{end}}
  {{if .Trend}}
  <table role="presentation" width="100%" cellspacing="0" cellpadding="5" style="font-size:12px;border-collapse:collapse;">
    <tr style="background:#f9fafb;border-bottom:1px solid #e5e7eb;">
      <th align="left">{{.L.ColDate}}</th><th align="right">{{.L.ColUsed}}</th><th align="right">{{.L.ColLimit}}</th><th align="right">{{.L.ColPct}}</th><th align="right">{{.L.ColMailboxes}}</th><th align="right">{{.L.ColOver80}}</th>
    </tr>
    {{range .Trend}}
    <tr style="border-bottom:1px solid #f3f4f6;">
      <td>{{.Date}}</td><td align="right">{{.Used}}</td><td align="right">{{.Limit}}</td><td align="right">{{.Pct}}%</td><td align="right">{{.Mailboxes}}</td><td align="right">{{.Over80}}</td>
    </tr>
    {{end}}
  </table>
  {{else if not .Alerts}}<p style="font-size:13px;color:#6b7280;">{{.L.NoData}}</p>{{end}}

  {{if .R.Notes}}
  <h2 style="margin:22px 0 8px 0;font-size:14px;color:#4b5563;">{{.L.NotesTitle}}</h2>
  <ul style="margin:0;padding-left:18px;font-size:12px;color:#4b5563;">
    {{range .R.Notes}}<li>{{.}}</li>{{end}}
  </ul>
  {{end}}
</td></tr>
<tr><td style="background:#f9fafb;border-top:1px solid #e5e7eb;padding:12px 28px;font-size:11px;color:#6b7280;">
  {{.L.Footer}} &middot; {{.GenText}}
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>`))

// RenderHTML renders rep as an XSS-safe HTML email/preview document in EN or TR.
func RenderHTML(rep Report, lang string) (string, error) {
	var buf bytes.Buffer
	if err := briefHTMLTmpl.Execute(&buf, buildView(rep, lang)); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// RenderText renders rep as a concise plain-text email alternative in EN or TR.
func RenderText(rep Report, lang string) string {
	l := labelsFor(lang)
	var b strings.Builder
	writeLine := func(f string, a ...any) {
		if n, err := fmt.Fprintf(&b, f+"\r\n", a...); err != nil || n < 0 {
			return
		}
	}
	writeLine("%s", rep.Title)
	writeLine("%s: %s | %s: %s - %s", l.Scope, rep.ScopeLabel, l.Period, formatDate(rep.PeriodStart), formatDate(rep.PeriodEnd))
	writeLine("")
	writeLine("%s: %d (%+d%% %s)", l.BlockedKPI, rep.Threats.TotalBlocked, rep.Threats.BlockedDeltaPct, l.PrevCompare)
	writeLine("%s: %d%% (%d/%d, %s: %d)", l.DeliveryKPI, rep.Threats.DeliveryRatePct, rep.Threats.DeliveredMessages, rep.Threats.TotalMessages, l.Bounce, rep.Threats.BounceCount)
	writeLine("Spam=%d AV=%d Anti-BEC=%d ZAP=%d %s=%d", rep.Threats.SpamBlocked, rep.Threats.AVQuarantined, rep.Threats.AntiBECEvents, rep.Threats.ZAPRemediated, l.Phishing, rep.Threats.PhishingReports)
	writeLine("%s: %d (%s=%d %s=%d %s=%d %s=%d)", l.DLPKPI, rep.DLP.Total, l.Block, rep.DLP.Block, l.Quarantine, rep.DLP.Quarantine, l.Warn, rep.DLP.Warn, l.Allow, rep.DLP.Allow)
	writeLine("%s: %d (%s)", l.ComplianceKPI, rep.Compliance.AverageScore, rep.Compliance.Grade)
	writeLine("%s: %s / %s (%d%%)", l.QuotaKPI, formatBytes(rep.Quota.TotalUsedBytes), formatBytes(rep.Quota.TotalQuotaBytes), rep.Quota.UsagePct)
	return b.String()
}

func formatDate(unix int64) string {
	return time.Unix(unix, 0).UTC().Format("2006-01-02")
}

func formatBytes(b int64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case b >= gb:
		return fmt.Sprintf("%.2f GiB", float64(b)/float64(gb))
	case b >= mb:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mb))
	case b >= kb:
		return fmt.Sprintf("%.0f KiB", float64(b)/float64(kb))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func boolLabel(ok, checked bool, l labels) string {
	if !checked {
		return "-"
	}
	if ok {
		return l.Yes
	}
	return l.No
}

func maxInt(vals ...int) int {
	m := 0
	for i := range vals {
		if vals[i] > m {
			m = vals[i]
		}
	}
	return m
}
