package phishsim

import (
	"fmt"
	"html"
	"strings"

	"hermex/internal/directory"
)

const simPageStyle = `body{font-family:system-ui,-apple-system,sans-serif;background:#f4f4f5;color:#18181b;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:1rem}` +
	`.card{background:#fff;border-radius:12px;box-shadow:0 4px 16px rgba(0,0,0,.08);padding:2rem;max-width:32rem;width:100%}` +
	`h1{margin:0 0 .75rem;font-size:1.35rem;color:#111827}` +
	`.badge{display:inline-block;padding:.25rem .6rem;border-radius:999px;font-size:.75rem;font-weight:600;margin-bottom:1rem}` +
	`.badge-warn{background:#fef3c7;color:#92400e}` +
	`.badge-ok{background:#dcfce7;color:#166534}` +
	`p{line-height:1.55;color:#3f3f46}` +
	`label{display:block;font-size:.875rem;font-weight:500;margin-top:1rem;color:#27272a}` +
	`input{width:100%;box-sizing:border-box;margin-top:.35rem;padding:.65rem .75rem;border:1px solid #d4d4d8;border-radius:8px;font-size:1rem}` +
	`button{width:100%;margin-top:1.25rem;background:#2563eb;color:#fff;border:0;border-radius:8px;padding:.75rem 1rem;font-size:1rem;font-weight:600;cursor:pointer}` +
	`ul{padding-left:1.25rem;color:#3f3f46}li{margin:.4rem 0}` +
	`.note{margin-top:1rem;padding:.75rem 1rem;background:#eff6ff;border-left:4px solid #2563eb;border-radius:6px;font-size:.9rem;color:#1e3a8a}`

// RenderCredentialLandingPage renders the simulated login form for credential_harvest
// mode. Form autocomplete is disabled and the handler never reads or stores POST fields.
func RenderCredentialLandingPage(lookup directory.PhishingSimTargetLookup) string {
	lang := pageLang(lookup.Lang)
	heading := "Sign in to verify your mailbox"
	subtitle := "Please confirm your account to continue."
	emailLabel := "Email address"
	passLabel := "Password"
	submitLabel := "Verify account"
	if lang == "tr" {
		heading = "Posta kutunuzu doğrulamak için giriş yapın"
		subtitle = "Devam etmek için hesabınızı onaylayın."
		emailLabel = "E-posta adresi"
		passLabel = "Parola"
		submitLabel = "Hesabı doğrula"
	}
	action := "/phishsim/" + html.EscapeString(lookup.Token) + "/submit"
	return fmt.Sprintf(
		`<!doctype html><html lang="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`+
			`<title>%s</title><style>%s</style></head><body><main class="card">`+
			`<h1>%s</h1><p>%s</p>`+
			`<form method="post" action="%s" autocomplete="off" novalidate>`+
			`<label>%s<input type="email" name="u" value="%s" autocomplete="off" required></label>`+
			`<label>%s<input type="password" name="p" autocomplete="new-password" required></label>`+
			`<button type="submit">%s</button></form></main></body></html>`,
		lang, html.EscapeString(heading), simPageStyle,
		html.EscapeString(heading), html.EscapeString(subtitle),
		action, html.EscapeString(emailLabel), html.EscapeString(lookup.RecipientEmail),
		html.EscapeString(passLabel), html.EscapeString(submitLabel),
	)
}

// RenderTrainingPage renders the instant security awareness training page shown after
// a link click or simulated credential submission.
func RenderTrainingPage(lookup directory.PhishingSimTargetLookup, trigger string) string {
	lang := pageLang(lookup.Lang)
	badge, flagsHeading, reassurance := trainingLabels(lang, trigger)
	flagsBlock := ""
	if len(lookup.RedFlags) > 0 {
		items := make([]string, len(lookup.RedFlags))
		for i := range lookup.RedFlags {
			items[i] = "<li>" + html.EscapeString(lookup.RedFlags[i]) + "</li>"
		}
		flagsBlock = "<h2>" + html.EscapeString(flagsHeading) + "</h2><ul>" + strings.Join(items, "") + "</ul>"
	}
	return fmt.Sprintf(
		`<!doctype html><html lang="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`+
			`<title>%s</title><style>%s</style></head><body><main class="card">`+
			`<span class="badge badge-warn">%s</span><h1>%s</h1><p>%s</p>%s`+
			`<div class="note">%s</div></main></body></html>`,
		lang, html.EscapeString(lookup.TrainingTitle), simPageStyle,
		html.EscapeString(badge), html.EscapeString(lookup.TrainingTitle),
		html.EscapeString(lookup.TrainingBody), flagsBlock, html.EscapeString(reassurance),
	)
}

func trainingLabels(lang, trigger string) (badge, flagsHeading, reassurance string) {
	if lang == "tr" {
		badge = "Güvenlik Farkındalık Eğitimi"
		flagsHeading = "Dikkat edilmesi gereken işaretler"
		reassurance = "Bu yetkili bir iç güvenlik tatbikatıdır. Herhangi bir ceza uygulanmaz."
		if trigger == directory.PhishingSimModeCredentialHarvest {
			reassurance = "Bu yetkili bir iç güvenlik tatbikatıdır. Girdiğiniz hiçbir parola veya form verisi okunmadı, günlüğe yazılmadı ve saklanmadı."
		}
		return badge, flagsHeading, reassurance
	}
	badge = "Security Awareness Training"
	flagsHeading = "Red flags to watch for"
	reassurance = "This was an authorized internal security exercise. No real data was compromised."
	if trigger == directory.PhishingSimModeCredentialHarvest {
		reassurance = "This was an authorized internal security exercise. No password or form data was read, logged, or stored."
	}
	return badge, flagsHeading, reassurance
}

// RenderInvalidTokenPage renders a neutral error page when a token is missing or invalid.
func RenderInvalidTokenPage(lang string) string {
	l := pageLang(lang)
	title := "Simulation link unavailable"
	body := "This link is invalid or no longer active."
	if l == "tr" {
		title = "Simülasyon bağlantısı kullanılamıyor"
		body = "Bu bağlantı geçersiz veya artık etkin değil."
	}
	return fmt.Sprintf(
		`<!doctype html><html lang="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`+
			`<title>%s</title><style>%s</style></head><body><main class="card">`+
			`<h1>%s</h1><p>%s</p></main></body></html>`,
		l, html.EscapeString(title), simPageStyle, html.EscapeString(title), html.EscapeString(body),
	)
}

func pageLang(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), "tr") {
		return "tr"
	}
	return "en"
}
