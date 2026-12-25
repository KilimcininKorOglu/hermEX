import { useI18n } from "@/hooks/useI18n"
import { useServerVersion } from "@/hooks/useServerVersion"
import { useDisplaySettings } from "@/hooks/useDisplaySettings"
import { usePreferences } from "@/hooks/usePreferences"
import { useProfile } from "@/hooks/useProfile"
import { SecondFactorCard } from "@/components/settings/second-factor-card"
import { PasskeysCard } from "@/components/settings/passkeys-card"
import { AppPasswordsCard } from "@/components/settings/app-passwords-card"
import { DeviceSetupSection } from "@/components/settings/device-setup-section"
import { OAuthGrantsCard } from "@/components/settings/oauth-grants-card"
import { UserMCPCard } from "@/components/settings/user-mcp-card"
import { SecurityCenterCard } from "@/components/settings/security-center-card"
import { AccountSection, MobilePushSection, PushSection, SessionsSection } from "@/components/settings/account-sections"
import { AppearanceSection } from "@/components/settings/appearance-section"
import { AutoReplySection } from "@/components/settings/auto-reply-section"
import { ImportExportSection } from "@/components/settings/import-export-section"
import { DelegatesSection } from "@/components/settings/delegates-section"
import { ForwardSection } from "@/components/settings/forward-section"
import { MeetingSection } from "@/components/settings/meeting-section"
import {
  AboutSection,
  AdvancedSection,
  FilePreviewSection,
  InboxNavSection,
  MailColumnsSection,
  SettingsFooter,
  ShortcutsSection,
} from "@/components/settings/display-sections"
import { CompositionSection, NotificationsSection, PrivacySection } from "@/components/settings/preference-sections"
import { ProfilePhotoSection, ProfileSection, StorageSection } from "@/components/settings/profile-sections"
import { CategoriesSection, RecipientRulesSection, SafeSendersSection } from "@/components/settings/sender-list-sections"
import { QuickStepsSection } from "@/components/settings/quick-steps-section"
import { SignatureSection, TemplateSection } from "@/components/settings/snippet-sections"

// SettingsPage lays out the settings sections. Each section owns its own state;
// the page holds only the records several sections share: the directory profile,
// the appearance and calendar records, and the preference switches.
export function SettingsPage() {
  const { t } = useI18n()
  const serverVersion = useServerVersion()
  const profile = useProfile()
  const display = useDisplaySettings()
  const prefs = usePreferences()

  return (
    <div className="space-y-6 max-w-3xl">
      <div>
        <h2 className="text-2xl font-bold">{t("nav.settings")}</h2>
        <p className="text-muted-foreground">{t("settings.description")}</p>
      </div>
      <ProfilePhotoSection />
      <ProfileSection
        profile={profile.profile}
        onChange={profile.setProfile}
        busy={profile.profileBusy}
        onSave={() => void profile.saveProfile()}
      />
      <StorageSection quota={profile.quota} />
      <ImportExportSection />
      <AppearanceSection
        display={display}
        timezone={profile.timezone}
        onTimezoneChange={(tz) => void profile.changeTimezone(tz)}
      />
      <NotificationsSection prefs={prefs} />
      <CompositionSection prefs={prefs} />
      <AutoReplySection />
      <ForwardSection />
      <MeetingSection />
      <SignatureSection />
      <TemplateSection />
      <CategoriesSection />
      <QuickStepsSection />
      <SafeSendersSection />
      <RecipientRulesSection />
      <DelegatesSection />
      <PrivacySection prefs={prefs} />
      <ShortcutsSection display={display} />
      <PushSection />
      <MobilePushSection />
      <SessionsSection />
      <SecurityCenterCard />
      <AccountSection />
      {/* Second factor, next to the password it backs, and the per-client
          credentials it makes necessary. */}
      <SecondFactorCard />
      <PasskeysCard />
      <AppPasswordsCard />
      <DeviceSetupSection />
      <OAuthGrantsCard />
      <UserMCPCard />
      <MailColumnsSection display={display} />
      <InboxNavSection display={display} />
      <FilePreviewSection display={display} />
      <AdvancedSection display={display} />
      <AboutSection version={serverVersion} />
      <SettingsFooter version={serverVersion} display={display} />
    </div>
  )
}
