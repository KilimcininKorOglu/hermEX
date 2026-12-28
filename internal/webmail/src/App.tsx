import { BrowserRouter, Routes, Route, Navigate, useLocation, useSearchParams } from "react-router-dom"
import { useState, useEffect } from "react"
import api from "@/utils/api"
import { ThemeProvider } from "@/components/theme-provider"
import { BrandingProvider } from "@/contexts/BrandingContext"
import { PrefsSync } from "@/components/prefs-sync"
import { AuthProvider, useAuth } from "@/contexts/AuthContext"
import { MailboxProvider } from "@/contexts/MailboxContext"
import { PWAProvider } from "@/contexts/PWAContext"
import { Layout } from "@/components/layout/layout"
import { InboxPage } from "@/pages/inbox"
import { EmailDetailPage } from "@/pages/email-detail"
import { ComposePage } from "@/pages/compose"
import { SentPage } from "@/pages/sent"
import { DraftsPage } from "@/pages/drafts"
import { ScheduledPage } from "@/pages/scheduled"
import { SnoozedPage } from "@/pages/snoozed"
import { SharedPage } from "@/pages/shared"
import { TrashPage } from "@/pages/trash"
import { ContactsPage } from "@/pages/contacts"
import { CalendarPage } from "@/pages/calendar"
import { TeamOOOPage } from "@/pages/team-ooo"
import { TodayPage } from "@/pages/today"
import { TasksPage } from "@/pages/tasks"
import { FollowUpBoardPage } from "@/pages/board"
import { NotesPage } from "@/pages/notes"
import { PublicFoldersPage } from "@/pages/public-folders"
import { SettingsPage } from "@/pages/settings"
import { SearchPage } from "@/pages/search"
import { SavedSearchPage } from "@/pages/saved-search"
import { SpamPage } from "@/pages/spam"
import { QuarantinePage } from "@/pages/quarantine"
import { SubscriptionsPage } from "@/pages/subscriptions"
import { RSSFeedsPage } from "@/pages/rss"
import { MaskedEmailsPage } from "@/pages/masked-emails"
import { AliasRequestsPage } from "@/pages/alias-requests"
import { MailMergePage } from "@/pages/mail-merge"
import { FolderPage } from "@/pages/folder"
import { OnlineArchivePage } from "@/pages/online-archive"
import { StoragePage } from "@/pages/storage"
import { FiltersPage } from "@/pages/filters"
import { GroupsPage } from "@/pages/groups"
import { ThreadsPage } from "@/pages/threads"
import { OnboardingPage } from "@/pages/onboarding"
import { ForcePasswordChangePage } from "@/pages/force-password"
import { SecondFactorPage } from "@/pages/second-factor"
import { OAuthConsentPage } from "@/pages/oauth-consent"
import { PublicCalendarPage } from "@/pages/public-calendar"
import { MeetingPollsPage } from "@/pages/meeting-polls"
import { PublicPollPage } from "@/pages/public-poll"
import { RoomDisplayPage } from "@/pages/room-display"
import { WorkspacesPage } from "@/pages/workspaces"
import { safeNextPath, withNextParam } from "@/utils/redirect"
import { firstGate, type Gate } from "@/utils/authGate"
import { ShortcutsDialog } from "@/components/shortcuts-dialog"
import { PwaStatusBanner } from "@/components/pwa-banner"
import { ConfirmProvider } from "@/components/confirm-dialog"
import { Toaster } from "@/components/ui/sonner"
import { useKeyboardShortcuts } from "@/hooks/useKeyboardShortcuts"
import { LoginPage } from "@/pages/login"

// StartupRedirect sends the user to their configured startup folder on login,
// falling back to /inbox. Loads the appearance settings (DB-backed) once; until
// they resolve, stay on a blank route so the redirect never flashes /inbox first.
function StartupRedirect() {
  const [target, setTarget] = useState<string | null>(null)
  useEffect(() => {
    api.getAppearanceSettings()
      .then((s) => setTarget(s.startupFolder && s.startupFolder !== "inbox" ? `/${s.startupFolder}` : "/inbox"))
      .catch(() => setTarget("/inbox"))
  }, [])
  if (!target) return null
  return <Navigate to={target} replace />
}

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { isAuthenticated, isLoading } = useAuth()
  const location = useLocation()

  if (isLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-indigo-600"></div>
      </div>
    )
  }

  if (!isAuthenticated) {
    const next = location.pathname + location.search
    return <Navigate to={withNextParam("/login", next)} replace />
  }

  return children
}

// RequireGates sends a signed-in user to whichever screen still stands between
// them and their mail. The order lives in firstGate, which is where it is
// tested; a route that renders one of those screens excludes itself with
// `except`, so it cannot bounce to itself.
function RequireGates({ except, children }: { except?: Gate; children: React.ReactNode }) {
  const { user } = useAuth()
  const location = useLocation()
  const [searchParams] = useSearchParams()
  const gate = firstGate(user)
  if (gate && gate !== except) {
    const next = searchParams.get("next") || location.pathname + location.search
    return <Navigate to={withNextParam(gate, next)} replace />
  }
  return children
}

// OnboardingGate renders the onboarding screen, but bounces an already-onboarded
// user back to the inbox so the route cannot be revisited to redo first-run.
function OnboardingGate() {
  const { user } = useAuth()
  const [searchParams] = useSearchParams()
  if (user && user.onboarded) {
    return <Navigate to={safeNextPath(searchParams.get("next"))} replace />
  }
  return <OnboardingPage />
}

// SecondFactorGate renders the code prompt, bouncing a session that has already
// cleared it back to the inbox so the route cannot be revisited.
function SecondFactorGate() {
  const { user } = useAuth()
  const [searchParams] = useSearchParams()
  if (user && !user.secondFactorRequired) {
    return <Navigate to={safeNextPath(searchParams.get("next"))} replace />
  }
  return <SecondFactorPage />
}

// ForcePasswordGate renders the forced password-change screen, bouncing a user
// who does not need to change their password back to the inbox.
function ForcePasswordGate() {
  const { user } = useAuth()
  const [searchParams] = useSearchParams()
  if (user && !user.mustChangePassword) {
    return <Navigate to={safeNextPath(searchParams.get("next"))} replace />
  }
  return <ForcePasswordChangePage />
}

function AppContent() {
  const { user } = useAuth()
  useKeyboardShortcuts()

  return (
    <ConfirmProvider>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/cal/public/:token" element={<PublicCalendarPage />} />
        <Route path="/poll/:token" element={<PublicPollPage />} />
        <Route path="/rooms/:slug/display" element={<RoomDisplayPage />} />
        <Route
          path="/second-factor"
          element={
            <ProtectedRoute>
              <SecondFactorGate />
            </ProtectedRoute>
          }
        />
        <Route
          path="/force-password"
          element={
            <ProtectedRoute>
              <RequireGates except="/force-password">
                <ForcePasswordGate />
              </RequireGates>
            </ProtectedRoute>
          }
        />
        <Route
          path="/onboarding"
          element={
            <ProtectedRoute>
              <RequireGates except="/onboarding">
                <OnboardingGate />
              </RequireGates>
            </ProtectedRoute>
          }
        />
        <Route
          path="/oauth/consent"
          element={
            <ProtectedRoute>
              <RequireGates>
                <OAuthConsentPage />
              </RequireGates>
            </ProtectedRoute>
          }
        />
        <Route
          path="/"
          element={
            <ProtectedRoute>
              <RequireGates>
                <MailboxProvider personalEmail={user?.email || ""}>
                  <Layout />
                </MailboxProvider>
              </RequireGates>
            </ProtectedRoute>
          }
        >
          <Route index element={<StartupRedirect />} />
          <Route path="today" element={<TodayPage />} />
          <Route path="compose" element={<ComposePage />} />
          <Route path="inbox" element={<InboxPage folder="inbox" />} />
          <Route path="starred" element={<InboxPage folder="starred" />} />
          <Route path="sent" element={<SentPage />} />
          <Route path="drafts" element={<DraftsPage />} />
          <Route path="scheduled" element={<ScheduledPage />} />
          <Route path="snoozed" element={<SnoozedPage />} />
          <Route path="trash" element={<TrashPage />} />
          <Route path="shared" element={<SharedPage />} />
          <Route path="workspaces" element={<WorkspacesPage />} />
          <Route path="public-folders" element={<PublicFoldersPage />} />
          <Route path="contacts" element={<ContactsPage />} />
          <Route path="calendar" element={<CalendarPage />} />
          <Route path="team-ooo" element={<TeamOOOPage />} />
          <Route path="meeting-polls" element={<MeetingPollsPage />} />
          <Route path="tasks" element={<TasksPage />} />
          <Route path="board" element={<FollowUpBoardPage />} />
          <Route path="notes" element={<NotesPage />} />
          <Route path="filters" element={<FiltersPage />} />
          <Route path="groups" element={<GroupsPage />} />
          <Route path="threads" element={<ThreadsPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="search" element={<SearchPage />} />
          <Route path="saved-search/:id" element={<SavedSearchPage />} />
          <Route path="spam" element={<SpamPage />} />
          <Route path="quarantine" element={<QuarantinePage />} />
          <Route path="subscriptions" element={<SubscriptionsPage />} />
          <Route path="rss" element={<RSSFeedsPage />} />
          <Route path="masked-emails" element={<MaskedEmailsPage />} />
          <Route path="alias-requests" element={<AliasRequestsPage />} />
          <Route path="mail-merge" element={<MailMergePage />} />
          <Route path="online-archive" element={<OnlineArchivePage />} />
          <Route path="online-archive/:folder" element={<OnlineArchivePage />} />
          <Route path="storage" element={<StoragePage />} />
          <Route path="folder/:type" element={<FolderPage />} />
          <Route path="email/:id" element={<EmailDetailPage />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
      <ShortcutsDialog />
    </ConfirmProvider>
  )
}

function App() {
  return (
    <ThemeProvider defaultTheme="system" storageKey="webmail-theme">
      <BrandingProvider>
        <PWAProvider>
          <AuthProvider>
            <PrefsSync />
            <BrowserRouter>
              <AppContent />
            </BrowserRouter>
            <PwaStatusBanner />
            <Toaster />
          </AuthProvider>
        </PWAProvider>
      </BrandingProvider>
    </ThemeProvider>
  )
}

export default App
