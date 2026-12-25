import { useState, useEffect, useRef } from "react"
import { Outlet, useLocation } from "react-router-dom"
import { useI18n } from "@/hooks/useI18n"
import { Sidebar } from "./sidebar"
import { Header } from "./header"
import { ReminderOverlay } from "@/components/reminder-overlay"
import { QuotaWarningBanner } from "@/components/quota-warning-banner"
import { StatusBanner } from "@/components/status-banner"
import { useMailbox } from "@/contexts/MailboxContext"
import { useBrandingContext } from "@/contexts/BrandingContext"
import api from "@/utils/api"
import { cn } from "@/lib/utils"

const defaultBaseTitle = "hermEX Webmail"

export function Layout() {
  const { t } = useI18n()
  const location = useLocation()
  const branding = useBrandingContext()
  const baseTitle = branding?.app_name ? `${branding.app_name} Webmail` : defaultBaseTitle
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)
  const [showUnreadCounter, setShowUnreadCounter] = useState(false)
  const { inboxUnread } = useMailbox()

  // The unread-counter-in-title preference lives in the DB-backed appearance
  // settings; fetch it once and re-read when the settings page saves a change
  // (it dispatches "appearance-changed"), so the title reacts without a reload.
  useEffect(() => {
    const load = () => {
      api.getAppearanceSettings()
        .then((s) => setShowUnreadCounter(!!s.showUnreadCounter))
        .catch(() => undefined)
    }
    load()
    document.addEventListener("appearance-changed", load)
    return () => document.removeEventListener("appearance-changed", load)
  }, [])

  // Reflect the inbox unread count in the browser tab/title when the preference
  // is on (mirrors the reference "Show unread mail counter in application title").
  useEffect(() => {
    if (showUnreadCounter && inboxUnread > 0) {
      document.title = `(${inboxUnread}) ${baseTitle}`
    } else {
      document.title = baseTitle
    }
  }, [showUnreadCounter, inboxUnread, baseTitle])
  // Desktop notifications: when the inbox unread count rises, fire a browser
  // Notification (permission gated). The ref holds the previous count so a
  // refresh that lands on the same unread total does not spam a notice.
  const prevUnread = useRef(inboxUnread)
  useEffect(() => {
    if (inboxUnread > prevUnread.current) {
      if (typeof Notification !== "undefined" && Notification.permission === "granted") {
        try {
          new Notification(baseTitle, { body: `${inboxUnread} unread message${inboxUnread === 1 ? "" : "s"}` })
        } catch {
          /* best-effort */
        }
      }
    }
    prevUnread.current = inboxUnread
  }, [inboxUnread, baseTitle])

  return (
    <div className="min-h-screen bg-background">
      <a
        href="#main-content"
        className="skip-link"
        onClick={(e) => {
          e.preventDefault()
          const target = document.getElementById("main-content")
          if (target) {
            target.focus()
            target.scrollIntoView({ block: "start" })
          }
        }}
      >
        {t("header.skipToContent")}
      </a>
      <div className="sr-only" aria-live="polite" aria-atomic="true" key={location.pathname}>
        {document.title}
      </div>
      <Sidebar
        collapsed={sidebarCollapsed}
        onToggle={() => setSidebarCollapsed(!sidebarCollapsed)}
        mobileOpen={mobileMenuOpen}
        onMobileClose={() => setMobileMenuOpen(false)}
      />

      <Header
        onMenuToggle={() => setMobileMenuOpen(!mobileMenuOpen)}
        sidebarCollapsed={sidebarCollapsed}
      />

      {/* Backdrop for the mobile sidebar */}
      {mobileMenuOpen && (
        <div
          aria-hidden="true"
          className="fixed inset-0 z-30 bg-black/40 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      <main
        id="main-content"
        tabIndex={-1}
        className={cn(
          "pt-16 transition-all duration-300 focus:outline-none",
          sidebarCollapsed ? "lg:pl-16" : "lg:pl-64"
        )}
      >
        <div className="p-4 lg:p-6">
          <StatusBanner />
          <QuotaWarningBanner />
          <Outlet />
        </div>
      </main>

      {/* Calendar reminder engine: fires a snooze/dismiss popup app-wide when a
          reminder is due, regardless of the page the user is on. */}
      <ReminderOverlay />
    </div>
  )
}
