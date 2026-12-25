# Smart Dark Mode Email Renderer and WCAG 2.2 AA Accessibility

hermEX adapts HTML emails for dark-mode readability without inverting logos or charts, and provides WCAG 2.2 AA keyboard navigation, screen-reader landmarks, reduced motion, and high-contrast mode across both Webmail and the Admin Panel.

## Smart Dark Mode Email Renderer

When Webmail is in dark mode and **Smart dark mode for emails** (`smartDarkMail`, default `true`) is enabled:

- Runs after DOMPurify sanitization (`sanitizeEmailBody`) across Inbox, Online Archive, and Public Folders.
- Parses inline CSS (`color`, `background`, `background-color`, `border-color`) and legacy HTML email attributes (`bgcolor`, `color`, `text`).
- Computes WCAG 2.2 relative luminance and contrast ratios (`>= 4.5:1`), remapping light neutral surfaces to dark neutral surfaces and dark text to readable light ink.
- Never applies CSS `filter: invert()` to `<img>`, `<svg>`, `<picture>`, `<video>`, or `<canvas>`, keeping brand logos, photos, and charts intact. Transparent logos/charts over dark backgrounds receive a subtle light backing plate.
- Vivid brand buttons and already-dark email sections retain their original colors while ensuring readable foreground contrast.
- Each email includes a per-message **Original light view** / **Smart dark view** toggle (`aria-pressed`).

The persistent `smartDarkMail` preference is stored in `PrWebmailSettings` under **Webmail > Settings > Appearance** (no `localStorage`).

## High-Contrast Mode

The shared `users.high_contrast` preference (default `false`) synchronizes between Webmail and the Admin Panel via `GET /api/v1/auth/me`, `PUT /api/v1/account/prefs` (`{"high_contrast": true}`), and `PUT /admin/ui/prefs` (`contrast=high|normal`).

- First-paint cookie caches (`webmail-contrast` and `admin_contrast`) prevent flashes before session hydration.
- Activates high-contrast tokens on `data-contrast="high"` (pure `#000000`/`#FFFFFF`, crisp borders, high-visibility focus rings) in both light and dark themes.
- Automatically respects `@media (prefers-contrast: more)` when the user has not explicitly selected `normal`.
- Quick toggle buttons sit in the Webmail header, Webmail sign-in corner, Admin Panel top bar, and Admin Panel sign-in corner.

## WCAG 2.2 AA Foundations

- **Skip navigation:** "Skip to main content" link reveals on keyboard focus and jumps focus directly to `<main id="main-content" tabindex="-1">`.
- **Focus visibility:** Universal `:focus-visible` `2px` high-contrast outline across links, buttons, form controls, tabs, and summaries.
- **Target size (SC 2.5.8):** Minimum `24x24px` clickable target bounds for buttons, icon buttons, checkboxes, and radio controls.
- **Screen-reader support:** Route announcement `aria-live="polite"` region in Webmail, toast `role="alert"` / `role="status"` regions in Admin Panel, and explicit `aria-label` / `aria-pressed` states on toggles.
- **Reduced motion:** `@media (prefers-reduced-motion: reduce)` disables non-essential transitions and animations in both Webmail and Admin Panel.
