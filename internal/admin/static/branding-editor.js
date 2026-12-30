(function () {
  const HEX_RE = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i;
  const RADI_MAP = {
    none: "0px",
    sm: "0.25rem",
    md: "0.5rem",
    lg: "0.75rem",
    xl: "1rem",
  };
  const FONT_MAP = {
    system: "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
    inter: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
    "ibm-plex-sans": "'IBM Plex Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
    "source-sans": "'Source Sans 3', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
    georgia: "Georgia, Cambria, 'Times New Roman', serif",
    mono: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
  };
  const SHADOW_MAP = {
    none: "none",
    flat: "0 0 0 1px var(--pv-border)",
    soft: "0 4px 12px rgba(0, 0, 0, 0.08)",
    elevated: "0 12px 28px rgba(0, 0, 0, 0.14)",
  };

  function safeHex(raw, fallback) {
    const clean = (raw || "").trim();
    return HEX_RE.test(clean) ? clean.toLowerCase() : fallback;
  }

  function safeAssetURL(raw) {
    const clean = (raw || "").trim();
    if (!clean || /["'()\\\r\n]/.test(clean)) return "";
    if (clean.startsWith("/api/v1/branding/assets/")) return clean;
    try {
      const parsed = new URL(clean);
      if (parsed.protocol === "https:" && parsed.host && !parsed.username && !parsed.password) {
        return clean;
      }
    } catch {
      return "";
    }
    return "";
  }

  function expandHex(raw) {
    const clean = raw.replace("#", "").trim();
    if (clean.length === 3) {
      return clean[0] + clean[0] + clean[1] + clean[1] + clean[2] + clean[2];
    }
    return clean;
  }

  function luminance(hex) {
    const full = expandHex(hex);
    if (!/^[0-9a-f]{6}$/i.test(full)) return 0;
    const rgb = [0, 2, 4].map((idx) => {
      const c = parseInt(full.slice(idx, idx + 2), 16) / 255;
      return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
  }

  function contrastRatio(fg, bg) {
    const l1 = luminance(fg);
    const l2 = luminance(bg);
    const hi = Math.max(l1, l2);
    const lo = Math.min(l1, l2);
    return (hi + 0.05) / (lo + 0.05);
  }

  function readFormValues(form) {
    const out = {};
    const fields = form.querySelectorAll("input, select");
    fields.forEach((el) => {
      if (el.name) out[el.name] = el.value.trim();
    });
    return out;
  }

  function resolvePalette(values, isDark) {
    if (isDark) {
      return {
        primary: safeHex(values.dark_primary_color || values.primary_color, "#6366f1"),
        buttonText: safeHex(values.dark_button_text_color || values.button_text_color, "#0f172a"),
        accent: safeHex(values.accent_color, "#6366f1"),
        bg: safeHex(values.dark_background_color, "#000000"),
        surface: safeHex(values.dark_surface_color, "#141414"),
        text: safeHex(values.dark_text_color, "#fafafa"),
        sidebar: safeHex(values.dark_sidebar_color || values.sidebar_color, "#0f0f0f"),
        sidebarText: safeHex(values.dark_sidebar_text_color || values.dark_text_color, "#fafafa"),
        border: safeHex(values.dark_border_color, "#262626"),
        muted: safeHex(values.dark_muted_color, "#262626"),
        input: safeHex(values.dark_input_color, "#262626"),
        ring: safeHex(values.dark_ring_color, "#d4d4d4"),
        loginBg: safeHex(values.login_bg_color, "#0f172a"),
        loginCard: safeHex(values.dark_login_card_color, "#1f1f1f"),
      };
    }
    return {
      primary: safeHex(values.primary_color, "#4f46e5"),
      buttonText: safeHex(values.button_text_color, "#ffffff"),
      accent: safeHex(values.accent_color, "#4338ca"),
      bg: safeHex(values.background_color, "#ffffff"),
      surface: safeHex(values.surface_color, "#ffffff"),
      text: safeHex(values.text_color, "#0f172a"),
      sidebar: safeHex(values.sidebar_color, "#f8fafc"),
      sidebarText: safeHex(values.sidebar_text_color || values.text_color, "#0f172a"),
      border: safeHex(values.border_color, "#e2e8f0"),
      muted: safeHex(values.muted_color, "#f1f5f9"),
      input: safeHex(values.input_color, "#ffffff"),
      ring: safeHex(values.ring_color, "#4f46e5"),
      loginBg: safeHex(values.login_bg_color, "#0f172a"),
      loginCard: safeHex(values.login_card_color, "#ffffff"),
    };
  }

  function applyPaletteVars(stage, palette) {
    const map = {
      "--pv-primary": palette.primary,
      "--pv-button-text": palette.buttonText,
      "--pv-accent": palette.accent,
      "--pv-bg": palette.bg,
      "--pv-surface": palette.surface,
      "--pv-text": palette.text,
      "--pv-sidebar": palette.sidebar,
      "--pv-sidebar-text": palette.sidebarText,
      "--pv-border": palette.border,
      "--pv-muted": palette.muted,
      "--pv-input": palette.input,
      "--pv-ring": palette.ring,
      "--pv-login-bg": palette.loginBg,
      "--pv-login-card": palette.loginCard,
    };
    Object.entries(map).forEach(([k, v]) => stage.style.setProperty(k, v));
  }

  function applyIdentityAndImages(stage, values, fallbackLogo) {
    const appName = values.app_name || "hermEX";
    const footer = values.footer_text || appName;
    const logoURL = safeAssetURL(values.logo_url) || fallbackLogo;
    const bgURL = safeAssetURL(values.login_bg_url);
    stage.style.setProperty("--pv-login-image", bgURL ? `url("${bgURL}")` : "none");
    ["te-preview-app-login", "te-preview-app-wm"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.textContent = appName;
    });
    const footEl = document.getElementById("te-preview-footer");
    if (footEl) footEl.textContent = footer;
    ["te-preview-logo-login", "te-preview-logo-centered", "te-preview-logo-wm"].forEach((id) => {
      const img = document.getElementById(id);
      if (img && logoURL) img.setAttribute("src", logoURL);
    });
  }

  function renderContrastTable(workspace, values) {
    const tbody = document.getElementById("te-contrast-body");
    if (!tbody) return;
    const light = resolvePalette(values, false);
    const dark = resolvePalette(values, true);
    const rows = [
      ["light.button", light.buttonText, light.primary],
      ["light.body", light.text, light.bg],
      ["light.surface", light.text, light.surface],
      ["light.sidebar", light.sidebarText, light.sidebar],
      ["light.login_card", light.text, light.loginCard],
      ["dark.button", dark.buttonText, dark.primary],
      ["dark.body", dark.text, dark.bg],
      ["dark.surface", dark.text, dark.surface],
      ["dark.sidebar", dark.sidebarText, dark.sidebar],
      ["dark.login_card", dark.text, dark.loginCard],
    ];
    const passLabel = workspace.dataset.labelPass || "AA";
    const warnLabel = workspace.dataset.labelWarn || "Low";
    tbody.replaceChildren();
    rows.forEach(([pair, fg, bg]) => {
      const ratio = contrastRatio(fg, bg);
      const tr = document.createElement("tr");
      const tdPair = document.createElement("td");
      const code = document.createElement("code");
      code.textContent = pair;
      tdPair.appendChild(code);

      const tdRatio = document.createElement("td");
      tdRatio.textContent = `${ratio.toFixed(2)}:1`;

      const tdStatus = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = ratio >= 4.5 ? "badge ok" : "badge warn";
      badge.textContent = ratio >= 4.5 ? passLabel : warnLabel;
      tdStatus.appendChild(badge);

      tr.append(tdPair, tdRatio, tdStatus);
      tbody.appendChild(tr);
    });
  }

  function bindTabs(workspace) {
    const tabs = workspace.querySelectorAll(".te-tab");
    const panels = workspace.querySelectorAll(".te-panel");
    tabs.forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.tab;
        tabs.forEach((b) => b.classList.toggle("is-active", b === btn));
        panels.forEach((p) => p.classList.toggle("is-active", p.dataset.panel === target));
      });
    });
  }

  function bindScopeFilter() {
    const scopeSel = document.getElementById("te-scope");
    const targetSel = document.getElementById("te-target-id");
    if (!scopeSel || !targetSel) return;
    const syncOptions = () => {
      const scope = scopeSel.value;
      let firstVisible = null;
      Array.from(targetSel.options).forEach((opt) => {
        const visible = opt.dataset.scope === scope;
        opt.hidden = !visible;
        if (visible && !firstVisible) firstVisible = opt;
      });
      if (targetSel.selectedOptions[0] && targetSel.selectedOptions[0].hidden && firstVisible) {
        firstVisible.selected = true;
      }
    };
    scopeSel.addEventListener("change", syncOptions);
    syncOptions();
  }

  function enhanceColorPickers(form, onChange) {
    form.querySelectorAll("input[data-color-token]").forEach((input) => {
      const wrap = document.createElement("span");
      wrap.className = "te-color-row";
      const picker = document.createElement("input");
      picker.type = "color";
      picker.value = expandFullHex(input.value || input.placeholder || "#4f46e5");
      picker.setAttribute("aria-label", input.name);
      picker.addEventListener("input", () => {
        input.value = picker.value;
        onChange();
      });
      input.addEventListener("input", () => {
        if (HEX_RE.test(input.value.trim())) {
          picker.value = expandFullHex(input.value);
        }
      });
      input.parentNode.insertBefore(wrap, input);
      wrap.append(picker, input);
    });
  }

  function expandFullHex(raw) {
    const full = expandHex(raw);
    return /^[0-9a-f]{6}$/i.test(full) ? `#${full}` : "#4f46e5";
  }

  function init() {
    bindScopeFilter();
    const workspace = document.getElementById("te-workspace");
    const form = document.getElementById("te-form");
    const stage = document.getElementById("te-preview-stage");
    if (!workspace || !form || !stage) return;

    const logoEl = document.getElementById("te-preview-logo-login");
    const fallbackLogo = logoEl ? logoEl.getAttribute("src") || "" : "";

    const updatePreview = () => {
      const values = readFormValues(form);
      const isDark = stage.dataset.mode === "dark";
      applyPaletteVars(stage, resolvePalette(values, isDark));
      stage.style.setProperty("--pv-radius", RADI_MAP[values.border_radius] || "0.5rem");
      stage.style.setProperty("--pv-card-radius", RADI_MAP[values.login_card_radius] || "0.5rem");
      stage.style.setProperty("--pv-card-shadow", SHADOW_MAP[values.login_card_shadow] || "none");
      stage.style.setProperty("--pv-font", FONT_MAP[values.font_family] || FONT_MAP.system);
      stage.dataset.layout = values.login_layout || "split";
      stage.dataset.logoAlign = values.logo_align || "left";
      stage.dataset.logoSize = values.logo_size || "md";
      stage.dataset.buttonStyle = values.button_style || "solid";
      stage.dataset.sidebarLogoMode = values.sidebar_logo_mode || "logo-and-name";
      applyIdentityAndImages(stage, values, fallbackLogo);
      renderContrastTable(workspace, values);
    };

    bindTabs(workspace);
    enhanceColorPickers(form, updatePreview);
    workspace.querySelectorAll("[data-preview-surface]").forEach((btn) => {
      btn.addEventListener("click", () => {
        stage.dataset.surface = btn.dataset.previewSurface;
        workspace.querySelectorAll("[data-preview-surface]").forEach((b) => b.classList.toggle("is-active", b === btn));
      });
    });
    workspace.querySelectorAll("[data-preview-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        stage.dataset.mode = btn.dataset.previewMode;
        workspace.querySelectorAll("[data-preview-mode]").forEach((b) => b.classList.toggle("is-active", b === btn));
        updatePreview();
      });
    });
    form.addEventListener("input", updatePreview);
    form.addEventListener("change", updatePreview);
    updatePreview();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
