// Applies the admin panel's theme and high-contrast mode before the first paint,
// so a dark or high-contrast page never flashes light. Choices live in cookies
// synced with the shared users record; without a cookie, system settings apply.
(function () {
  "use strict";
  const themeMedia = window.matchMedia("(prefers-color-scheme: dark)");
  const contrastMedia = window.matchMedia("(prefers-contrast: more)");
  const apply = () => {
    const chosen = /(?:^|;\s*)admin_theme=(light|dark)(?:;|$)/.exec(document.cookie);
    document.documentElement.dataset.theme = chosen ? chosen[1] : (themeMedia.matches ? "dark" : "light");
    const contrast = /(?:^|;\s*)admin_contrast=(high|normal)(?:;|$)/.exec(document.cookie);
    if (contrast) {
      document.documentElement.dataset.contrast = contrast[1];
    } else if (contrastMedia.matches) {
      document.documentElement.dataset.contrast = "high";
    } else {
      delete document.documentElement.dataset.contrast;
    }
  };
  apply();
  themeMedia.addEventListener("change", apply);
  contrastMedia.addEventListener("change", apply);
})();
