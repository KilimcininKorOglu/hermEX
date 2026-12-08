// WebAuthn login, second-factor assertion, and self-service registration/management for the Admin panel.
(function () {
  "use strict";

  function base64urlToBuffer(b64u) {
    const padLen = (4 - (b64u.length % 4)) % 4;
    const b64 = b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out.buffer;
  }

  function bufferToBase64url(buf) {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function csrfCookie() {
    const parts = document.cookie ? document.cookie.split(";") : [];
    for (let i = 0; i < parts.length; i++) {
      const idx = parts[i].indexOf("=");
      if (idx > 0 && parts[i].slice(0, idx).trim() === "hermex_admin_csrf") {
        return decodeURIComponent(parts[i].slice(idx + 1).trim());
      }
    }
    return "";
  }

  function showError(btn, msg) {
    const form = btn.closest("form");
    const badge = btn.closest(".badge");
    if (badge) {
      badge.dataset.state = "refused";
    }
    const el = form ? form.querySelector("[data-webauthn-error]") : null;
    if (el) {
      el.textContent = msg;
      el.hidden = false;
    }
  }

  function askPanelConfirm(question) {
    const dialog = document.getElementById("confirm-dialog");
    if (!dialog || typeof dialog.showModal !== "function") {
      return Promise.resolve(false);
    }
    const msgEl = dialog.querySelector(".confirm-message");
    if (msgEl) {
      msgEl.textContent = question;
    }
    dialog.returnValue = "";
    return new Promise(function (resolve) {
      dialog.addEventListener(
        "close",
        function () {
          resolve(dialog.returnValue === "confirm");
        },
        { once: true }
      );
      dialog.showModal();
    });
  }

  async function apiJSON(url, method, body) {
    const headers = { "Content-Type": "application/json", "X-CSRF-Token": csrfCookie() };
    const opts = { method: method, headers: headers, credentials: "same-origin" };
    if (body !== undefined) {
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    if (!res.ok) {
      const txt = await res.text();
      throw new Error((txt && txt.trim()) || ("HTTP " + res.status));
    }
    return res.json();
  }

  function showAccountStatus(root, kind, msg) {
    if (!root) {
      return;
    }
    const el = root.querySelector("[data-wa-status]");
    if (el) {
      el.className = kind;
      el.textContent = msg;
      el.hidden = false;
    }
  }

  function showRecoveryCodes(root, codes) {
    if (!root || !Array.isArray(codes) || codes.length === 0) {
      return;
    }
    const box = root.querySelector("[data-wa-recovery-box]");
    const pre = root.querySelector("[data-wa-recovery-codes]");
    if (box && pre) {
      pre.textContent = codes.join("\n");
      box.hidden = false;
    }
  }

  async function refreshAccountPanel(statusKind, statusMsg, recoveryCodes) {
    const current = document.getElementById("account-webauthn-panel");
    if (!current) {
      return;
    }
    const res = await fetch("/admin/ui/account/webauthn/panel", { credentials: "same-origin" });
    if (!res.ok) {
      showAccountStatus(current, statusKind, statusMsg);
      showRecoveryCodes(current, recoveryCodes);
      return;
    }
    const html = await res.text();
    const doc = new DOMParser().parseFromString(html, "text/html");
    const next = doc.getElementById("account-webauthn-panel");
    if (!next) {
      return;
    }
    current.replaceWith(next);
    if (statusMsg) {
      showAccountStatus(next, statusKind, statusMsg);
    }
    showRecoveryCodes(next, recoveryCodes);
  }

  function accountPasswordValue(root) {
    if (!root || root.dataset.stepupRequired !== "true") {
      return { required: false, value: "" };
    }
    const pwEl = root.querySelector("[data-wa-password]");
    const val = pwEl ? pwEl.value : "";
    return { required: true, value: val };
  }

  async function handleAccountRegister(form) {
    const root = form.closest("[data-webauthn-account]");
    if (!root) {
      return;
    }
    if (!window.PublicKeyCredential || !navigator.credentials || typeof navigator.credentials.create !== "function") {
      showAccountStatus(root, "error", root.dataset.msgUnsupported || "WebAuthn unsupported");
      return;
    }
    const btn = form.querySelector("[data-wa-register-btn]");
    if (btn) {
      btn.disabled = true;
    }
    try {
      const nameEl = form.querySelector('input[name="name"]');
      const passInfo = accountPasswordValue(root);
      if (passInfo.required && !passInfo.value) {
        showAccountStatus(root, "error", root.dataset.msgPwRequired || "Password required");
        return;
      }
      const beg = await apiJSON("/admin/webauthn/register/begin", "POST", { password: passInfo.value });
      const pk = beg.publicKey;
      const createOpts = {
        challenge: base64urlToBuffer(pk.challenge),
        rp: pk.rp,
        user: {
          id: base64urlToBuffer(pk.user.id),
          name: pk.user.name,
          displayName: pk.user.displayName,
        },
        pubKeyCredParams: pk.pubKeyCredParams,
        timeout: pk.timeout,
        attestation: pk.attestation,
        authenticatorSelection: pk.authenticatorSelection,
      };
      if (Array.isArray(pk.excludeCredentials) && pk.excludeCredentials.length > 0) {
        createOpts.excludeCredentials = pk.excludeCredentials.map(function (c) {
          return { type: c.type, id: base64urlToBuffer(c.id), transports: c.transports };
        });
      }
      const cred = await navigator.credentials.create({ publicKey: createOpts });
      if (!cred) {
        throw new Error("empty credential");
      }
      const transports = typeof cred.response.getTransports === "function" ? cred.response.getTransports() : undefined;
      const fin = await apiJSON("/admin/webauthn/register/finish", "POST", {
        challengeId: beg.challengeId,
        name: nameEl ? nameEl.value : "",
        credential: {
          id: cred.id,
          rawId: bufferToBase64url(cred.rawId),
          type: cred.type,
          transports: transports,
          response: {
            clientDataJSON: bufferToBase64url(cred.response.clientDataJSON),
            attestationObject: bufferToBase64url(cred.response.attestationObject),
          },
        },
      });
      await refreshAccountPanel("ok", root.dataset.msgEnrolled || "Enrolled", fin.recoveryCodes);
    } catch (err) {
      showAccountStatus(root, "error", (err && err.message) || root.dataset.msgFailed || "Failed");
    } finally {
      if (btn) {
        btn.disabled = false;
      }
    }
  }

  async function handleAccountRename(btn) {
    const root = btn.closest("[data-webauthn-account]");
    if (!root) {
      return;
    }
    const id = btn.dataset.waRename;
    const input = root.querySelector('[data-wa-name-input="' + id + '"]');
    const name = input ? input.value.trim() : "";
    if (!name) {
      showAccountStatus(root, "error", root.dataset.msgNameRequired || "Name required");
      return;
    }
    btn.disabled = true;
    try {
      await apiJSON("/admin/webauthn/credentials/" + encodeURIComponent(id), "PATCH", { name: name });
      await refreshAccountPanel("ok", root.dataset.msgRenamed || "Renamed", null);
    } catch (err) {
      showAccountStatus(root, "error", (err && err.message) || root.dataset.msgFailed || "Failed");
    } finally {
      btn.disabled = false;
    }
  }

  async function handleAccountDelete(btn) {
    const root = btn.closest("[data-webauthn-account]");
    if (!root) {
      return;
    }
    const passInfo = accountPasswordValue(root);
    if (passInfo.required && !passInfo.value) {
      showAccountStatus(root, "error", root.dataset.msgPwRequired || "Password required");
      return;
    }
    const question = (root.dataset.msgConfirmDelete || "Remove passkey {0}?").replace("{0}", btn.dataset.waCredName || "");
    if (!(await askPanelConfirm(question))) {
      return;
    }
    btn.disabled = true;
    try {
      await apiJSON("/admin/webauthn/credentials/" + encodeURIComponent(btn.dataset.waDelete), "DELETE", {
        password: passInfo.value,
      });
      await refreshAccountPanel("ok", root.dataset.msgDeleted || "Deleted", null);
    } catch (err) {
      showAccountStatus(root, "error", (err && err.message) || root.dataset.msgFailed || "Failed");
    } finally {
      btn.disabled = false;
    }
  }

  async function handleRegenerateRecovery(btn) {
    const root = btn.closest("[data-webauthn-account]");
    if (!root) {
      return;
    }
    const passInfo = accountPasswordValue(root);
    if (passInfo.required && !passInfo.value) {
      showAccountStatus(root, "error", root.dataset.msgPwRequired || "Password required");
      return;
    }
    if (!(await askPanelConfirm(root.dataset.msgConfirmRegen || "Replace recovery codes?"))) {
      return;
    }
    btn.disabled = true;
    try {
      const out = await apiJSON("/admin/webauthn/recovery-codes", "POST", { password: passInfo.value });
      await refreshAccountPanel("ok", root.dataset.msgRegen || "Updated", out.recoveryCodes);
    } catch (err) {
      showAccountStatus(root, "error", (err && err.message) || root.dataset.msgFailed || "Failed");
    } finally {
      btn.disabled = false;
    }
  }

  async function runAssertion(btn, beginUrl, finishUrl, sendCSRF) {
    if (!window.PublicKeyCredential || !navigator.credentials || typeof navigator.credentials.get !== "function") {
      showError(btn, btn.dataset.unsupportedMsg || "WebAuthn is not supported in this browser.");
      return;
    }
    btn.disabled = true;
    const headers = { "Content-Type": "application/json" };
    if (sendCSRF) {
      headers["X-CSRF-Token"] = csrfCookie();
    }
    try {
      const beginRes = await fetch(beginUrl, { method: "POST", headers: headers, credentials: "same-origin" });
      if (!beginRes.ok) {
        throw new Error("begin failed");
      }
      const begin = await beginRes.json();
      const pk = begin.publicKey;
      const reqOpts = {
        challenge: base64urlToBuffer(pk.challenge),
        timeout: pk.timeout,
        rpId: pk.rpId,
        userVerification: pk.userVerification,
      };
      if (Array.isArray(pk.allowCredentials) && pk.allowCredentials.length > 0) {
        reqOpts.allowCredentials = pk.allowCredentials.map(function (c) {
          return { type: c.type, id: base64urlToBuffer(c.id), transports: c.transports };
        });
      }
      const cred = await navigator.credentials.get({ publicKey: reqOpts });
      if (!cred) {
        throw new Error("empty credential");
      }
      const payload = {
        challengeId: begin.challengeId,
        credential: {
          id: cred.id,
          rawId: bufferToBase64url(cred.rawId),
          type: cred.type,
          response: {
            clientDataJSON: bufferToBase64url(cred.response.clientDataJSON),
            authenticatorData: bufferToBase64url(cred.response.authenticatorData),
            signature: bufferToBase64url(cred.response.signature),
            userHandle: cred.response.userHandle ? bufferToBase64url(cred.response.userHandle) : undefined,
          },
        },
      };
      const finRes = await fetch(finishUrl, {
        method: "POST",
        headers: headers,
        credentials: "same-origin",
        body: JSON.stringify(payload),
      });
      if (!finRes.ok) {
        throw new Error("finish failed");
      }
      window.location.assign("/admin/ui/");
    } catch (_err) {
      showError(btn, btn.dataset.failedMsg || "Passkey verification failed.");
      btn.disabled = false;
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    const loginBtn = document.querySelector("[data-webauthn-login]");
    if (loginBtn) {
      if (!window.PublicKeyCredential) {
        loginBtn.hidden = true;
      } else {
        loginBtn.addEventListener("click", function () {
          runAssertion(loginBtn, "/admin/webauthn/login/begin", "/admin/webauthn/login/finish", false);
        });
      }
    }
    const sfBtn = document.querySelector("[data-webauthn-2fa]");
    if (sfBtn) {
      sfBtn.addEventListener("click", function () {
        runAssertion(sfBtn, "/admin/webauthn/2fa/begin", "/admin/webauthn/2fa/finish", true);
      });
    }
  });

  document.addEventListener("submit", function (evt) {
    const form = evt.target;
    if (form && form.matches("[data-wa-register-form]")) {
      evt.preventDefault();
      handleAccountRegister(form);
    }
  });

  document.addEventListener("click", function (evt) {
    const renBtn = evt.target && evt.target.closest("[data-wa-rename]");
    if (renBtn) {
      handleAccountRename(renBtn);
      return;
    }
    const delBtn = evt.target && evt.target.closest("[data-wa-delete]");
    if (delBtn) {
      handleAccountDelete(delBtn);
      return;
    }
    const regenBtn = evt.target && evt.target.closest("[data-wa-regen-btn]");
    if (regenBtn) {
      handleRegenerateRecovery(regenBtn);
    }
  });
})();
