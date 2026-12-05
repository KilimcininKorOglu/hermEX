// WebAuthn login and second-factor assertion flow for the Admin badge pages.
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
})();
