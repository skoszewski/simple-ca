// The SSO sign-in of the pages of serve: the authorization code flow with PKCE, at one of the SSO
// providers.
const oidcFlowKey = "simple-ca-oidc-flow";
const oidcResultKey = "simple-ca-oidc-result";

// ssoProviders returns the SSO providers of serve, none when the sign-in is off.
async function ssoProviders() {
  const response = await fetch("/api/sso").catch(() => null);
  return response && response.ok ? response.json() : [];
}

const oidcBase64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const oidcRandom = () => oidcBase64url(crypto.getRandomValues(new Uint8Array(32)));

// oidcButton shows button, which opens the dialog of the SSO providers, when there is one, and
// returns whether there is; save runs before leaving the page for a provider, and failed shows an
// error.
async function oidcButton(button, save, failed) {
  const providers = await ssoProviders();
  if (!providers.length) {
    return false;
  }
  button.textContent = "Login with SSO";
  button.classList.remove("hidden");
  const dialog = document.getElementById("sso");
  button.addEventListener("click", () => {
    dialog.querySelector("#sso-list").replaceChildren(...providers.map((provider) => {
      const choice = document.createElement("button");
      choice.type = "button";
      choice.className = "block w-full rounded-lg border border-field-line px-4 py-3 text-center hover:bg-subtle";
      const label = document.createElement("span");
      label.className = "block text-base font-medium";
      label.textContent = provider.label;
      const vendor = document.createElement("span");
      vendor.className = "block text-xs text-muted";
      vendor.textContent = provider.vendor;
      choice.append(label, vendor);
      choice.addEventListener("click", async () => {
        dialog.close();
        if (!crypto.subtle) {
          failed("The sign-in with " + provider.label + " needs this page over HTTPS, or on localhost.");
          return;
        }
        if (save) {
          save();
        }
        const verifier = oidcRandom();
        const state = oidcRandom();
        const nonce = oidcRandom();
        const challenge = oidcBase64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
        sessionStorage.setItem(oidcFlowKey, JSON.stringify({ provider: provider.id, verifier, state, nonce,
          back: location.pathname + location.search }));
        const url = new URL(provider.authorization_endpoint);
        for (const [key, value] of Object.entries({ response_type: "code", client_id: provider.client_id,
          redirect_uri: location.origin + provider.redirect_path, scope: provider.scopes.join(" "), state, nonce,
          code_challenge: challenge, code_challenge_method: "S256" })) {
          url.searchParams.set(key, value);
        }
        location.assign(url);
      });
      return choice;
    }));
    dialog.showModal();
  });
  document.getElementById("sso-cancel").addEventListener("click", () => dialog.close());
  return true;
}

// oidcTaken returns, once, the /api/oidc-token answer left by the callback page, or null.
function oidcTaken() {
  const result = sessionStorage.getItem(oidcResultKey);
  sessionStorage.removeItem(oidcResultKey);
  return result ? JSON.parse(result) : null;
}

// oidcCallback redeems the code, exchanges the ID token for the token, and returns to the page the
// sign-in started on.
async function oidcCallback() {
  const message = document.getElementById("oidc-message");
  const back = document.getElementById("oidc-back");
  const flow = JSON.parse(sessionStorage.getItem(oidcFlowKey) || "null");
  sessionStorage.removeItem(oidcFlowKey);
  if (flow) {
    back.href = flow.back;
  }
  const fail = (text) => {
    message.textContent = text;
    message.className = "rounded-lg border border-bad-line bg-bad px-4 py-3 text-sm text-bad-ink";
    back.classList.remove("hidden");
  };
  const query = new URLSearchParams(location.search);
  history.replaceState(null, "", location.pathname);
  if (!flow || query.get("state") !== flow.state || !(query.get("error") || query.get("code"))) {
    fail("This sign-in was not started on this browser tab; start it again.");
    return;
  }
  if (query.get("error")) {
    fail("The provider refused the sign-in: " + (query.get("error_description") || query.get("error")));
    return;
  }
  const settings = (await ssoProviders()).find((provider) => provider.id === flow.provider);
  if (!settings) {
    fail("The SSO provider of this sign-in is off.");
    return;
  }
  const redeemed = await fetch(settings.token_endpoint, { method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", code: query.get("code"), client_id: settings.client_id,
      redirect_uri: location.origin + settings.redirect_path, code_verifier: flow.verifier }) }).catch(() => null);
  if (!redeemed) {
    fail("The provider could not be reached to redeem the sign-in; it must allow this origin, " + location.origin + ".");
    return;
  }
  const tokens = await redeemed.json().catch(() => ({}));
  if (!redeemed.ok || !tokens.id_token) {
    fail("The provider did not give an ID token: " + (tokens.error_description || tokens.error || redeemed.statusText));
    return;
  }
  const payload = tokens.id_token.split(".")[1] || "";
  const claims = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(payload.replace(/-/g, "+").replace(/_/g, "/")),
    (c) => c.charCodeAt(0))));
  if (claims.nonce !== flow.nonce) {
    fail("The ID token does not answer this sign-in; start it again.");
    return;
  }
  // An active token of the user is replaced or reused only on the user's choice.
  const exchange = async (choice) => {
    const exchanged = await fetch("/api/oidc-token", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id_token: tokens.id_token, provider: settings.id, ...choice }) });
    const answer = await exchanged.json().catch(() => ({}));
    if (exchanged.status === 409 && answer.active) {
      const a = answer.active;
      message.textContent = `You have an active token ${a.name}` + (a.ca ? ` of the issuing CA ${a.ca}` : "")
        + `, issued ${time(a.issued)} and valid until ${time(a.expires)}. Replacing it stops it working `
        + "wherever it is used, in scripts and other browsers.";
      document.getElementById("oidc-reuse").classList.toggle("hidden", !settings.reuse_token);
      document.getElementById("oidc-question").classList.replace("hidden", "flex");
      return;
    }
    document.getElementById("oidc-question").classList.replace("flex", "hidden");
    if (!exchanged.ok) {
      fail(answer.error || exchanged.statusText);
      return;
    }
    sessionStorage.setItem(oidcResultKey, JSON.stringify(answer));
    location.replace(flow.back);
  };
  document.getElementById("oidc-replace").addEventListener("click", () => exchange({ replace: true }));
  document.getElementById("oidc-reuse").addEventListener("click", () => exchange({ reuse: true }));
  document.getElementById("oidc-cancel").addEventListener("click", () => location.replace(flow.back));
  await exchange({});
}

if (document.getElementById("oidc-callback")) {
  oidcCallback();
}
