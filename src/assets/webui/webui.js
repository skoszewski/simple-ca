// The parts the token, certificate, audit and secret pages share, after picker.js, oidc.js and login.js. The
// page draws one CA from the API, sending the token, which the tab keeps, as its bearer token; the
// CA on the page is in the address as ?ca=. The script of the page, loaded after this one, defines
// showCA, which draws the CA. Refresh, and the automatic refresh of the settings, load it again.
const params = new URLSearchParams(location.search);
const base = location.pathname.replace(/\/$/, "");
const pageScope = base.endsWith("/certificates") ? "certs" : base.endsWith("/audit") ? "audit"
  : base.endsWith("/secrets") ? "secrets" : "tokens";
let caID = params.get("ca") || "";
let info = null;
const $ = (id) => document.getElementById(id);

// api sends a request of the API of the page, below its path, and returns its answer; a token
// refused asks for another, and the tab forgets it only when it is invalid. A request that succeeds
// hides the error shown, and leaves the message.
async function api(method, path, body) {
  if (!sessionStorage.getItem(tokenName)) {
    location.assign("/");
    throw new Error("no token");
  }
  const headers = { Authorization: "Bearer " + sessionStorage.getItem(tokenName) };
  if (body) {
    headers["Content-Type"] = "application/json";
  }
  const response = await fetch(base + path, { method, headers, body: body && JSON.stringify(body) });
  const answer = await response.json().catch(() => ({}));
  if (response.status === 401 || (response.status === 403 && path === "/api/cas")) {
    const refused = sessionStorage.getItem(tokenName) ? answer.error || response.statusText : "";
    if (response.status === 401) {
      sessionStorage.removeItem(tokenName);
    }
    if (refused) {
      askToken(refused);
    } else {
      location.assign("/");
    }
    throw new Error("no token");
  }
  if (!response.ok) {
    throw new Error(answer.error || response.statusText);
  }
  $("error").textContent = "";
  $("error").classList.add("hidden");
  return answer;
}

// The page needs a token: without one the browser goes to the index page, which signs in with a
// token or with SSO. The dialog asking for another token after a refused one or one without the
// scope of the page does not close with Escape, and Cancel leaves for the index page.
$("login").addEventListener("cancel", (event) => event.preventDefault());
cancelLogin = () => location.assign("/");
// A token signs in. The token of a setup code is shown once and signs in once its dialog is
// closed; a token without the scope of the page is shown once too and kept for the other pages,
// and the page asks for another token after that.
signedIn = (setup) => {
  if (!setup) {
    load();
    return;
  }
  if (!setup.scopes.some((scope) => scope === pageScope || scope === "*")) {
    showOnce(`Your token ${setup.name} is shown this once; copy it now. It does not open this page, as it has `
      + `the scopes ${setup.scopes.join(", ")}, not ${pageScope}. The setup code it was made from no longer works.`,
      setup.token, () => askToken(`The token ${setup.name} does not have the scope ${pageScope}.`));
    return;
  }
  showOnce(`Your token ${setup.name} is shown this once; copy it now to sign in again later. `
    + "The setup code it was made from no longer works.", setup.token, load);
};

$("sign-out").addEventListener("click", () => {
  sessionStorage.removeItem(tokenName);
  clearTimeout(refreshTimer);
  $("user-row").classList.replace("flex", "hidden");
  location.assign("/");
});

// say shows a message, or an error, above the CA, and hides the other.
function say(message, failure = "") {
  $("message").textContent = message;
  $("message").classList.toggle("hidden", !message);
  $("error").textContent = failure;
  $("error").classList.toggle("hidden", !failure);
}

// failed shows the error of a request, unless it is the token the page asks for.
function failed(error) {
  if (error.message !== "no token") {
    say("", error.message);
  }
}

// confirmed asks the question in the confirmation dialog, with the button named action and the
// elements of extra below the question.
function confirmed(question, action, ...extra) {
  return new Promise((resolve) => {
    const dialog = $("confirm");
    $("confirm-message").textContent = question;
    $("confirm-extra").replaceChildren(...extra);
    $("confirm-action").textContent = action;
    dialog.addEventListener("close", () => resolve(dialog.returnValue === "confirm"), { once: true });
    dialog.returnValue = "";
    dialog.showModal();
  });
}
// Cancel closes the question without its action.
$("confirm-cancel").addEventListener("click", () => $("confirm").close("cancel"));

// The automatic refresh: whether it is on and its interval in seconds, kept by the browser for all
// the pages, the countdown to the next refresh, the refresh running, and the time of the last one.
const refreshKey = "simple-ca-refresh";
const refreshChoices = [30, 60, 120, 300, 600];
let refreshTimer = 0;
let refreshing = null;
let refreshed = 0;

// refreshSettings returns the settings of the automatic refresh; missing or unknown ones are on,
// every minute.
function refreshSettings() {
  try {
    const { auto, seconds } = JSON.parse(localStorage.getItem(refreshKey));
    if (typeof auto === "boolean" && refreshChoices.includes(seconds)) {
      return { auto, seconds };
    }
  } catch {
    // The defaults below.
  }
  return { auto: true, seconds: 60 };
}

// schedule starts the countdown to the next automatic refresh while it is on, the page is shown and
// signed in: the rest of the interval since the last refresh, or a whole interval with full.
function schedule(full = false) {
  clearTimeout(refreshTimer);
  const { auto, seconds } = refreshSettings();
  if (auto && !document.hidden && info) {
    refreshTimer = setTimeout(tick, Math.max(full ? seconds * 1000 : refreshed + seconds * 1000 - Date.now(), 0));
  }
}

// tick refreshes, unless a dialog or a chooser is open, or the login dialog asks for a token; then
// it waits another interval.
function tick() {
  if (document.querySelector("dialog[open], details[data-picker][open]")) {
    schedule(true);
    return;
  }
  refresh();
}

// refresh loads the CAs and the list again, one refresh at a time, keeping the focus and the caret
// of the search field.
function refresh() {
  if (!refreshing) {
    const field = document.activeElement;
    const caret = field?.type === "search" && field.closest("#ca-section") ? field.selectionStart : null;
    $("refresh").disabled = true;
    refreshing = load().finally(() => {
      refreshing = null;
      $("refresh").disabled = false;
      const search = $("ca-section").querySelector('input[type="search"]');
      if (caret !== null && search) {
        search.focus();
        search.setSelectionRange(caret, caret);
      }
    });
  }
  return refreshing;
}

$("refresh").addEventListener("click", refresh);
// Settings shows the settings of the automatic refresh; Save keeps them for all the pages, and the
// pages open in other tabs follow.
$("settings-open").addEventListener("click", () => {
  const { auto, seconds } = refreshSettings();
  $("refresh-auto").checked = auto;
  $("refresh-seconds").value = String(seconds);
  $("refresh-seconds").disabled = !auto;
  $("settings").returnValue = "";
  $("settings").showModal();
});
$("refresh-auto").addEventListener("change", () => {
  $("refresh-seconds").disabled = !$("refresh-auto").checked;
});
$("settings-cancel").addEventListener("click", () => $("settings").close("cancel"));
$("settings").addEventListener("close", () => {
  if ($("settings").returnValue === "save") {
    localStorage.setItem(refreshKey, JSON.stringify({ auto: $("refresh-auto").checked,
      seconds: Number($("refresh-seconds").value) }));
    schedule();
  }
});
window.addEventListener("storage", (event) => {
  if (event.key === refreshKey) {
    schedule();
  }
});
// A hidden page waits; shown again, it refreshes once the interval since the last refresh is over.
document.addEventListener("visibilitychange", () => schedule());

// load reads the CAs and shows the one in the address, or the first CA the token opens, and starts
// the countdown to the next automatic refresh; after a failure it waits a whole interval.
async function load() {
  try {
    info = await api("GET", "/api/cas");
  } catch (error) {
    failed(error);
    schedule(true);
    return;
  }
  $("title").textContent = info.title + ", managed by simple-ca";
  showUser(info.user, info.user_ca, info.user_token);
  $("user-row").classList.replace("hidden", "flex");
  if (!info.cas.some((ca) => ca.id === caID)) {
    caID = info.cas[0].id;
  }
  // The audit page shows the log of the server and has no CA chooser.
  if (pageScope !== "audit") {
    $("chooser-row").classList.replace("hidden", "flex");
  }
  await showCA();
  refreshed = Date.now();
  schedule();
}

// choose shows the CA id.
function choose(id) {
  caID = id;
  say("");
  showCA();
}

// currentCA puts the CA in the address, the chooser and the links to the other pages, applies its
// theme, and returns it.
function currentCA() {
  params.set("ca", caID);
  history.replaceState(null, "", base + "/?" + params);
  const query = new URLSearchParams({ ca: caID });
  for (const [id, path] of [["tokens-link", "/tokens/"], ["certs-link", "/certificates/"], ["audit-link", "/audit/"],
    ["secrets-link", "/secrets/"]]) {
    if ($(id)) {
      $(id).href = path + "?" + query;
    }
  }
  $("ca-picker").replaceChildren(picker({ name: "ca", id: "ca-chooser", labelledBy: "ca-label",
    choices: info.cas.map((ca) => [ca.id, caRole(ca) + ": " + subjectName(ca.subject)]), value: caID, onchange: choose }));
  const ca = info.cas.find((ca) => ca.id === caID);
  $("ca-theme").textContent = [[':root:not([data-theme="dark"])', ca.theme.light],
    [':root:root[data-theme="dark"]', ca.theme.dark]]
    .filter(([, colors]) => colors)
    .map(([selector, colors]) => `${selector} {${Object.entries(colors).map(([role, color]) => ` --${role}: ${color};`).join("")} }\n`)
    .join("");
  return ca;
}

// The parts the pages draw their CA with.
const button = (label, onclick, primary = false) => element("button", { type: "button", onclick, textContent: label,
  className: primary ? "rounded-lg bg-action px-4 py-2 text-sm font-semibold text-action-ink shadow-sm hover:bg-action-hover"
    : "rounded-lg border border-field-line px-2.5 py-1 text-xs font-medium hover:bg-subtle" });
const badge = (text) => element("span", { className: "rounded-full bg-bad px-2 py-0.5 text-xs font-medium text-bad-ink", textContent: text });
const cell = (content, extra = "") => element("td", { className: "py-1.5 pr-3 " + extra }, content);
// A subject comes as its attributes, each a type and a value: it is named by its CN, or else by
// the whole subject in its one-line form.
const oneLine = (attributes) => attributes.map(([type, value]) => `/${type}=${value}`).join("");
const subjectName = (attributes) => attributes.find(([type]) => type === "CN")?.[1] ?? oneLine(attributes);
const caRole = (ca) => ca.id ? "issuing CA " + ca.id : "root CA";
// Hex bytes are separated by colons.
const colonHex = (hex) => (hex.match(/../g) || []).join(":");
const heading = (ca) => {
  return element("div", { className: "flex flex-wrap items-baseline justify-between gap-2" },
    element("h2", { className: "text-lg font-semibold" }, ...named(subjectName(ca.subject), ca.subject)),
    element("span", { className: "rounded-full bg-subtle px-2.5 py-0.5 text-xs font-medium text-subtle-ink", textContent: caRole(ca) }));
};
const list = (text) => text.split(/[\s,]+/).filter(Boolean);

// searchable returns the table of items with a search field, filter pickers and a count; the
// search and the filters are kept in the address. headings is a list, or a function of the items
// shown returning one, which row gets with its item, without the hidden ones; label gives the text
// of a heading. With shownColumns, the columns shown at first, a picker chooses the columns shown,
// which are kept in the address as ?columns= while they differ from shownColumns.
function searchable({ items, text, row, headings, filters, noun, label = (h) => h, shownColumns = null }) {
  const hideable = shownColumns !== null;
  const words = () => (params.get("q") || "").toLowerCase().split(/\s+/).filter(Boolean);
  const chosen = (name) => (params.get(name) || "").split(",").filter(Boolean);
  const head = element("tr", {});
  const body = element("tbody", { className: "divide-y divide-line" });
  const count = element("p", { className: "text-sm text-muted" });
  const keep = (name, value) => {
    if (value) {
      params.set(name, value);
    } else {
      params.delete(name);
    }
    history.replaceState(null, "", base + "/?" + params);
  };
  const columnPicker = element("div", { className: "min-w-0" });
  const visible = () => params.has("columns") ? chosen("columns") : shownColumns;
  let offered = "";
  const draw = () => {
    const wanted = words();
    const shown = items.filter((item) => {
      const haystack = text(item).join(" ").toLowerCase();
      return wanted.every((word) => haystack.includes(word))
        && filters.every(({ name, match }) => chosen(name).length === 0 || match(item, chosen(name)));
    });
    const all = typeof headings === "function" ? headings(shown) : headings;
    const columns = hideable ? all.filter((h) => visible().includes(h)) : all;
    // The picker is made again only when the columns offered change.
    if (hideable && all.join("\n") !== offered) {
      offered = all.join("\n");
      columnPicker.replaceChildren(picker({ name: "columns", labelledBy: "filter-columns",
        choices: all.map((h) => [h, label(h)]), value: columns, multiple: true, fit: true,
        summary: (picked) => picked.length === all.length ? "All" : picked.length === 0 ? "None" : "Some",
        onchange: (picked) => {
          // The columns shown that are not offered now stay shown.
          const next = [...visible().filter((h) => !all.includes(h)), ...picked];
          if (next.length === shownColumns.length && next.every((h) => shownColumns.includes(h))) {
            params.delete("columns");
          } else {
            params.set("columns", next.join(","));
          }
          history.replaceState(null, "", base + "/?" + params);
          draw();
        } }));
    }
    head.replaceChildren(...columns.map((h) => element("th", { className: "py-1 pr-3 font-medium", textContent: label(h) })));
    body.replaceChildren(...shown.map((item) => row(item, columns)));
    count.textContent = shown.length === items.length ? `${items.length} ${noun}`
      : `${shown.length} of ${items.length} ${noun}` + (shown.length === 0 ? "; none matches the search and the filters" : "");
  };
  const search = element("input", { type: "search", value: params.get("q") || "", placeholder: "Search",
    autocorrect: "off", autocapitalize: "off", spellcheck: false, ariaLabel: "Search " + noun,
    className: "w-full rounded-lg border border-field-line bg-field px-3 py-2 text-sm sm:max-w-sm",
    oninput: () => {
      keep("q", search.value.trim());
      draw();
    } });
  const pickers = filters.map(({ name, label, choices, multiple = false }) => {
    const values = chosen(name).filter((v) => choices.some(([c]) => c === v && c !== "")).slice(0, multiple ? undefined : 1);
    keep(name, values.join(","));
    return element("div", { className: "flex min-w-0 max-w-full items-center gap-2" },
      element("span", { id: "filter-" + name, className: "shrink-0 text-sm font-medium", textContent: label }),
      element("div", { className: "min-w-0" }, picker({ name: "filter-" + name, labelledBy: "filter-" + name, choices, multiple,
        value: multiple ? values : values[0] || "", fit: true, onchange: (value) => {
          keep(name, multiple ? value.join(",") : value);
          draw();
        } })));
  });
  draw();
  return element("div", { className: "space-y-3" },
    element("div", { className: "flex flex-wrap items-center gap-3" }, search, ...pickers,
      hideable ? element("div", { className: "flex min-w-0 max-w-full items-center gap-2" },
        element("span", { id: "filter-columns", className: "shrink-0 text-sm font-medium", textContent: "Columns" }),
        columnPicker) : null),
    element("div", { className: "overflow-x-auto" }, element("table", { className: "w-full text-left text-sm" },
      element("thead", { className: "text-muted" }, head), body)),
    count);
}

// start loads the page once the script of the page has defined showCA, signing in with the token
// of an OIDC sign-in.
function start() {
  const taken = oidcTaken();
  if (taken) {
    sessionStorage.setItem(tokenName, taken.token);
  }
  if (taken && !taken.scopes.some((scope) => scope === pageScope || scope === "*")) {
    askToken(`Your token ${taken.name} does not have the scope ${pageScope}, which this page needs.`);
    return;
  }
  if (sessionStorage.getItem(tokenName)) {
    load();
  } else {
    location.assign("/");
  }
}
