// The parts the pages of serve share, the index page, the signing form, the setup code page and
// the token, certificate and audit pages: element, which makes elements, picker, the dropdown
// chooser, withPopup, which shows a popup by an element, copying, the Copy button of a token or a
// code, named, the name of a subject with its attributes, time and address, which show a time and
// a prefix, tokenAttributes, the attributes of a token, and readable, the words of a name.

// element returns a new element with the properties given and the children appended.
function element(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  Object.assign(node, props);
  node.append(...children.filter((child) => child !== null));
  return node;
}

// picker returns a dropdown chooser, labelled by the element labelledBy, of the choices, each a
// value and its label, with value chosen; a hidden input named name holds the value chosen, and
// onchange is called with a value chosen anew. The chooser is a details element with id, when
// given; with fit, it is as wide as its longest choice. With multiple, value and the argument of
// onchange are lists, the input holds them comma-separated, the choice "" clears them, the choice
// only, when given, stands alone, and placeholder shows while none is chosen; summary, when given,
// returns the text of the chooser for the values chosen, in place of their labels.
function picker({ name, id = "", labelledBy, choices, value, onchange = () => {}, fit = false, multiple = false,
  only = null, placeholder = "", summary = null }) {
  const input = element("input", { type: "hidden", name });
  const current = element("span", { className: "col-start-1 row-start-1 truncate" });
  const shown = !fit ? current : element("span", { className: "grid min-w-0" }, current,
    ...choices.map(([, label]) => element("span", { className: "invisible col-start-1 row-start-1 truncate",
      ariaHidden: "true", textContent: label })));
  // The list is as wide as the chooser, or as its widest choice, within the window; the choices
  // keep room on the right for a scrollbar that takes width.
  const list = element("ul", { role: "listbox",
    className: "absolute left-0 z-10 mt-1 max-h-80 w-max min-w-full max-w-[calc(100vw-2rem)] overflow-y-auto rounded-lg border border-line bg-card py-1 text-sm shadow-lg" });
  const chooser = element("details", { id, className: "relative min-w-0" },
    element("summary", { className: "flex cursor-pointer list-none items-center justify-between gap-3 rounded-lg border border-field-line bg-field px-3 py-2 text-sm hover:border-action [&::-webkit-details-marker]:hidden" },
      shown, element("span", { className: "shrink-0 text-muted", ariaHidden: "true",
        innerHTML: '<svg viewBox="0 0 16 16" width="16" height="16"><path d="M4 6l4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.5"/></svg>' })),
    list);
  chooser.dataset.picker = "";
  chooser.querySelector("summary").setAttribute("aria-labelledby", labelledBy);
  list.setAttribute("aria-labelledby", labelledBy);
  if (multiple) {
    list.setAttribute("aria-multiselectable", "true");
  }
  const labelOf = (v) => (choices.find(([c]) => c === v) || ["", ""])[1];
  const show = (chosen) => {
    const picked = (v) => !multiple ? v === chosen : v === "" ? chosen.length === 0 : chosen.includes(v);
    input.value = multiple ? chosen.join(",") : chosen;
    current.textContent = summary ? summary(chosen) : !multiple ? labelOf(chosen)
      : chosen.length === 0 ? labelOf("") || placeholder : chosen.map(labelOf).join(", ");
    current.title = current.textContent;
    list.replaceChildren(...choices.map(([v, label], i) => element("li", { role: "option", ariaSelected: String(picked(v)) },
      element("button", { type: "button", className: "flex w-full items-center gap-2 py-2 pr-7 pl-3 text-left hover:bg-subtle" +
        (picked(v) ? " font-semibold" : ""), onclick: (event) => {
        if (multiple) {
          // A choice toggles with the list kept open.
          event.stopPropagation();
          let next = v === "" ? [] : choices.map(([c]) => c).filter((c) => c !== "" && (c === v) !== chosen.includes(c));
          if (only !== null && next.includes(only)) {
            next = v === only ? [only] : next.filter((c) => c !== only);
          }
          show(next);
          list.querySelectorAll("button")[i].focus();
          onchange(next);
          return;
        }
        chooser.open = false;
        chooser.querySelector("summary").focus();
        if (v !== input.value) {
          show(v);
          onchange(v);
        }
      } },
        element("span", { className: "w-3.5 shrink-0 text-link", textContent: picked(v) ? "\u2713" : "" }),
        element("span", { className: "truncate", textContent: label })))));
  };
  show(value);
  // In a dialog or an element that clips its overflow, the list is placed in the window, below the
  // chooser, or above it where the room above is larger, and as tall as the room it has; a scroll
  // outside the list or a resize of the window closes it.
  const clipped = () => {
    for (let node = chooser.parentElement; node && node !== document.body; node = node.parentElement) {
      const style = getComputedStyle(node);
      if (node.tagName === "DIALOG" || style.overflowX !== "visible" || style.overflowY !== "visible") {
        return true;
      }
    }
    return false;
  };
  const close = (event) => {
    if (event.type === "resize" || !list.contains(event.target)) {
      chooser.open = false;
    }
  };
  chooser.addEventListener("toggle", () => {
    if (!chooser.open) {
      removeEventListener("scroll", close, true);
      removeEventListener("resize", close);
      return;
    }
    if (!clipped()) {
      return;
    }
    addEventListener("scroll", close, true);
    addEventListener("resize", close);
    const box = chooser.querySelector("summary").getBoundingClientRect();
    const below = innerHeight - box.bottom - 12;
    const above = box.top - 12;
    const up = below < Math.min(list.scrollHeight, 320) && above > below;
    Object.assign(list.style, { position: "fixed", left: `${box.left}px`, minWidth: `${box.width}px`, marginTop: "0",
      top: up ? "" : `${box.bottom + 4}px`, bottom: up ? `${innerHeight - box.top + 4}px` : "",
      maxHeight: `${Math.min(320, up ? above : below)}px` });
  });
  return element("div", { className: "min-w-0" }, input, chooser);
}

// withPopup shows popup, a fixed element, below target while the pointer is over target or target
// has the focus, and returns target.
function withPopup(target, popup) {
  const show = () => {
    const box = target.getBoundingClientRect();
    popup.style.left = `${box.left}px`;
    popup.style.top = `${box.bottom + 4}px`;
    popup.classList.remove("hidden");
  };
  const hide = () => popup.classList.add("hidden");
  target.addEventListener("mouseenter", show);
  target.addEventListener("mouseleave", hide);
  target.addEventListener("focus", show);
  target.addEventListener("blur", hide);
  return target;
}

// copying makes button copy the value of field, a token or a setup code shown once, to the
// clipboard, through the selection where the page is not a secure context, and say so for a
// moment; the field selects its value when it gets the focus.
function copying(button, field) {
  field.addEventListener("focus", () => field.select());
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(field.value);
    } catch {
      field.select();
      document.execCommand("copy");
    }
    button.textContent = "Copied";
    setTimeout(() => { button.textContent = "Copy"; }, 2000);
  });
}

// named returns the name of a subject, with the popup of its attributes, each a type and a value,
// and the popup, to be placed together.
function named(name, attributes) {
  const popup = element("div", { role: "tooltip",
    className: "fixed z-20 hidden rounded-lg border border-line bg-card px-3 py-2 text-xs font-normal shadow-lg" },
    element("dl", { className: "grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5" },
      ...attributes.flatMap(([type, value]) => [
        element("dt", { className: "text-muted", textContent: type }), element("dd", { textContent: value })])));
  return [withPopup(element("span", { tabIndex: 0, textContent: name,
    className: "cursor-help underline decoration-muted decoration-dotted underline-offset-4" }), popup), popup];
}


// time shows a time of the API in UTC, and address a prefix of a single address as that address.
const time = (value) => new Date(value).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
const address = (prefix) => prefix.replace(prefix.includes(":") ? /\/128$/ : /\/32$/, "");

// tokenAttributes returns the attributes of the token u, as the API answers with it, each a label
// and a value, as token describe shows them; with limits, also what it allows and where it is used
// from, which only the tokens of the CA hold, and not its JWT.
function tokenAttributes(u, limits) {
  const joined = (values, none) => (values || []).join(", ") || none;
  const status = u.revoked ? "revoked at " + time(u.expires)
    : u.pending && u.expired ? "setup code expired at " + time(u.expires)
    : u.pending ? "waits for its setup code, until " + time(u.expires)
    : u.expired ? "expired at " + time(u.expires) : "valid until " + time(u.expires);
  const attributes = [["Name", u.name], ["Status", status], ["Issued", time(u.issued)], ["Scopes", joined(u.scopes, "-")]];
  if (u.oidc) {
    attributes.push(["OIDC user", u.oidc.user], ["OIDC issuer", u.oidc.issuer],
      ...[["OIDC profile", u.oidc.profile], ["OIDC email", u.oidc.email], ["OIDC name", u.oidc.name]].filter(([, v]) => v));
  }
  if (!limits) {
    return attributes;
  }
  const signs = u.scopes.some((scope) => scope === "sign" || scope === "*");
  if (signs) {
    attributes.push(["Cert types", joined(u.types, "-")], ["Domains", joined(u.domains, "-")],
      ["IP addresses", joined((u.ips || []).map(address), "-")]);
  }
  if (u.federate) {
    attributes.push(["Federates", u.federate.type], ["Audience", u.federate.audience || "that of the token type"],
      ...Object.entries(u.federate.claims || {}).sort().map(([name, value]) => ["Claim " + name, value]));
  }
  attributes.push(["Used from", joined((u.clients || []).map(address), "any client")]);
  if (u.pending) {
    attributes.push(["Code usable from", joined((u.setup_clients || []).map(address), "any client")],
      ["Valid after the exchange", u.valid]);
  }
  if (signs || u.scopes.includes("sign-ca")) {
    attributes.push(["Certificates", u.certs.length + (u.certs.length ? ": " + u.certs.join(", ") : "")]);
  }
  return attributes;
}

// readableAcronyms are the words readable writes in capitals.
const readableAcronyms = { ca: "CA", crl: "CRL", ip: "IP", oidc: "OIDC", otc: "OTC" };

// readable returns the words of a snake_case or kebab-case name, each capitalized, an acronym in
// capitals: Setup Code for setup_code, OIDC User for oidc_user.
function readable(name) {
  return name.split(/[_-]+/).filter(Boolean)
    .map((w) => readableAcronyms[w.toLowerCase()] || w.charAt(0).toUpperCase() + w.slice(1)).join(" ");
}

// A button with data-cancel goes to the page of serve its page was opened from, kept for the tab
// across the page's own answers and the OIDC sign-in, or else to the index page.
{
  const fromKey = "simple-ca-from:" + location.pathname;
  try {
    const from = new URL(document.referrer);
    if (from.origin === location.origin && from.pathname !== location.pathname && from.pathname !== "/oidc-callback") {
      sessionStorage.setItem(fromKey, from.pathname + from.search);
    }
  } catch {}
  for (const cancel of document.querySelectorAll("[data-cancel]")) {
    cancel.addEventListener("click", () => location.assign(sessionStorage.getItem(fromKey) || "/"));
  }
  // Escape presses the shown one marked data-escape, unless a dialog or a chooser is open.
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || document.querySelector("dialog[open], details[data-picker][open]")) {
      return;
    }
    const cancel = [...document.querySelectorAll("[data-cancel][data-escape]")].find((b) => b.offsetParent !== null);
    if (cancel) {
      event.preventDefault();
      cancel.click();
    }
  });
}

// A popup placed by the page's position is hidden once the page scrolls.
addEventListener("scroll", () => {
  for (const popup of document.querySelectorAll('[role="tooltip"]')) {
    popup.classList.add("hidden");
  }
});

// The list of a chooser of a dialog, placed in the window, closes once the dialog scrolls.
addEventListener("scroll", (event) => {
  for (const chooser of document.querySelectorAll("dialog details[data-picker][open]")) {
    if (!chooser.contains(event.target)) {
      chooser.open = false;
    }
  }
}, true);

// An open chooser closes on a click outside it, and on Escape, which leaves its dialog open.
document.addEventListener("click", (event) => {
  for (const chooser of document.querySelectorAll("details[data-picker][open]")) {
    if (!chooser.contains(event.target)) {
      chooser.open = false;
    }
  }
});
document.addEventListener("keydown", (event) => {
  const chooser = document.querySelector("details[data-picker][open]");
  if (event.key === "Escape" && chooser) {
    event.preventDefault();
    chooser.open = false;
    chooser.querySelector("summary").focus();
  }
});
