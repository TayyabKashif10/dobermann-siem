// The live log: newest on top, one readable sentence per line, the original on demand.
import {$, ask, clean, count, hour, local, make, outcome, place, tell} from "./tools.js";

const TYPES = [["", "All kinds"], ["auth.*", "Logins"], ["access.denied", "Refused access"], ["account.*", "Accounts"], ["privilege.*", "Administrator rights"], ["process.*", "Commands"], ["file.*", "Files"], ["network.*", "Firewall"], ["vpn.*", "VPN"], ["web.*", "Web requests"],
  ["app.*", "Applications"], ["db.*", "Databases"], ["cache.*", "Cache"], ["mail.*", "Mail"], ["directory.*", "Directory"], ["dns.*", "Name lookups"], ["print.*", "Printing"], ["config.*", "Configuration"], ["device.*", "Network devices"], ["service.*", "Services"], ["task.*", "Scheduled tasks"], ["session.*", "Sessions"], ["log.*", "Log tampering"], ["unparsed", "Not understood"]];
const FIELDS = ["text", "place", "user", "type", "outcome", "category"], MOST = 600;
const CATEGORIES = {severe: ["Severe", "Evidence in a critical or high incident"], suspicious: ["Suspicious", "Evidence in a medium or low incident"], unusual: ["Unusual", "Something stood out, but not enough for an incident"], normal: ["Normal", "Nothing stood out"]};
let filters = {}, rows = new Map(), newest = 0, reach = 0, paused = false, held = [], round = 0, busy = false;

/** Mount the live log and initialize the filters from the URL. */
export function start(view, query) {
  filters = Object.fromEntries(FIELDS.map(f => [f, query.get(f) || ""]));
  paused = false;
  const {form, apply} = filterForm();
  const categories = [["", "All", "Every log line"], ...Object.entries(CATEGORIES).map(([key, labels]) => [key, ...labels])];
  const chips = categories.map(([key, label, about]) => make("button", {
    type: "button",
    class: `chip c-${key || "all"}`,
    title: about,
    "data-key": key,
    onclick: () => {
      form.elements.category.value = key;
      apply();
    },
  }, label, make("span", {})));

  // Mount the controls before applying their initial state and fetching results.
  view.className = "logs";
  view.replaceChildren(
    make("div", {class: "between"}, make("div", {id: "chips", role: "group", "aria-label": "Category"}, chips), form),
    make("p", {id: "state", class: "bad", role: "status"}),
    logPanel(),
  );
  press();
  filterTokens(form, apply);
  first();
}

/** Create the controls and keep filter changes in the URL. */
function filterForm() {
  let wait;
  /** Normalize the form filters and refresh the result set. */
  const apply = () => {
    clearTimeout(wait);
    const values = [...new FormData(form)].map(([field, value]) => [field, value.trim()]);
    const selected = values.filter(([, value]) => value);
    filters = Object.fromEntries(values);
    const params = new URLSearchParams(selected);
    history.replaceState(null, "", selected.length ? `#/logs?${params}` : "#/logs");
    filterTokens(form, apply);
    press();
    first();
  };
  const form = make("form", {
    class: "filters",
    role: "search",
    onsubmit: event => {
      event.preventDefault();
      apply();
    },
    oninput: event => {
      // Wait until typing pauses. Apply dropdown changes immediately.
      clearTimeout(wait);
      wait = setTimeout(apply, event.target.tagName === "SELECT" ? 0 : 350);
    },
  },
  make("span", {id: "tokens"}),
  make("input", {
    name: "text", type: "search", value: filters.text, placeholder: "Search log lines",
    "aria-label": "Search log lines", autocomplete: "off", spellcheck: "false",
  }),
  filterSelect("type", "Kind", TYPES),
  filterSelect("outcome", "Result", [["", "Any result"], ["refused", "Refused or failed"], ["worked", "Succeeded"]]),
  ["place", "user", "category"].map(name => make("input", {type: "hidden", name, value: filters[name]})),
  make("button", {id: "waiting", class: "main", type: "button", hidden: true, onclick: release}),
  make("button", {id: "pause", type: "button", "aria-pressed": "false", onclick: toggle}, "Pause"));
  return {form, apply};
}

/** Render a dropdown with the active filter selected. */
function filterSelect(name, label, options) {
  return make("select", {name, "aria-label": label}, options.map(([key, text]) =>
    make("option", {value: key, selected: key === filters[name]}, text)));
}

/** Display removable buttons for the account and place filters. */
function filterTokens(form, apply) {
  const tokens = ["place", "user"].filter(field => filters[field]).map(field => make("button", {
    class: "token",
    type: "button",
    title: "Remove this filter",
    onclick: () => {
      form.elements[field].value = "";
      apply();
    },
  }, `${filters[field]} ×`));
  $("tokens").replaceChildren(...tokens);
}

/** Build the scrollable results table and its pagination footer. */
function logPanel() {
  const titles = ["Time", "Machine", "What happened", "Account", "From", "Result", ""];
  const headings = titles.map(title => make("th", {scope: "col"}, title));
  return make("div", {
    id: "log",
    class: "panel",
    tabindex: 0,
    "aria-label": "Log lines",
    onscroll: () => {
      if (!paused && $("log").scrollTop < 8) release();
    },
  },
  make("table", {}, make("thead", {}, make("tr", {}, headings)), make("tbody", {id: "lines"})),
  make("p", {id: "end"}));
}

/** Update the category buttons' accessible selected state. */
function press() {
  for (const node of $("chips").children) {
    node.setAttribute("aria-pressed", String(node.dataset.key === filters.category));
  }
}

/** Encode active filters and optional paging parameters for the events API. */
const query = more => new URLSearchParams([...Object.entries({...filters, ...more})].filter(([, v]) => v !== "")).toString();
/** Load the first page for the current filters and discard stale responses. */
async function first() {
  const mine = ++round;
  try {
    const found = await ask(`/api/events?${query({})}`);
    // A newer search or a different page may have replaced these results.
    if (mine !== round || !$("lines")) return;
    rows = new Map();
    held = [];
    newest = found.newest;
    $("lines").replaceChildren();
    $("log").scrollTop = 0;
    add(found.events, false);
    older(found);
    link(found);
    state();
  } catch { if (mine === round) problem(); }
}
/** Refresh the filtered results or fetch events after the live cursor. */
export async function tick() {
  if (busy || !$("lines")) return;
  if (!newest && !rows.size) return first();
  const mine = round;
  busy = true;
  try {
    const shown = Math.min(newest, ...rows.keys());
    if (filters.category) {
      // Analysis can move an existing event into or out of the selected category.
      const found = await ask(`/api/events?${query({shown})}`);
      if (mine !== round || !$("lines")) return;
      if (!still()) settle(found);
      link(found);
      state();
      return;
    }

    // Follow the arrival cursor and buffer new rows while the reader scrolls.
    const found = await ask(`/api/events?${query({after: newest, shown})}`);
    if (mine !== round || !$("lines")) return;
    if (found.reset) return first();
    newest = found.newest;
    held = [...found.events, ...held].slice(0, MOST);
    if (!paused && $("log").scrollTop < 8) release();
    link(found);
    state();
  } catch {
    problem();
  } finally {
    busy = false;
  }
}
/** Check whether the reader has paused, scrolled back, or expanded a line. */
const still = () => paused || $("log").scrollTop >= 8 || Boolean($("lines").querySelector(".full"));
/** Reconcile visible rows with the latest results for a category filter. */
function settle(found) {
  const now = new Set(found.events.map(e => e.id));
  // Remove rows that fell out of the refreshed search window.
  for (const [id, node] of rows) {
    if (id >= found.searched_to && !now.has(id)) {
      node.remove();
      rows.delete(id);
    }
  }
  // Keep existing nodes where possible so a refresh preserves their focus.
  let next = $("lines").firstChild;
  for (const e of found.events) {
    if (rows.has(e.id)) { next = rows.get(e.id).nextSibling; continue; }
    const node = line(e);
    rows.set(e.id, node);
    $("lines").insertBefore(node, next);
  }
  newest = found.newest;
  if (!rows.size) $("end").replaceChildren(); else if (rows.size === found.events.length) older(found);
  trim();
}
/** Show buffered rows and return to the newest log entries. */
function release() {
  if (held.length) add(held, true);
  held = [];
  if (paused) toggle();
  $("log").scrollTop = 0;
  state();
}
/** Toggle live display while retaining events fetched in the background. */
function toggle() {
  paused = !paused;
  $("pause").textContent = paused ? "Resume" : "Pause";
  $("pause").setAttribute("aria-pressed", paused);
  if (!paused) release();
}
/** Show a temporary notice when requests fail. */
function problem() { const node = $("state"); if (node) node.textContent = "The SIEM is not answering. Trying again."; }
/** Update the pending count and the empty-state message. */
function state() {
  $("state").textContent = "";
  $("waiting").hidden = !held.length;
  $("waiting").textContent = `Show ${held.length === MOST ? `the latest ${MOST}` : count(held.length, "new line")}`;
  if (!rows.size && !held.length) $("end").replaceChildren(FIELDS.some(f => filters[f]) ? "No log lines match these filters yet." : "No log lines yet. They appear here as soon as the company is running.", ...$("end").querySelectorAll("button"));
}

/** Render previously unseen events above or below the current rows. */
function add(events, onTop) {
  const nodes = [];
  for (const event of events.filter(e => !rows.has(e.id))) {
    const node = line(event);
    rows.set(event.id, node);
    nodes.push(node);
  }
  if (onTop) {
    $("lines").prepend(...nodes);
    trim();
  } else {
    $("lines").append(...nodes);
  }
}
/** Limit the size of the live log and keep a path to older events. */
function trim() {
  if (rows.size <= MOST) return;
  // Remove the oldest summaries and any expanded detail rows attached to them.
  for (const id of [...rows.keys()].sort((a, b) => b - a).slice(MOST)) {
    const node = rows.get(id);
    if (node.nextSibling?.classList.contains("full")) node.nextSibling.remove();
    node.remove();
    rows.delete(id);
  }
  reach = Math.min(...rows.keys());
  older({more: true, searched_to: reach});
}
/** Offer to load the next page of older events when available. */
function older(found) {
  reach = found.searched_to;
  const button = make("button", {onclick: async () => {
    button.disabled = true;
    const mine = round;
    try {
      const next = await ask(`/api/events?${query({before: reach})}`);
      if (mine !== round) return;
      add(next.events, false); older(next); link(next); state();
    } catch { button.disabled = false; problem(); }
  }}, "Look further back");
  $("end").replaceChildren(...(found.more ? [button] : rows.size ? ["This is the start of the log."] : []));
}
/** Render a safe text summary for one log event. */
function line(e) {
  const from = e.src_host || e.src_ip;
  const button = make("button", {class: "plain", "aria-expanded": "false", "aria-label": `Details of the line at ${hour(e.timestamp)}`}, hour(e.timestamp));
  const node = make("tr", {class: "line", onclick: click => { if (!click.target.closest("a") && !String(getSelection())) unfold(e, node, button); }},
    make("td", {class: "t"}, button), make("td", {}, e.host), make("td", {class: "w"}, clean(tell(e))), make("td", {}, e.user), make("td", {}, from, ["internet", "vpn"].includes(e.src_zone) ? make("span", {class: "soft"}, ` ${place(e.src_zone)}`) : null), make("td", {class: "t"}, outcome(e)), make("td", {class: "flag"}));
  return node;
}
/** Toggle the detailed fields and raw text for a log row. */
function unfold(e, node, button) {
  const open = node.nextSibling?.classList?.contains("full");
  button.setAttribute("aria-expanded", String(!open));
  if (open) return node.nextSibling.remove();
  const known = [["Why it stood out", node.dataset.why], ["Time", local(e.timestamp)], ["Event", e.event_type], ["Log file", e.log_path], ["From", [e.src_host, e.src_ip, e.src_port && `port ${e.src_port}`].filter(Boolean).join(", ")], ["To", [e.dest_host, e.dest_ip, e.dest_port && `port ${e.dest_port}`, e.dest_service].filter(Boolean).join(", ")], ["VPN address", e.assigned_ip], ["Reason", e.reason]].filter(([, v]) => v != null && v !== "");
  node.after(make("tr", {class: "full"}, make("td", {colspan: 7}, make("dl", {}, known.map(([k, v]) => make("div", {}, make("dt", {}, k), make("dd", {}, v)))), make("pre", {}, e.raw))));
}
/** Refresh filter counts, analysis labels, and incident links. */
function link({links, marks, analysed, counts}) {
  for (const node of $("chips").children) node.lastChild.textContent = (node.dataset.key ? counts[node.dataset.key] : Object.values(counts).reduce((a, b) => a + b, 0)).toLocaleString();
  for (const [id, node] of rows) {
    const found = links[id], [kind, why] = marks[id] || [id <= analysed ? "normal" : "", ""], stamp = [kind, why, found].join();
    if (node.dataset.stamp === stamp) continue;
    node.dataset.stamp = stamp;
    node.dataset.why = why;
    node.className = kind ? `line c-${kind}` : "line";
    const cell = node.querySelector(".flag");
    cell.title = why || (kind ? CATEGORIES[kind][1] : "Not analysed yet");
    cell.replaceChildren(...(found ? [make("a", {class: "badge", href: `#/incidents/${found[0]}`}, `Incident ${found[0]}`)] : kind && kind !== "normal" ? [make("span", {class: "badge"}, CATEGORIES[kind][0])] : []));
  }
}
