// The live log: newest on top, one readable sentence per line, the original on demand.
import {$, NAMES, ask, count, hour, local, make, outcome, place, tell} from "./tools.js";

const TYPES = [["", "Everything"], ["auth.*", "Logins"], ["access.denied", "Refused access"], ["account.*", "Accounts"], ["privilege.*", "Administrator rights"], ["process.*", "Commands"], ["file.*", "Files"], ["network.*", "Firewall"], ["vpn.*", "VPN"], ["web.*", "Web requests"],
  ["app.*", "Applications"], ["db.*", "Databases"], ["cache.*", "Cache"], ["mail.*", "Mail"], ["directory.*", "Directory"], ["dns.*", "Name lookups"], ["print.*", "Printing"], ["config.*", "Configuration"], ["device.*", "Network devices"], ["service.*", "Services"], ["task.*", "Scheduled tasks"], ["session.*", "Sessions"], ["log.*", "Log tampering"], ["unparsed", "Not understood"]];
const FIELDS = ["text", "place", "user", "type", "outcome", "category"], MOST = 600;
const CATEGORIES = {severe: ["Severe", "Evidence in a critical or high incident"], suspicious: ["Suspicious", "Evidence in a medium or low incident"], unusual: ["Unusual", "Something stood out, but not enough for an incident"], normal: ["Normal", "Nothing stood out"]};
let filters = {}, rows = new Map(), newest = 0, reach = 0, paused = false, held = [], round = 0, busy = false;

export function start(view, query) {
  filters = Object.fromEntries(FIELDS.map(f => [f, query.get(f) || ""]));
  paused = false;
  const text = (name, label, size) => make("label", {}, label, make("input", {name, value: filters[name], size, autocomplete: "off", spellcheck: "false"}));
  const pick = (name, label, options) => make("label", {}, label, make("select", {name}, options.map(([k, v]) => make("option", {value: k, selected: k === filters[name]}, v))));
  let wait;
  const apply = () => {
    clearTimeout(wait);
    const found = [...new FormData(form)].map(([k, v]) => [k, v.trim()]).filter(([, v]) => v), next = "#/logs" + (found.length ? "?" + new URLSearchParams(found) : "");
    filters = {...Object.fromEntries(FIELDS.map(f => [f, ""])), ...Object.fromEntries(found)};
    history.replaceState(null, "", next);
    $("clear").hidden = !found.length;
    press();
    first();
  };
  const form = make("form", {class: "filters", role: "search", onsubmit: e => { e.preventDefault(); apply(); }, oninput: e => { clearTimeout(wait); wait = setTimeout(apply, e.target.tagName === "SELECT" ? 0 : 350); }},
    text("text", "Contains", 18), text("place", "Machine or address", 16), text("user", "Account", 12), pick("type", "Kind", TYPES), pick("outcome", "Result", [["", "Any"], ["refused", "Refused or failed"], ["worked", "Succeeded"]]),
    make("button", {id: "clear", type: "button", hidden: !FIELDS.some(f => filters[f]), onclick: () => { for (const f of FIELDS) form.elements[f].value = ""; apply(); }}, "Clear filters"));
  form.append(make("input", {type: "hidden", name: "category", value: filters.category}));
  const chip = (key, label, about) => make("button", {type: "button", class: `chip c-${key || "all"}`, title: about, "data-key": key, onclick: () => { form.elements.category.value = key; apply(); }}, make("b", {}, label), make("span", {}));
  view.className = "logs";
  view.replaceChildren(make("div", {id: "chips", role: "group", "aria-label": "Category"}, chip("", "All", "Every log line"), Object.entries(CATEGORIES).map(([k, [label, about]]) => chip(k, label, about))), form,
    make("div", {class: "between"}, make("p", {id: "state", class: "soft", role: "status"}), make("span", {}, make("button", {id: "waiting", class: "main", hidden: true, onclick: release}), " ", make("button", {id: "pause", "aria-pressed": "false", onclick: toggle}, "Pause"))),
    make("div", {id: "log", class: "panel", tabindex: 0, "aria-label": "Log lines", onscroll: () => { if (!paused && $("log").scrollTop < 8) release(); }},
      make("table", {}, make("thead", {}, make("tr", {}, ["Time", "Category", "Machine", "What happened", "Account", "From", "Result", "Incident"].map(h => make("th", {scope: "col"}, h)))), make("tbody", {id: "lines"})), make("p", {id: "end"})));
  press(); first();
}
function press() { for (const node of $("chips").children) node.setAttribute("aria-pressed", String(node.dataset.key === filters.category)); }

const query = more => new URLSearchParams([...Object.entries({...filters, ...more})].filter(([, v]) => v !== "")).toString();
async function first() {
  const mine = ++round;
  try {
    const found = await ask(`/api/events?${query({})}`);
    if (mine !== round || !$("lines")) return;
    rows = new Map(); held = []; newest = found.newest;
    $("lines").replaceChildren();
    $("log").scrollTop = 0;
    add(found.events, false); older(found); link(found); state();
  } catch { if (mine === round) problem(); }
}
export async function tick() {
  if (busy || !$("lines") || !newest && !rows.size) return $("lines") && !busy ? first() : undefined;
  const mine = round;
  busy = true;
  try {
    if (filters.category) {                                     // a line can change category long after it arrived
      const found = await ask(`/api/events?${query({shown: Math.min(newest, ...rows.keys())})}`);
      if (mine === round && $("lines")) { if (!still()) settle(found); link(found); state(); }
      return;
    }
    const found = await ask(`/api/events?${query({after: newest, shown: Math.min(newest, ...rows.keys())})}`);
    if (mine !== round || !$("lines")) return;
    if (found.reset) return first();
    newest = found.newest;
    held = [...found.events, ...held].slice(0, MOST);
    if (!paused && $("log").scrollTop < 8) release();
    link(found); state();
  } catch { problem(); } finally { busy = false; }
}
const still = () => paused || $("log").scrollTop >= 8 || Boolean($("lines").querySelector(".full"));
function settle(found) {
  const now = new Set(found.events.map(e => e.id));
  for (const [id, node] of rows) if (id >= found.searched_to && !now.has(id)) { node.remove(); rows.delete(id); }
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
function release() {
  if (held.length) add(held, true);
  held = [];
  if (paused) toggle();
  $("log").scrollTop = 0;
  state();
}
function toggle() {
  paused = !paused;
  $("pause").textContent = paused ? "Resume" : "Pause";
  $("pause").setAttribute("aria-pressed", paused);
  if (!paused) release();
}
function problem() { const node = $("state"); if (node) node.textContent = "The SIEM is not answering. Trying again."; }
function state() {
  $("state").textContent = paused ? "Paused. New lines are kept until you resume." : held.length || filters.category && still() ? `Holding still while you read. ${$("log").scrollTop < 8 ? "Close the open line" : "Scroll to the top"} to follow again.` : "● Live, newest first";
  $("waiting").hidden = !held.length;
  $("waiting").textContent = `Show ${held.length === MOST ? `the latest ${MOST}` : count(held.length, "new line")}`;
  if (!rows.size && !held.length) $("end").replaceChildren(FIELDS.some(f => filters[f]) ? "No log lines match these filters yet." : "No log lines yet. They appear here as soon as the company is running.", ...$("end").querySelectorAll("button"));
}

function add(events, onTop) {
  const nodes = events.filter(e => !rows.has(e.id)).map(e => { const node = line(e); rows.set(e.id, node); return node; });
  onTop ? $("lines").prepend(...nodes) : $("lines").append(...nodes);
  if (onTop) trim();
}
function trim() {                                               // forget the oldest, or the page grows all day
  if (rows.size <= MOST) return;
  for (const id of [...rows.keys()].sort((a, b) => b - a).slice(MOST)) { const node = rows.get(id); node.nextSibling?.classList.contains("full") && node.nextSibling.remove(); node.remove(); rows.delete(id); }
  reach = Math.min(...rows.keys());
  older({more: true, searched_to: reach});
}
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
function line(e) {
  const from = e.src_host || e.src_ip;
  const button = make("button", {class: "plain", "aria-expanded": "false", "aria-label": `Details of the line at ${hour(e.timestamp)}`}, hour(e.timestamp));
  const node = make("tr", {class: "line", onclick: click => { if (!click.target.closest("a") && !String(getSelection())) unfold(e, node, button); }},
    make("td", {class: "t"}, button), make("td", {class: "kind"}), make("td", {}, e.host), make("td", {class: "w"}, tell(e)), make("td", {}, e.user), make("td", {}, from, ["internet", "vpn"].includes(e.src_zone) ? make("span", {class: "soft"}, ` ${place(e.src_zone)}`) : null), make("td", {class: "t"}, outcome(e)), make("td", {class: "flag"}));
  return node;
}
function unfold(e, node, button) {
  const open = node.nextSibling?.classList?.contains("full");
  button.setAttribute("aria-expanded", String(!open));
  if (open) return node.nextSibling.remove();
  const known = [["Why it stood out", node.dataset.why], ["Happened", local(e.timestamp)], ["Collected", local(e.collected_at)], ["Kind", e.event_type], ["Log", `${e.log_path || ""} on ${e.host}`], ["From", [e.src_host, e.src_ip, e.src_port && `port ${e.src_port}`].filter(Boolean).join(", ")], ["To", [e.dest_host, e.dest_ip, e.dest_port && `port ${e.dest_port}`, e.dest_service].filter(Boolean).join(", ")], ["VPN address", e.assigned_ip], ["Reason", e.reason],
    ...Object.entries(e.details).map(([k, v]) => [k.replaceAll("_", " "), typeof v === "object" ? JSON.stringify(v) : v])].filter(([, v]) => v != null && v !== "");
  node.after(make("tr", {class: "full"}, make("td", {colspan: 8}, make("dl", {}, known.map(([k, v]) => make("div", {}, make("dt", {}, k), make("dd", {}, v)))), make("pre", {}, e.raw))));
}
function link({links, marks, analysed, counts}) {
  for (const node of $("chips").children) node.lastChild.textContent = (node.dataset.key ? counts[node.dataset.key] : Object.values(counts).reduce((a, b) => a + b, 0)).toLocaleString();
  for (const [id, node] of rows) {
    const found = links[id], [kind, why] = marks[id] || [id <= analysed ? "normal" : "", ""], stamp = [kind, why, found].join();
    if (node.dataset.stamp === stamp) continue;
    node.dataset.stamp = stamp;
    node.dataset.why = why;
    node.className = kind ? `line c-${kind}` : "line";
    const cell = node.querySelector(".kind");
    cell.title = why || (kind ? CATEGORIES[kind][1] : "Not analysed yet");
    cell.replaceChildren(make("span", {}, kind ? CATEGORIES[kind][0] : "Checking"));
    node.querySelector(".flag").replaceChildren(...(found ? [make("a", {href: `#/incidents/${found[0]}`, title: NAMES[found[1]]}, `#${found[0]} P${found[1]}`)] : []));
  }
}
