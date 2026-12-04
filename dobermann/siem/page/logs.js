// The live log: newest on top, one readable sentence per line, the original on demand.
import {$, NAMES, ask, count, hour, local, make, outcome, place, tell} from "./tools.js";

const TYPES = [["", "Everything"], ["auth.*", "Logins"], ["access.denied", "Refused access"], ["account.*", "Accounts"], ["privilege.*", "Administrator rights"], ["process.*", "Commands"], ["file.*", "Files"], ["network.*", "Firewall"], ["vpn.*", "VPN"], ["web.*", "Web requests"],
  ["app.*", "Applications"], ["db.*", "Databases"], ["cache.*", "Cache"], ["mail.*", "Mail"], ["directory.*", "Directory"], ["dns.*", "Name lookups"], ["print.*", "Printing"], ["config.*", "Configuration"], ["device.*", "Network devices"], ["service.*", "Services"], ["task.*", "Scheduled tasks"], ["session.*", "Sessions"], ["log.*", "Log tampering"], ["unparsed", "Not understood"]];
const FIELDS = ["text", "place", "user", "type", "outcome"], MOST = 600;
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
    first();
  };
  const form = make("form", {class: "filters", role: "search", onsubmit: e => { e.preventDefault(); apply(); }, oninput: e => { clearTimeout(wait); wait = setTimeout(apply, e.target.tagName === "SELECT" ? 0 : 350); }},
    text("text", "Contains", 18), text("place", "Machine or address", 16), text("user", "Account", 12), pick("type", "Kind", TYPES), pick("outcome", "Result", [["", "Any"], ["refused", "Refused or failed"], ["worked", "Succeeded"]]),
    make("button", {id: "clear", type: "button", hidden: !FIELDS.some(f => filters[f]), onclick: () => { for (const f of FIELDS) form.elements[f].value = ""; apply(); }}, "Clear filters"));
  view.className = "logs";
  view.replaceChildren(form,
    make("div", {class: "between"}, make("p", {id: "state", class: "soft", role: "status"}), make("span", {}, make("button", {id: "waiting", class: "main", hidden: true, onclick: release}), " ", make("button", {id: "pause", "aria-pressed": "false", onclick: toggle}, "Pause"))),
    make("div", {id: "log", class: "panel", tabindex: 0, "aria-label": "Log lines", onscroll: () => { if (!paused && $("log").scrollTop < 8) release(); }},
      make("table", {}, make("thead", {}, make("tr", {}, ["Time", "Machine", "What happened", "Account", "From", "Result", "Incident"].map(h => make("th", {scope: "col"}, h)))), make("tbody", {id: "lines"})), make("p", {id: "end"})));
  first();
}

const query = more => new URLSearchParams([...Object.entries({...filters, ...more})].filter(([, v]) => v !== "")).toString();
async function first() {
  const mine = ++round;
  try {
    const found = await ask(`/api/events?${query({})}`);
    if (mine !== round || !$("lines")) return;
    rows = new Map(); held = []; newest = found.newest;
    $("lines").replaceChildren();
    $("log").scrollTop = 0;
    add(found.events, false); older(found); link(found.links); state();
  } catch { if (mine === round) problem(); }
}
export async function tick() {
  if (busy || !$("lines") || !newest && !rows.size) return $("lines") && !busy ? first() : undefined;
  const mine = round;
  busy = true;
  try {
    const found = await ask(`/api/events?${query({after: newest, shown: Math.min(newest, ...rows.keys())})}`);
    if (mine !== round || !$("lines")) return;
    if (found.reset) return first();
    newest = found.newest;
    held = [...found.events, ...held].slice(0, MOST);
    if (!paused && $("log").scrollTop < 8) release();
    link(found.links); state();
  } catch { problem(); } finally { busy = false; }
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
  $("state").textContent = paused ? "Paused. New lines are kept until you resume." : held.length ? "Holding still while you read. Scroll to the top to follow again." : "● Live, newest first";
  $("waiting").hidden = !held.length;
  $("waiting").textContent = `Show ${held.length === MOST ? `the latest ${MOST}` : count(held.length, "new line")}`;
  if (!rows.size && !held.length) $("end").replaceChildren(FIELDS.some(f => filters[f]) ? "No log lines match these filters yet." : "No log lines yet. They appear here as soon as the company is running.", ...$("end").querySelectorAll("button"));
}

function add(events, onTop) {
  const nodes = events.filter(e => !rows.has(e.id)).map(e => { const node = line(e); rows.set(e.id, node); return node; });
  onTop ? $("lines").prepend(...nodes) : $("lines").append(...nodes);
  if (onTop && rows.size > MOST) {                              // forget the oldest, or the page grows all day
    for (const id of [...rows.keys()].sort((a, b) => b - a).slice(MOST)) { const node = rows.get(id); node.nextSibling?.classList.contains("full") && node.nextSibling.remove(); node.remove(); rows.delete(id); }
    reach = Math.min(...rows.keys());
    older({more: true, searched_to: reach});
  }
}
function older(found) {
  reach = found.searched_to;
  const button = make("button", {onclick: async () => {
    button.disabled = true;
    const mine = round;
    try {
      const next = await ask(`/api/events?${query({before: reach})}`);
      if (mine !== round) return;
      add(next.events, false); older(next); link(next.links); state();
    } catch { button.disabled = false; problem(); }
  }}, "Look further back");
  $("end").replaceChildren(...(found.more ? [button] : rows.size ? ["This is the start of the log."] : []));
}
function line(e) {
  const from = e.src_host || e.src_ip;
  const button = make("button", {class: "plain", "aria-expanded": "false", "aria-label": `Details of the line at ${hour(e.timestamp)}`}, hour(e.timestamp));
  const node = make("tr", {class: "line", onclick: click => { if (!click.target.closest("a") && !String(getSelection())) unfold(e, node, button); }},
    make("td", {class: "t"}, button), make("td", {}, e.host), make("td", {class: "w"}, tell(e)), make("td", {}, e.user), make("td", {}, from, ["internet", "vpn"].includes(e.src_zone) ? make("span", {class: "soft"}, ` ${place(e.src_zone)}`) : null), make("td", {class: "t"}, outcome(e)), make("td", {class: "flag"}));
  return node;
}
function unfold(e, node, button) {
  const open = node.nextSibling?.classList?.contains("full");
  button.setAttribute("aria-expanded", String(!open));
  if (open) return node.nextSibling.remove();
  const known = [["Happened", local(e.timestamp)], ["Collected", local(e.collected_at)], ["Kind", e.event_type], ["Log", `${e.log_path || ""} on ${e.host}`], ["From", [e.src_host, e.src_ip, e.src_port && `port ${e.src_port}`].filter(Boolean).join(", ")], ["To", [e.dest_host, e.dest_ip, e.dest_port && `port ${e.dest_port}`, e.dest_service].filter(Boolean).join(", ")], ["VPN address", e.assigned_ip], ["Reason", e.reason],
    ...Object.entries(e.details).map(([k, v]) => [k.replaceAll("_", " "), typeof v === "object" ? JSON.stringify(v) : v])].filter(([, v]) => v != null && v !== "");
  node.after(make("tr", {class: "full"}, make("td", {colspan: 7}, make("dl", {}, known.map(([k, v]) => make("div", {}, make("dt", {}, k), make("dd", {}, v)))), make("pre", {}, e.raw))));
}
function link(links) {
  for (const [id, node] of rows) {
    const found = links[id], cell = node.querySelector(".flag"), stamp = found ? found.join() : "";
    if (cell.dataset.stamp === stamp || !found && !cell.dataset.stamp) continue;
    cell.dataset.stamp = stamp;
    node.className = found ? `line marked p${found[1]}` : "line";
    cell.replaceChildren(...(found ? [make("a", {href: `#/incidents/${found[0]}`, title: NAMES[found[1]]}, `#${found[0]} P${found[1]}`)] : []));
  }
}
