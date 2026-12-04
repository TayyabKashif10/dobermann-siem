import {$, NAMES, STATES, ask, badge, capital, count, draw, explain, hideTip, hour, isActive, keep, lasted, local, logsOf, make, outcome, place, plain, table} from "./tools.js";

const MOVES = [["investigating", "Start investigating"], ["resolved", "Resolve"], ["false-positive", "False positive"], ["open", "Reopen"]];
const HAPPENED = {opened: "Incident opened", raised: "Severity raised", joined: "Joined with another incident", evidence: "New evidence", "cut-off": "Cut off", restored: "Access restored"};
const filters = {status: "active", severity: ""};
let chosen = null, latest = null, stamp = "", draft = null, unfolded = new Set();

export function start(view, id, query) {
  if (query.get("severity")) Object.assign(filters, {severity: query.get("severity"), status: "active"});
  const pick = (name, label, options) => make("label", {}, label + " ", make("select", {onchange: e => { filters[name] = e.target.value; if (latest) show(latest); }}, options.map(([k, v]) => make("option", {value: k, selected: filters[name] === k}, v))));
  if (id !== chosen) { unfolded = new Set(); draft = null; }
  chosen = id; stamp = "";
  view.className = id ? "incidents chosen" : "incidents";
  view.replaceChildren(
    make("section", {"aria-label": "Incidents", class: "side"},
      make("div", {class: "filters"}, pick("status", "Show", [["active", "Open"], ["closed", "Closed"], ["all", "All"]]), pick("severity", "Severity", [["", "Any"], ...Object.entries(NAMES)])),
      make("div", {id: "list"})),
    id ? make("article", {id: "detail", class: "panel"}, make("p", {class: "soft"}, "Loading")) : "");
}

export function show(data) {
  latest = data;
  const rows = data.incidents.filter(i => (filters.status === "all" || (filters.status === "active") === isActive(i)) && (!filters.severity || i.priority === Number(filters.severity)));
  keep($("list"), [rows, chosen], () => !rows.length ? make("p", {class: "soft"}, filters.status === "active" && !filters.severity ? "Nothing needs attention." : "No incidents match these filters.") :
    rows.map(i => make("a", {class: "card" + (isActive(i) ? "" : " closed"), href: `#/incidents/${i.id}`, "aria-current": i.id === chosen ? "true" : null},
      make("span", {class: "top"}, badge(i.priority), make("span", {class: "soft"}, `#${i.id} ${STATES[i.status]}`)), make("b", {}, i.title), make("small", {}, i.who, i.cut_off.length ? make("span", {class: "cut-tag"}, "Cut off") : null),
      make("small", {}, i.hosts.length ? `Affects ${i.hosts.slice(0, 3).join(", ")}${i.hosts.length > 3 ? ` and ${i.hosts.length - 3} more` : ""}` : ""), make("small", {}, local(i.last_seen)))));
  if (chosen) load();
}

async function load() {
  const id = chosen;
  try {
    const i = await ask(`/api/incidents/${id}`), fresh = JSON.stringify([id, i.updated_at, i.evidence.length, i.affected, i.responses]);
    if (id !== chosen || !$("detail") || fresh === stamp) return;
    stamp = fresh;
    const typing = document.activeElement?.id === "note";
    hideTip();
    $("detail").replaceChildren(...detail(i));
    if (typing) { const note = $("note"); note.focus(); note.setSelectionRange(note.value.length, note.value.length); }
  } catch (problem) {
    if (problem.status === 404 && id === chosen) $("detail")?.replaceChildren(make("p", {}, `There is no incident ${id}.`));
  }
}

export function summary(i) {
  const done = i.story.filter(s => s.success).length, no = i.story.length - done, hosts = i.affected.hosts.map(h => h.name);
  const where = !hosts.length ? "" : ` on ${hosts.slice(0, 3).join(", ")}${hosts.length > 3 ? ` and ${count(hosts.length - 3, "other machine")}` : ""}`;
  const result = !no ? (done === 1 ? "It succeeded." : "All of them succeeded.") : !done ? (no === 1 ? "It was refused." : "All of them were refused.") : `${done} succeeded and ${no} ${no === 1 ? "was" : "were"} refused.`;
  return `${i.who} is behind ${count(i.story.length, "finding")}${where}, ${lasted(i.first_seen, i.last_seen)}, starting ${local(i.first_seen)}. ${result}`;
}

function detail(i) {
  const lines = new Map(i.evidence.map(e => [e.id, e]));
  return [
    make("a", {class: "back", href: "#/incidents"}, "← All incidents"),
    make("div", {class: "top"}, badge(i.priority), make("span", {class: "state"}, STATES[i.status]), make("span", {class: "soft"}, `Incident ${i.id}`), make("a", {class: "button", href: `#/incidents/${i.id}/report`}, "Open report")),
    make("h2", {}, i.title), make("p", {class: "summary"}, summary(i)),
    i.merged_into ? make("p", {class: "notice"}, "This became part of ", make("a", {href: `#/incidents/${i.merged_into}`}, `incident ${i.merged_into}`), ".") : null,
    cutOff(i),
    decide(i),
    part("Affected", affected(i.affected, true)),
    make("div", {class: "pair"}, part("What to do first", make("ol", {}, i.advice.map(a => make("li", {}, a)))), part(`Why it is ${NAMES[i.priority]}`, make("ul", {}, i.why.map(w => make("li", {}, w))))),
    part("How it unfolded", new Date(i.last_seen) - new Date(i.first_seen) < 2000 ? null : [make("p", {class: "soft"}, "Filled dots succeeded, hollow ones were refused. A bigger dot is stronger evidence."), make("div", {class: "scroll"}, timeline(i.story))],
      make("p", {class: "soft"}, "Many logs only record the second, so findings with the same time may have happened in another order."), steps(i, lines)),
    part("What weighs most", make("p", {class: "soft"}, "How suspicious each finding is by itself, from 0 to 1."), weights(i.reasons)),
    part("History", history(i.history)),
  ].filter(Boolean);
}
const part = (title, ...inside) => make("section", {class: "part"}, make("h3", {}, title), ...inside);

const KINDS = {account: "account disabled, sessions ended", machine: "workstation blocked", address: "internet address blocked"};
function cutOff(i) {
  const held = i.responses.filter(r => ["wanted", "cut", "restoring"].includes(r.state)), problem = make("span", {class: "bad", role: "alert"});
  if (!held.length) return i.responses.some(r => r.state === "restored") ? make("p", {class: "notice"}, "Everyone who was cut off has access again.") : null;
  const waiting = held.some(r => r.state === "wanted"), back = held.some(r => r.state === "restoring");
  const send = async () => {
    try { await ask(`/api/incidents/${i.id}/restore`, {}); stamp = ""; dispatchEvent(new Event("refresh")); }
    catch { problem.textContent = "That did not work. Check that the SIEM is running and try again."; }
  };
  return make("div", {class: "cut"}, make("div", {}, make("b", {}, back ? "Restoring access" : waiting ? "Cutting off" : "Cut off by the SIEM"),
    make("ul", {}, held.map(r => { const [kind, name] = r.target.split(/:(.*)/); return make("li", {}, make("strong", {}, name), ` ${KINDS[kind]}`, r.done_at && r.state === "cut" ? ` at ${hour(r.done_at)}` : ""); }))),
    make("button", {disabled: back, onclick: send}, "Restore access"), problem);
}

function decide(i) {
  const note = make("input", {id: "note", placeholder: "Note for the history (optional)", "aria-label": "Note", maxlength: 500, oninput: () => { draft = note.value; }}), problem = make("p", {class: "bad", role: "alert"});
  note.value = draft ?? "";
  const send = async status => {
    if (status === "false-positive" && !confirm("Close as a false positive?\n\nThe SIEM will learn that this behaviour is normal and may not report it again. Reopening the incident does not undo that.")) return;
    try {
      await ask(`/api/incidents/${i.id}`, {status, note: note.value.trim()});
      draft = null; stamp = "";
      dispatchEvent(new Event("refresh"));
    } catch { problem.textContent = "That was not saved. Check that the SIEM is running and try again."; }
  };
  const fits = isActive(i) ? s => s !== "open" : s => s === "open";
  return make("div", {class: "decide"}, make("div", {class: "actions"}, note, make("button", {onclick: () => note.value.trim() && send(i.status)}, "Add note"),
    MOVES.filter(([s]) => s !== i.status && fits(s)).map(([s, label]) => make("button", {class: s === "investigating" || s === "open" ? "main" : null, onclick: () => send(s)}, label))), i.note ? make("p", {class: "soft"}, `Latest note: ${i.note}`) : null, problem);
}

export function affected(all, links) {
  const name = (text, query) => links ? make("a", {href: logsOf(query), title: `Logs of ${text}`}, text) : make("b", {}, text);
  const kind = a => [capital(a.kind || ""), a.dept].filter(Boolean).join(", ");
  return [
    all.hosts.length ? table(["Machine", "Importance", "Result", "What happened there"], all.hosts.map(h => make("tr", {},
      make("td", {}, name(h.name, {place: h.name}), make("small", {}, [h.role, place(h.zone)].filter(Boolean).join(", "))), make("td", {}, h.importance && capital(h.importance)),
      make("td", {}, h.succeeded ? make("span", {class: "hit-yes"}, `● ${h.succeeded} of ${h.steps} succeeded`) : make("span", {class: "soft"}, "○ refused")), make("td", {class: "w"}, h.what))), "Affected machines") : null,
    all.accounts.length ? table(["Account", "Kind", "Own workstation"], all.accounts.map(a => make("tr", {}, make("td", {}, name(a.name, {user: a.name})), make("td", {}, kind(a)), make("td", {}, a.desk || ""))), "Accounts involved") : null,
    all.origins.length ? table(["Came from", "Where", "What it is"], all.origins.map(o => make("tr", {}, make("td", {}, name(o.name, {place: o.name})), make("td", {}, place(o.zone)), make("td", {}, o.role || (o.zone === "internet" ? "Outside address" : "")))), "Where it came from") : null];
}

function steps(i, lines) {
  return make("ol", {class: "steps"}, i.story.map(s => {
    const key = `${s.kind} ${s.time} ${s.title}`, found = s.events.map(e => lines.get(e)).filter(Boolean);
    const more = make("details", {ontoggle: () => more.open ? unfolded.add(key) : unfolded.delete(key)}, make("summary", {}, count(found.length, "log line")),
      make("div", {class: "scroll"}, make("table", {class: "raw"}, make("tbody", {}, found.map(e => make("tr", {}, make("td", {class: "t"}, hour(e.timestamp)), make("td", {}, e.host), make("td", {class: "w"}, e.raw)))))));
    more.open = unfolded.has(key);
    return make("li", {class: s.success ? null : "no"}, make("time", {datetime: s.time}, hour(s.time)), make("div", {}, make("b", {}, s.title),
      make("small", {}, [s.success ? "Succeeded" : "Refused", `stage: ${plain(s.tactic)}`, s.technique && `ATT&CK ${s.technique}`, s.host && `on ${s.host}`, `by ${s.who}`, s.count > 1 && `seen ${s.count} times until ${hour(s.until)}`].filter(Boolean).join(", ")),
      found.length ? more : make("small", {}, "The log lines are no longer stored.")));
  }));
}
export function weights(reasons) {
  return reasons.map(r => {
    const bar = make("i"); bar.style.width = `${100 * r.weight}%`;
    return make("div", {class: "bar"}, make("span", {}, r.title), make("span", {class: "track"}, bar), make("em", {}, r.weight.toFixed(2)));
  });
}
export function history(all) {
  return make("ol", {class: "history"}, all.map(h => make("li", {}, make("time", {datetime: h.at}, local(h.at)), make("div", {},
    make("b", {}, h.by === "siem" ? HAPPENED[h.what] || h.what : `Analyst: ${STATES[h.what]}`), h.priority ? ` ${NAMES[h.priority]}` : null, h.text ? make("small", {}, h.text) : null))));
}

// One lane per attack stage, time to the right, a dot per finding.
function timeline(story) {
  const lanes = [...new Set(story.map(s => s.tactic))], left = 150, width = 860, step = 30, height = lanes.length * step + 26;
  const times = story.map(s => +new Date(s.time)), from = Math.min(...times), span = Math.max(Math.max(...times) - from, 1000);
  const svg = draw("svg", {class: "timeline", viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": "Findings over time by attack stage. The list below has them in order."});
  lanes.forEach((lane, n) => {
    const y = n * step + 18;
    svg.append(draw("text", {x: 0, y: y + 4}, capital(plain(lane))), draw("line", {x1: left, x2: width, y1: y, y2: y}));
  });
  svg.append(draw("text", {x: left, y: height - 2}, hour(from)), draw("text", {x: width, y: height - 2, "text-anchor": "end"}, hour(from + span)));
  [...story].sort((a, b) => b.weight - a.weight).forEach(s => {
    const x = left + 14 + (width - left - 28) * (new Date(s.time) - from) / span, y = lanes.indexOf(s.tactic) * step + 18;
    const group = draw("g", {tabindex: 0, "aria-label": s.title});
    group.append(draw("circle", {class: "hit", cx: x, cy: y, r: 13}), draw("circle", {class: s.success ? "dot" : "dot no", cx: x, cy: y, r: 4 + 7 * s.weight}));
    svg.append(explain(group, () => [make("strong", {}, s.title), make("div", {class: "soft"}, `${hour(s.time)}, ${s.success ? "succeeded" : "refused"}, weight ${s.weight}`)]));
  });
  return svg;
}
