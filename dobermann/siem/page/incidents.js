import {$, NAMES, STATES, ask, badge, capital, clean, count, finding, hour, isActive, item, keep, lasted, local, logsOf, make, place, table} from "./tools.js";

const MOVES = {open: [["false-positive", "False positive"], ["resolved", "Resolve"], ["investigating", "Investigate"]], investigating: [["false-positive", "False positive"], ["resolved", "Resolve"]]};
const HAPPENED = {opened: "Incident opened", raised: "Severity raised", joined: "Joined with another incident", evidence: "New evidence", "cut-off": "Blocked", restored: "Access restored"};
const SHOWS = {active: "Open", closed: "Closed", all: "All"};
const MATTERS = .25;                                            // findings weaker than this are folded away
let shows = "active", chosen = null, latest = null, stamp = "", draft = "", unfolded = new Set(), whole = false;

/** Mount the incident list or initialize an incident detail page. */
export function start(view, id) {
  if (id !== chosen) { unfolded = new Set(); draft = ""; whole = false; }
  chosen = id; stamp = "";
  view.className = id ? "incident" : "incidents";
  if (id) return view.replaceChildren(make("p", {class: "soft"}, "Loading"));
  /** Build a status filter that refreshes the incident list. */
  const tab = ([key, label]) => make("button", {type: "button", "aria-pressed": String(shows === key), onclick: () => { shows = key; start(view, null); if (latest) show(latest); }}, label);
  view.replaceChildren(make("div", {class: "between"}, make("h2", {}, "Incidents"), make("div", {class: "tabs", role: "group", "aria-label": "Show"}, Object.entries(SHOWS).map(tab))), make("div", {id: "list", class: "panel"}));
}

/** Apply new overview data to the incident list or refresh the detail. */
export function show(data) {
  latest = data;
  if (chosen) return load();
  const rows = data.incidents.filter(i => shows === "all" || (shows === "active") === isActive(i));
  keep($("list"), rows, () => rows.length ? rows.map(item) : make("p", {class: "empty"}, shows === "active" ? "Nothing needs attention." : "No incidents here yet."));
}

/** Fetch incident details and discard results for stale views. */
async function load() {
  const id = chosen;
  try {
    const i = await ask(`/api/incidents/${id}`), fresh = JSON.stringify([id, i.updated_at, i.evidence.length, i.affected, i.responses]);
    if (id !== chosen || !$("view").classList.contains("incident") || fresh === stamp) return;
    stamp = fresh;
    paint(i);
  } catch (problem) {
    if (problem.status === 404 && id === chosen) $("view").replaceChildren(make("p", {}, `There is no incident ${id}.`));
  }
}
/** Replace incident detail while preserving an analyst's note focus. */
function paint(i) {
  const typing = document.activeElement?.id === "note";
  $("view").replaceChildren(...detail(i));
  if (typing) { const note = $("note"); note.focus(); note.setSelectionRange(note.value.length, note.value.length); }
}

/** Summarize the actor, findings, affected hosts, and outcomes. */
export function summary(i) {
  const done = i.story.filter(s => s.success).length, no = i.story.length - done, hosts = i.affected.hosts.map(h => h.name);
  const where = !hosts.length ? "" : ` on ${hosts.slice(0, 3).join(", ")}${hosts.length > 3 ? ` and ${count(hosts.length - 3, "other machine")}` : ""}`;
  const result = !no ? (done === 1 ? "It succeeded." : "All of them succeeded.") : !done ? (no === 1 ? "It was refused." : "All of them were refused.") : `${done} succeeded and ${no} ${no === 1 ? "was" : "were"} refused.`;
  return `${i.who} is behind ${count(i.story.length, "finding")}${where}, ${lasted(i.first_seen, i.last_seen)}, starting ${local(i.first_seen)}. ${result}`;
}

/** Build the incident detail view and its analyst controls. */
function detail(i) {
  const problem = make("p", {class: "bad", role: "alert"});
  /** Submit an analyst status or note and refresh the detail on success. */
  const save = async (status, note) => {
    if (status === "false-positive" && !confirm("Close as a false positive?\n\nThe SIEM will learn that this behaviour is normal and may not report it again. Reopening the incident does not undo that.")) return;
    try {
      await ask(`/api/incidents/${i.id}`, {status, note});
      if (note) draft = "";
      stamp = "";
      dispatchEvent(new Event("refresh"));
    } catch { problem.textContent = "That was not saved. Check that the SIEM is running and try again."; }
  };
  const moves = MOVES[i.status] || [["open", "Reopen"]];
  return [
    make("a", {class: "back", href: "#/incidents"}, "← Incidents"),
    make("div", {class: "lead"},
      make("div", {}, badge(i.priority), make("span", {class: "soft"}, `Incident ${i.id}, ${STATES[i.status].toLowerCase()}`), make("h2", {}, i.category), make("p", {}, finding(i))),
      make("div", {}, make("div", {class: "actions"}, make("a", {class: "button", href: `#/incidents/${i.id}/report`}, "Report"), moves.map(([s, label], n) => make("button", {class: n === moves.length - 1 ? "main" : null, onclick: () => save(s, "")}, label))), problem)),
    i.merged_into ? make("p", {class: "notice"}, "This became part of ", make("a", {href: `#/incidents/${i.merged_into}`}, `incident ${i.merged_into}`), ".") : null,
    make("div", {class: "split"},
      make("div", {},
        part("What happened", steps(i)),
        part("History", history(i.history.map(h => ({...h, text: i.title.endsWith(h.text) ? "" : h.text})), hour), noteForm(i, save))),
      make("aside", {}, cutOff(i),
        part("What to do", make("ol", {class: "facts"}, i.advice.map(a => make("li", {}, a)))),
        part("Affected", involved(i.affected)),
        part(`Why ${NAMES[i.priority].toLowerCase()} severity`, make("ul", {class: "facts"}, i.why.map(w => make("li", {}, w)))))),
  ].filter(Boolean);
}
/** Wrap related findings or actions in a titled panel. */
const part = (title, ...inside) => make("section", {class: "panel"}, make("h3", {}, title), ...inside);

/** Build the analyst note form with its current draft. */
function noteForm(i, save) {
  const note = make("input", {id: "note", placeholder: "Add a note", "aria-label": "Note", maxlength: 500, autocomplete: "off", oninput: () => { draft = note.value; }});
  note.value = draft;
  return make("form", {class: "note", onsubmit: e => { e.preventDefault(); if (note.value.trim()) save(i.status, note.value.trim()); }}, note, make("button", {}, "Save note"));
}

const KINDS = {account: "account disabled, sessions ended", machine: "workstation blocked", address: "internet address blocked"};
/** Show containment status and provide the restore control. */
function cutOff(i) {
  const held = i.responses.filter(r => ["wanted", "cut", "restoring"].includes(r.state)), problem = make("p", {class: "bad", role: "alert"});
  if (!held.length) return i.responses.some(r => r.state === "restored") ? part("Access restored", make("p", {class: "soft"}, "Nobody is blocked for this incident any more.")) : null;
  const waiting = held.some(r => r.state === "wanted"), back = held.some(r => r.state === "restoring");
  /** Request that the SIEM restore access for this incident. */
  const send = async () => {
    try { await ask(`/api/incidents/${i.id}/restore`, {}); stamp = ""; dispatchEvent(new Event("refresh")); }
    catch { problem.textContent = "That did not work. Check that the SIEM is running and try again."; }
  };
  return make("section", {class: "panel cut"}, make("h3", {}, back ? "Restoring access" : waiting ? "Blocking the attacker" : "Attacker blocked"),
    held.map(r => { const [kind, name] = r.target.split(/:(.*)/); return make("p", {}, make("b", {}, name), KINDS[kind], r.done_at && r.state === "cut" ? ` at ${hour(r.done_at)}` : ""); }),
    make("button", {disabled: back, onclick: send}, "Restore access"), problem);
}

/** Link affected hosts, accounts, and origins to filtered log views. */
function involved({hosts, accounts, origins}) {
  /** Build an affected-item list link with optional context. */
  const row = (name, query, about) => make("li", {}, make("a", {href: logsOf(query), title: `Logs of ${name}`}, name), about ? make("small", {}, about) : null);
  return make("ul", {class: "who"},
    hosts.map(h => row(h.name, {place: h.name}, [h.role, h.succeeded ? null : "refused"].filter(Boolean).join(", "))),
    accounts.map(a => row(a.name, {user: a.name}, [capital(a.kind || ""), a.dept].filter(Boolean).join(", "))),
    origins.filter(o => !hosts.some(h => h.name === o.name)).map(o => row(o.name, {place: o.name}, `Attack came from here${o.zone === "internet" ? ", internet" : ""}`)));
}

/** Build report tables for affected hosts, accounts, and origins. */
export function affected(all) {
  /** Format an account type and department for the report. */
  const kind = a => [capital(a.kind || ""), a.dept].filter(Boolean).join(", ");
  return [
    all.hosts.length ? table(["Machine", "Importance", "Result", "What happened there"], all.hosts.map(h => make("tr", {},
      make("td", {}, make("b", {}, h.name), make("small", {}, [h.role, place(h.zone)].filter(Boolean).join(", "))), make("td", {}, h.importance && capital(h.importance)),
      make("td", {}, h.succeeded ? `${h.succeeded} of ${h.steps} succeeded` : "Refused"), make("td", {class: "w"}, clean(h.what)))), "Affected machines") : null,
    all.accounts.length ? table(["Account", "Kind", "Own workstation"], all.accounts.map(a => make("tr", {}, make("td", {}, make("b", {}, a.name)), make("td", {}, kind(a)), make("td", {}, a.desk || ""))), "Accounts involved") : null,
    all.origins.length ? table(["Came from", "Where", "What it is"], all.origins.map(o => make("tr", {}, make("td", {}, make("b", {}, o.name)), make("td", {}, place(o.zone)), make("td", {}, o.role || (o.zone === "internet" ? "Outside address" : "")))), "Where it came from") : null];
}

/** Render timeline findings and expandable supporting log records. */
function steps(i) {
  const lines = new Map(i.evidence.map(e => [e.id, e])), strong = i.story.filter(s => s.weight >= MATTERS), told = whole || !strong.length ? i.story : strong, minor = i.story.length - told.length;
  return [make("ol", {class: "steps"}, told.map(s => {
    const key = `${s.kind} ${s.time} ${s.title}`, found = s.events.map(e => lines.get(e)).filter(Boolean);
    const more = make("details", {ontoggle: () => more.open ? unfolded.add(key) : unfolded.delete(key)}, make("summary", {}, count(found.length, "log line")), make("div", {class: "raw"}, found.map(e => make("p", {}, e.raw))));
    more.open = unfolded.has(key);
    return make("li", {class: s.success ? null : "no"}, make("time", {datetime: s.time}, hour(s.time)), make("div", {}, make("b", {}, clean(s.title)),
      make("small", {}, [s.success ? null : "Refused", s.host && `on ${s.host}`, s.count > 1 && `${s.count} times`, s.technique && `ATT&CK ${s.technique}`].filter(Boolean).join(", ")),
      found.length ? more : null));
  })), minor ? make("button", {onclick: () => { whole = true; paint(i); }}, `Show ${count(minor, "minor finding")}`) : null];
}
/** Render the chronological history of SIEM and analyst actions. */
export function history(all, when = local) {
  return make("ol", {class: "history"}, all.map(h => make("li", {}, make("time", {datetime: h.at, title: local(h.at)}, when(h.at)), make("div", {},
    h.by === "siem" ? HAPPENED[h.what] || h.what : `Analyst: ${STATES[h.what].toLowerCase()}`, h.priority ? `, ${NAMES[h.priority].toLowerCase()} severity` : null, h.text ? make("small", {}, clean(h.text)) : null))));
}
