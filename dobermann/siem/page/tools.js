// Everything shown here may contain text an attacker wrote into a log, so it is only
// ever set as text. Nothing on these pages builds HTML from strings.
/** Look up a dashboard element by ID. */
export const $ = id => document.getElementById(id);
export const NAMES = {1: "Critical", 2: "High", 3: "Medium", 4: "Low"};
export const STATES = {"open": "Open", "investigating": "Investigating", "resolved": "Resolved", "false-positive": "False positive"};
const ZONES = {internet: "Internet", dmz: "DMZ", servers: "Servers", management: "Management", workstations: "Workstations", vpn: "VPN", operator: "Operator's PC"};

/** Create an HTML element and render non-element children as text. */
export function make(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  // Install event callbacks as listeners and serialize ordinary attributes.
  for (const [name, value] of Object.entries(attributes)) {
    if (value == null || value === false) continue;
    if (name === "class") {
      node.className = value;
    } else if (name.startsWith("on")) {
      node.addEventListener(name.slice(2), value);
    } else {
      node.setAttribute(name, value === true ? "" : value);
    }
  }
  // Preserve existing nodes and render data, including raw log text, as text nodes.
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}
/** Create an SVG element with attributes and optional text. */
export function draw(tag, attributes, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attributes)) node.setAttribute(k, v);
  if (text != null) node.textContent = text;
  return node;
}
/** Build an accessible table inside a scrollable container. */
export function table(heads, rows, name) {
  const columns = heads.map(heading => make("th", {scope: "col"}, heading));
  const header = make("thead", {}, make("tr", {}, columns));
  const body = make("tbody", {}, rows);
  return make("div", {class: "scroll"}, make("table", {"aria-label": name}, header, body));
}

const time = {hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23"};
/** Format a timestamp as local time including seconds. */
export const hour = stamp => new Date(stamp).toLocaleTimeString([], time);
/** Format a timestamp with the local date and time. */
export const local = stamp => new Date(stamp).toLocaleString([], {day: "2-digit", month: "short", ...time});
/** Format a timestamp as local hours and minutes. */
export const minute = stamp => new Date(stamp).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", hourCycle: "h23"});
/** Return the timezone the browser uses for display. */
export const zoneName = () => Intl.DateTimeFormat().resolvedOptions().timeZone;
/** Turn a hyphenated identifier into display text. */
export const plain = word => String(word).replaceAll("-", " ");
/** Capitalize the first character of a label. */
export const capital = word => word.charAt(0).toUpperCase() + word.slice(1);
/** Format a count with its singular or plural label. */
export const count = (n, one, many = one + "s") => `${n.toLocaleString()} ${n === 1 ? one : many}`;
/** Expand a network zone identifier for display. */
export const place = zone => ZONES[zone] || zone || "";
/** Build the colored badge for an incident priority. */
export const badge = p => make("span", {class: `badge p${p}`}, NAMES[p]);
/** Report whether the incident still needs attention. */
export const isActive = i => i.status === "open" || i.status === "investigating";
/** Decode valid URL escapes while leaving malformed text readable. */
function decoded(text) {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}
/** Decode escaped text for display when it contains percent escapes. */
export const clean = text => /%[0-9a-f]{2}/i.test(text) ? decoded(text) : text;
/** Format an incident title with its category prefix removed. */
export const finding = i => clean(i.title.startsWith(`${i.category}: `) ? i.title.slice(i.category.length + 2) : i.title);
/** Render an incident list item that links to its evidence. */
export const item = i => make("a", {class: "item", href: `#/incidents/${i.id}`}, make("span", {}, badge(i.priority)), make("div", {}, make("b", {}, i.category), make("small", {title: finding(i)}, finding(i))),
  make("span", {class: "state"}, i.cut_off.length ? make("span", {class: "held"}, "Blocked") : i.status === "open" ? null : make("span", {class: "soft"}, STATES[i.status])), make("time", {datetime: i.last_seen}, minute(i.last_seen)));
/** Build a link to the live log using the supplied filters. */
export const logsOf = what => "#/logs?" + new URLSearchParams(what);
/** Describe the time elapsed between two timestamps. */
export function lasted(from, to) {
  const s = Math.round((new Date(to) - new Date(from)) / 1000);
  return s < 1 ? "within a second" : s < 90 ? `over ${count(s, "second")}` : s < 5400 ? `over ${count(Math.round(s / 60), "minute")}` : `over ${count(Math.round(s / 3600), "hour")}`;
}

// Redraw a part only when what it shows has changed, so that a click or the keyboard focus is never lost to a refresh.
/** Replace a DOM section only when its data has changed. */
export function keep(node, value, build) {
  const stamp = JSON.stringify(value);
  if (node.dataset.stamp !== stamp) { node.dataset.stamp = stamp; node.replaceChildren(...[build(value)].flat().filter(Boolean)); }
}
/** Fetch dashboard JSON or submit a JSON update. */
export async function ask(path, body) {
  const answer = await fetch(path, body && {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  if (!answer.ok) throw Object.assign(new Error(`${answer.status}`), {status: answer.status});
  return answer.json();
}

/** Attach a tooltip to mouse and keyboard interactions. */
export function explain(node, build) {
  /** Place the tooltip near its trigger within the viewport. */
  const show = () => {
    const tip = $("tip"), box = node.getBoundingClientRect();
    tip.replaceChildren(...build());
    tip.hidden = false;
    tip.style.left = `${Math.max(8, Math.min(box.left, innerWidth - tip.offsetWidth - 12))}px`;
    tip.style.top = `${box.bottom + tip.offsetHeight + 16 > innerHeight ? box.top - tip.offsetHeight - 8 : box.bottom + 8}px`;
  };
  for (const event of ["pointerenter", "focus"]) node.addEventListener(event, show);
  for (const event of ["pointerleave", "blur"]) node.addEventListener(event, hideTip);
  return node;
}
/** Hide the active dashboard tooltip. */
export const hideTip = () => { $("tip").hidden = true; };

// One log line in words. Whatever is not listed falls back to its type and reason.
/** Report whether an event was refused or failed. */
const refused = e => e.outcome === "denied" || e.outcome === "failure";
/** Format the destination host and service for a log summary. */
const at = e => e.dest_service && e.dest_service !== "web" ? `${e.dest_host || e.host} (${e.dest_service})` : e.dest_host || e.host;
/** Build a log formatter for a file operation. */
const file = verb => (e, d) => `${refused(e) ? `Could not ${verb[0]}` : verb[1]} ${d.path || "a file"}`;
const WORDS = {
  "auth.login.success": e => `Logged in to ${at(e)}`, "auth.login.failure": e => `Login failed at ${at(e)}`, "auth.mfa.required": e => `Asked for a one-time code at ${at(e)}`,
  "auth.token.failure": (e, d) => `Request without a valid login: ${d.url || at(e)}`,
  "session.start": e => `Session started on ${e.host}`, "session.end": e => `Session ended on ${e.host}`,
  "vpn.session.start": e => `VPN session started, given ${e.assigned_ip}`, "vpn.session.end": () => "VPN session ended", "vpn.refused": () => "VPN tunnel refused",
  "vpn.connect": e => `Reached ${e.dest_host || e.dest_ip || "a host"} port ${e.dest_port} over VPN`, "vpn.failed": (e, d) => `Could not reach ${e.dest_host || d.dest || "a host"} port ${e.dest_port} over VPN`,
  "vpn.closed": e => `VPN connection to ${e.dest_host || "a host"} closed`,
  "account.locked": () => "Account locked", "account.unlocked": (e, d) => `Unlocked the account ${d.subject}`, "account.access_revoked": () => "Access revoked",
  "account.password_changed": (e, d) => `${refused(e) ? "Could not change" : "Changed"} the password of ${d.subject}`,
  "access.denied": (e, d) => `Refused: ${d.action || "access"} ${d.resource || d.path || ""}`,
  "privilege.sudo": (e, d) => `Ran as ${d.subject}: ${d.command}`, "privilege.denied": (e, d) => `Not allowed to run as ${d.subject}: ${d.command}`, "privilege.su": (e, d) => `${refused(e) ? "Could not switch" : "Switched"} to ${d.subject}`,
  "network.connection.allowed": e => `Firewall allowed ${e.dest_host || e.dest_ip} port ${e.dest_port}`, "network.connection.denied": e => `Firewall blocked ${e.dest_host || e.dest_ip} port ${e.dest_port}`,
  "dns.query": (e, d) => `Looked up ${d.query}`, "process.start": (e, d) => `Ran ${d.command || d.process}`, "process.end": (e, d) => `Ended ${d.process || "a process"}`,
  "service.changed": (e, d) => `${d.action === "stop" ? "Stopped" : "Started"} the service ${d.service}`, "task.created": (e, d) => `Scheduled a task (${d.kind}) ${d.name || ""}`,
  "device.command": (e, d) => `Typed on the device: ${d.command}`, "config.changed": (e, d) => `Changed the configuration: ${d.change}`,
  "file.read": file(["read", "Read"]), "file.write": file(["write", "Wrote"]), "file.delete": file(["delete", "Deleted"]), "file.list": file(["list", "Listed"]), "file.access": file(["open", "Opened"]),
  "db.query": (e, d) => `Query on ${d.database}: ${d.statement}`, "db.error": () => "Database error", "cache.command": (e, d) => `Cache command ${d.command} ${(d.args || []).join(" ")}`,
  "directory.search": (e, d) => `Searched the directory, ${count(d.entries ?? 0, "entry", "entries")} returned`, "directory.bind": () => "Connected to the directory without a name",
  "directory.change_refused": (e, d) => `Directory change refused: ${d.operation}`, "directory.malformed": () => "Broken message to the directory",
  "web.request": (e, d) => `${d.method} ${d.url} (${d.status})`, "app.diagnostics": (e, d) => `Ran diagnostics: ${d.command}`, "app.file_uploaded": (e, d) => `Uploaded ${d.path}`,
  "app.order_created": () => "Created an order", "app.payment_created": (e, d) => `Created a payment of £${d.amount} to ${d.supplier}`, "app.payment_approved": (e, d) => `Approved payment ${d.payment}`,
  "app.record_updated": (e, d) => `Changed ${d.module} record ${d.record}`, "app.record_viewed": (e, d) => `Viewed the staff record of ${d.subject}`, "app.leave_decided": (e, d) => `Leave ${d.decision} for ${d.subject}`,
  "mail.sent": (e, d) => `Sent mail to ${(d.to || []).join(", ")}`, "mail.delivered": (e, d) => `Mail from ${d.from} to ${(d.to || []).join(", ")}`, "mail.rejected": (e, d) => `Mail refused from ${d.from}`,
  "print.job": () => "Printed a document", "log.truncated": () => "A log file was cut short", "log.modified": () => "A log file was altered", "log.deleted": () => "A log file was deleted", "log.cleared": () => "The event log was cleared",
  "collector.started": () => "Log collection started", "collector.stopped": () => "Log collection stopped", "collector.company_reset": () => "The company was rebuilt", "unparsed": e => e.raw,
};
/** Describe a normalized event using its type and details. */
export function tell(e) {
  const words = WORDS[e.event_type], said = words ? words(e, e.details || {}).trim() : capital(e.event_type.replace(/[._]/g, " "));
  const why = refused(e) && e.reason && !said.includes(e.reason) ? `: ${e.reason}` : "";
  return (said + why).slice(0, 400);
}
/** Render the outcome label for a log event. */
export const outcome = e => refused(e) ? make("span", {class: "bad"}, e.outcome === "denied" ? "Refused" : "Failed") : e.outcome ? make("span", {class: "soft"}, e.outcome === "allowed" ? "Allowed" : "OK") : null;
