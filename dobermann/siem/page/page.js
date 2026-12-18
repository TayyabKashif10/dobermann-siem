// Finds the view for the address, and keeps it up to date.
import {$, ask, count, hideTip, make, zoneName} from "./tools.js";
import * as overview from "./overview.js";
import * as incidents from "./incidents.js";
import * as report from "./report.js";
import * as logs from "./logs.js";

let view = null, last = null, busy = false;

/** Mount the dashboard view selected by the address fragment. */
async function route() {
  const [path, query] = location.hash.replace(/^#/, "").split("?"), at = path.split("/").filter(Boolean), id = /^\d+$/.test(at[1] || "") ? Number(at[1]) : null;
  hideTip();
  view = at[0] === "logs" ? "logs" : at[0] === "incidents" ? (id && at[2] === "report" ? "report" : "incidents") : "overview";
  for (const link of document.querySelectorAll("nav a")) link.getAttribute("href") === (view === "overview" ? "#/" : view === "logs" ? "#/logs" : "#/incidents") ? link.setAttribute("aria-current", "page") : link.removeAttribute("aria-current");
  scrollTo(0, 0);
  const node = $("view"), asked = new URLSearchParams(query || "");
  if (view === "overview") overview.start(node);
  if (view === "incidents") incidents.start(node, id, asked);
  if (view === "logs") logs.start(node, asked);
  if (view === "report") await report.start(node, id).catch(() => node.replaceChildren(make("p", {}, "The SIEM is not answering. Reload to try again.")));
  if (last) draw(); else tick();
}
/** Refresh connection status, incident counts, and the active view. */
function draw() {
  const {events} = last, age = events.last ? (new Date(last.now) - new Date(events.last)) / 1000 : null;
  const quiet = age > 120, behind = events.waiting > 200;
  $("health").textContent = !events.stored ? "Waiting for logs" : quiet ? `No new logs for ${count(Math.round(age / 60), "minute")}` : behind ? `${events.waiting.toLocaleString()} log lines still to analyse` : "Receiving logs";
  $("health").className = quiet || behind ? "warn" : "";
  $("health").title = `${events.stored.toLocaleString()} log lines so far. Times are in ${zoneName()}.`;
  $("open-count").textContent = last.active || "";
  if (view !== "report") document.title = (last.active ? `(${last.active}) ` : "") + "Dobermann SIEM";
  if (view === "overview") overview.show(last);
  if (view === "incidents") incidents.show(last);
}
/** Poll the overview endpoint when a refresh can be displayed. */
async function tick() {
  if (busy || document.hidden && last) return;
  busy = true;
  try { last = await ask("/api/overview"); draw(); }
  catch (problem) { $("health").textContent = "The SIEM is not answering"; $("health").className = "warn"; console.error(problem); }
  finally { busy = false; }
}
$("wipe").addEventListener("click", async () => {
  if (!confirm("Reset the SIEM?\n\nThis deletes all collected log lines and all incidents with their notes and history. Everyone who was cut off gets access again, and the SIEM forgets what it learned since its training.\n\nThis cannot be undone.")) return;
  const button = $("wipe");
  button.disabled = true; button.textContent = "Resetting";
  try {
    await ask("/api/clear", {});
    location.hash = "#/"; location.reload();
  } catch {
    button.disabled = false; button.textContent = "Reset";
    alert("The reset was not confirmed. The SIEM may be busy or stopped. Check whether it is running, then try again.");
  }
});
addEventListener("hashchange", route);
addEventListener("refresh", tick);
document.addEventListener("visibilitychange", () => { if (!document.hidden) { tick(); if (view === "logs") logs.tick(); } });
route();
setInterval(tick, 2500);
setInterval(() => { if (view === "logs" && !document.hidden) logs.tick(); }, 1000);
