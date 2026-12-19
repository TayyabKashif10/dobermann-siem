// One incident on paper: for people who do not use the SIEM, so without links into it.
import {NAMES, STATES, ask, clean, count, finding, local, make, plain, table, zoneName} from "./tools.js";
import {affected, history, summary} from "./incidents.js";

/** Fetch an incident and build a printable report. */
export async function start(view, id) {
  view.className = "paper";
  const i = await ask(`/api/incidents/${id}`).catch(problem => problem.status === 404 ? null : Promise.reject(problem));
  if (!i) return view.replaceChildren(make("p", {}, `There is no incident ${id}.`));
  const raw = make("section", {hidden: true}, make("h2", {}, "Original log lines"), table(["Time", "Machine", "Line"], i.evidence.map(e => make("tr", {}, make("td", {class: "t"}, local(e.timestamp)), make("td", {}, e.host), make("td", {class: "w mono"}, e.raw))), "Original log lines"));
  /** Wrap a report section with a heading. */
  const part = (title, ...inside) => make("section", {}, make("h2", {}, title), ...inside);
  view.replaceChildren(
    make("div", {class: "tools"}, make("a", {class: "button", href: `#/incidents/${id}`}, "← Back to the incident"),
      make("label", {}, make("input", {type: "checkbox", onchange: e => { raw.hidden = !e.target.checked; }}), ` Include ${count(i.evidence.length, "original log line")} (may contain passwords)`),
      make("button", {class: "main", onclick: () => print()}, "Print or save as PDF")),
    make("article", {class: "sheet"},
      make("p", {class: "kicker"}, `Incident report ${i.id}`), make("h1", {}, `${i.category}: ${finding(i)}`),
      make("dl", {}, ...[["Severity", NAMES[i.priority]], ["Status", STATES[i.status]], ["Category", i.category], ["Who", i.who], ["Began", local(i.first_seen)], ["Last activity", local(i.last_seen)], ["Risk score", `${Math.floor(i.risk * 100)} out of 100`], ["Report made", local(i.now)]]
        .map(([k, v]) => make("div", {}, make("dt", {}, k), make("dd", {}, v)))),
      make("p", {class: "soft"}, `Times are in ${zoneName()}. Many logs only record the second, so findings with the same time may have happened in another order.`),
      part("Summary", make("p", {}, summary(i))),
      part("Why this severity", make("ul", {}, i.why.map(w => make("li", {}, w)))),
      part("Affected", affected(i.affected)),
      part("Recommended action", make("ol", {}, i.advice.map(a => make("li", {}, a)))),
      part("What happened, in order", table(["Time", "Finding", "Result", "Stage", "ATT&CK", "Machine"], i.story.map(s => make("tr", {}, make("td", {class: "t"}, local(s.time)), make("td", {class: "w"}, clean(s.title), s.count > 1 ? ` (${s.count} times)` : ""), make("td", {}, s.success ? "Succeeded" : "Refused"), make("td", {}, plain(s.tactic)), make("td", {class: "t"}, s.technique), make("td", {}, s.host))), "Findings in order")),
      part("Handling so far", history(i.history)), raw));
  document.title = `Incident ${i.id} report`;
}
