import {$, NAMES, STATES, ask, badge, capital, count, draw, explain, hideTip, hour, isActive, keep, local, logsOf, make, minute, plain, table} from "./tools.js";

const RANGES = {"1h": "last hour", "6h": "last 6 hours", "24h": "last 24 hours"};
const NEWS = {opened: "opened", raised: "became more severe", joined: "joined with another incident", evidence: "has new evidence"};
let span = "1h", current = null;

export function start(view) {
  view.className = "overview";
  const choose = make("select", {"aria-label": "Time range", onchange: () => { span = choose.value; activity(); }}, Object.entries(RANGES).map(([k, v]) => make("option", {value: k, selected: k === span}, capital(v))));
  view.replaceChildren(
    make("h2", {id: "headline", role: "status"}), make("div", {id: "tiles"}),
    make("div", {class: "columns"},
      make("div", {},
        make("section", {class: "panel"}, make("h3", {}, "Needs attention first"), make("div", {id: "first"})),
        make("section", {class: "panel"}, make("h3", {}, "Affected in open incidents"), make("div", {id: "affected"}))),
      make("div", {},
        make("section", {class: "panel"}, make("div", {class: "between"}, make("h3", {}, "Log activity"), choose), make("div", {id: "activity"})),
        make("section", {class: "panel"}, make("h3", {}, "Latest detections"), make("div", {id: "news"})))));
}

export function show(data) {
  current = data;
  const active = data.incidents.filter(isActive);
  const worst = [1, 2, 3, 4].find(p => data.counts[p]);
  keep($("headline"), [data.active, worst], () => [document.createTextNode(!data.active ? "Nothing needs attention" : `${count(data.active, "incident needs", "incidents need")} attention, the most urgent is ${NAMES[worst]}`)]);
  keep($("tiles"), data.counts, counts => [1, 2, 3, 4].map(p => make("a", {class: `tile p${p}` + (counts[p] ? "" : " none"), href: `#/incidents?severity=${p}`}, make("strong", {}, counts[p]), badge(p))));
  keep($("first"), active.slice(0, 5), rows => !rows.length ? make("p", {class: "soft"}, "No open incidents. New ones appear here by themselves.") : [
    ...rows.map(i => make("a", {class: "row", href: `#/incidents/${i.id}`}, make("span", {}, badge(i.priority), i.status === "investigating" ? make("em", {}, STATES[i.status]) : null, i.cut_off.length ? make("span", {class: "cut-tag"}, "Cut off") : null), make("b", {}, i.title), make("small", {}, `${i.who}, ${local(i.last_seen)}`))),
    data.active > 5 ? make("a", {href: "#/incidents"}, `All ${data.active} open incidents`) : null]);
  keep($("affected"), data.affected, exposed);
  keep($("news"), data.alerts, alerts => !alerts.length ? make("p", {class: "soft"}, "Nothing has been detected yet.") : make("ol", {class: "news"}, alerts.slice(0, 8).map(a =>
    make("li", {}, make("time", {datetime: a.raised_at}, hour(a.raised_at)), make("span", {class: `spot p${a.priority}`, title: NAMES[a.priority]}), make("span", {}, make("a", {href: `#/incidents/${a.incident}`}, `Incident ${a.incident}`), ` ${NEWS[a.what] || a.what}: ${a.title}`)))));
  activity();
}

function exposed(all) {
  if (!all.hosts.length && !all.accounts.length) return make("p", {class: "soft"}, "No machines or accounts.");
  const links = ids => make("td", {}, ids.slice(0, 4).flatMap((id, n) => [n ? ", " : null, make("a", {href: `#/incidents/${id}`}, `#${id}`)]), ids.length > 4 ? ` and ${ids.length - 4} more` : null);
  const more = (shown, total, what) => total > shown ? make("p", {class: "soft"}, `${total - shown} more ${what}`) : null;
  return [
    all.hosts.length ? table(["Machine", "Importance", "Worst severity", "Incidents"], all.hosts.map(h => make("tr", {}, make("td", {}, make("a", {href: logsOf({place: h.name})}, h.name), make("small", {}, h.role)), make("td", {}, h.importance && capital(h.importance)), make("td", {}, badge(h.priority)), links(h.incidents))), "Affected machines") : null,
    more(all.hosts.length, all.host_count, "machines"),
    all.accounts.length ? table(["Account", "Kind", "Worst severity", "Incidents"], all.accounts.map(a => make("tr", {}, make("td", {}, make("a", {href: logsOf({user: a.name})}, a.name)), make("td", {}, [capital(a.kind || ""), a.dept].filter(Boolean).join(", ")), make("td", {}, badge(a.priority)), links(a.incidents))), "Accounts involved") : null,
    more(all.accounts.length, all.account_count, "accounts")];
}

async function activity() {
  const wanted = span, data = await ask(`/api/activity?range=${wanted}`).catch(() => null);
  const node = $("activity");
  if (!data || !node || wanted !== span) return;
  const from = +new Date(data.from), to = from + data.events.length * data.width * 1000;
  const marks = current.incidents.filter(i => new Date(i.first_seen) >= from && new Date(i.first_seen) < to && i.status !== "false-positive").map(i => ({id: i.id, priority: i.priority, title: i.title, at: i.first_seen}));
  keep(node, {data, marks}, () => { hideTip(); return charts(data, marks, from, to); });
}

const ceiling = n => { const p = 10 ** Math.floor(Math.log10(Math.max(n, 1))); return Math.max(2, [1, 2, 5, 10].map(x => x * p).find(x => x >= n)); };
// Two charts over one time axis: refusals are too few to see beside all the log lines.
function charts(data, marks, from, to) {
  const width = 600, left = 44, slots = data.events.length, step = (width - left) / slots, every = count(data.width / 60, "minute");
  const x = t => left + (width - left) * (t - from) / (to - from);
  const parts = [["events", `Log lines per ${data.width === 60 ? "minute" : every}`, 110], ["refused", "Refused or failed", 60]].map(([key, title, tall]) => {
    const values = data[key], top = ceiling(Math.max(...values)), svg = draw("svg", {viewBox: `0 0 ${width} ${tall + 14}`, role: "img", "aria-label": `${title}, ${RANGES[span]}. The table below has the numbers.`});
    const y = v => 8 + tall - tall * v / top;
    for (const v of [0, top / 2, top]) svg.append(draw("line", {x1: left, x2: width, y1: y(v), y2: y(v)}), draw("text", {x: left - 6, y: y(v) + 4, "text-anchor": "end"}, v.toLocaleString()));
    values.forEach((v, n) => {
      const at = left + n * step, w = step - 2, h = tall * v / top, r = Math.min(4, w / 2, h);
      if (v) svg.append(draw("path", {class: "column", d: `M${at + 1} ${y(0)}v${-(h - r)}q0 ${-r} ${r} ${-r}h${w - 2 * r}q${r} 0 ${r} ${r}v${h - r}z`}));
      const hit = draw("rect", {class: "hit", x: at, y: 0, width: step, height: tall + 8});
      svg.append(explain(hit, () => [make("strong", {}, count(data.events[n], "log line")), make("div", {}, `${data.refused[n].toLocaleString()} refused or failed`), make("div", {class: "soft"}, `${minute(from + n * data.width * 1000)}, ${every}`)]));
    });
    return make("figure", {}, make("figcaption", {}, title), svg);
  });
  const lane = draw("svg", {viewBox: `0 0 ${width} 40`, role: "group", "aria-label": "Incidents by the time they began"});
  lane.append(draw("line", {x1: left, x2: width, y1: 12, y2: 12}), draw("text", {x: left, y: 36}, minute(from)), draw("text", {x: width, y: 36, "text-anchor": "end"}, "now"));
  for (const i of [...marks].sort((a, b) => b.priority - a.priority)) {
    const link = draw("a", {href: `#/incidents/${i.id}`, "aria-label": `${NAMES[i.priority]}: ${i.title}`});
    link.append(draw("circle", {class: "hit", cx: x(+new Date(i.at)), cy: 12, r: 12}), draw("circle", {class: `mark p${i.priority}`, cx: x(+new Date(i.at)), cy: 12, r: 6}));
    lane.append(explain(link, () => [badge(i.priority), make("div", {}, i.title), make("div", {class: "soft"}, `Incident ${i.id}, began ${hour(i.at)}`)]));
  }
  return [...parts, make("figure", {}, make("figcaption", {}, "Incidents, where they began"), lane),
    make("details", {}, make("summary", {}, "Show the numbers"), make("div", {class: "tall"}, table(["From", "Log lines", "Refused or failed"], data.events.map((v, n) => make("tr", {}, make("td", {class: "t"}, minute(from + n * data.width * 1000)), make("td", {}, v.toLocaleString()), make("td", {}, data.refused[n].toLocaleString()))).reverse(), "Log activity")))];
}
