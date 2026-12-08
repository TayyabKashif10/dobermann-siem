import {$, NAMES, ask, count, draw, explain, finding, hideTip, hour, isActive, item, keep, make, minute} from "./tools.js";

const LEAST = 12;                                               // minutes the chart shows, however short the log is
let current = null;

export function start(view) {
  view.className = "overview";
  view.replaceChildren(
    make("h2", {id: "headline", role: "status"}), make("p", {id: "totals"}),
    make("section", {id: "activity", class: "panel", "aria-label": "Log activity"}),
    make("h3", {}, "Open incidents"), make("div", {id: "first", class: "panel"}), make("div", {id: "rest"}));
}

export function show(data) {
  current = data;
  const active = data.incidents.filter(isActive), held = active.filter(i => i.cut_off.length).length;
  keep($("headline"), data.active, n => document.createTextNode(n ? `${count(n, "open incident")}` : "No open incidents"));
  keep($("totals"), [data.active, held, data.counts], () => document.createTextNode(!data.active ? "The SIEM is watching the logs. New incidents appear here by themselves." :
    [...[1, 2, 3, 4].filter(p => data.counts[p]).map(p => `${data.counts[p]} ${NAMES[p].toLowerCase()}`), held === data.active ? "attackers blocked in all of them" : `attackers blocked in ${held}`].join(", ")));
  keep($("first"), active.slice(0, 6), rows => rows.length ? rows.map(item) : make("p", {class: "empty"}, "Nothing needs attention."));
  keep($("rest"), data.active > 6, more => more ? make("a", {class: "more", href: "#/incidents"}, `See all ${data.active}`) : null);
  activity();
}

async function activity() {
  const data = await ask("/api/activity?range=1h").catch(() => null), node = $("activity");
  if (!data || !node) return;
  const began = data.events.findIndex(Boolean), skip = Math.max(0, Math.min(began < 0 ? data.events.length : began, data.events.length - LEAST));
  const events = data.events.slice(skip), refused = data.refused.slice(skip), from = +new Date(data.from) + skip * data.width * 1000, to = from + events.length * data.width * 1000;
  const marks = current.incidents.filter(i => +new Date(i.first_seen) >= from && i.status !== "false-positive").map(i => ({id: i.id, priority: i.priority, category: i.category, title: finding(i), at: i.first_seen}));
  keep(node, {events, refused, marks, from}, () => { hideTip(); return chart(events, refused, marks, from, to, data.width); });
}

const ceiling = n => { const p = 10 ** Math.floor(Math.log10(Math.max(n, 1))); return Math.max(2, [1, 2, 5, 10].map(x => x * p).find(x => x >= n)); };
function chart(events, refused, marks, from, to, every) {
  const width = 1040, left = 40, head = 30, tall = 120, foot = head + tall, step = (width - left) / events.length, top = ceiling(Math.max(...events));
  const y = v => foot - tall * v / top, x = t => left + (width - left) * (t - from) / (to - from);
  const svg = draw("svg", {viewBox: `0 0 ${width} ${foot + 24}`, role: "group", "aria-label": "Log lines per minute, and when each incident began"});
  for (const v of [0, top / 2, top]) svg.append(draw("line", {x1: left, x2: width, y1: y(v), y2: y(v)}), draw("text", {x: left - 8, y: y(v) + 4, "text-anchor": "end"}, v.toLocaleString()));
  events.forEach((v, n) => {
    const at = left + n * step;
    if (v) svg.append(draw("rect", {class: "column", x: at + 2, y: y(v), width: step - 4, height: foot - y(v), rx: 2}));
    svg.append(explain(draw("rect", {class: "hit", x: at, y: head, width: step, height: tall}), () => [make("strong", {}, count(v, "log line")), make("div", {class: "soft"}, `${minute(from + n * every * 1000)}, ${refused[n].toLocaleString()} refused or failed`)]));
  });
  for (const i of [...marks].sort((a, b) => b.priority - a.priority)) {
    const at = x(+new Date(i.at)), link = draw("a", {href: `#/incidents/${i.id}`, class: `p${i.priority}`, "aria-label": `${NAMES[i.priority]}: ${i.category}`});
    link.append(draw("line", {class: "pin", x1: at, x2: at, y1: 12, y2: foot}), draw("circle", {class: "mark", cx: at, cy: 12, r: 7}), draw("circle", {class: "hit", cx: at, cy: 12, r: 12}));
    svg.append(explain(link, () => [make("strong", {}, i.category), make("div", {}, i.title), make("div", {class: "soft"}, `Began ${hour(i.at)}`)]));
  }
  svg.append(draw("text", {x: left, y: foot + 18}, minute(from)), draw("text", {x: width, y: foot + 18, "text-anchor": "end"}, "now"));
  return make("figure", {}, make("figcaption", {}, "Log lines per minute", marks.length ? ". Pins mark where incidents began." : ""), svg);
}
