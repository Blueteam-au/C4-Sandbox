import {capeSources, groupEvents, indexTrace, kinds, matches, sources as linuxSources, windowsSources, visiblePids} from "./trace.js";
import {button, copy, describeList, dialog, el, icon, node, pane, range, stamp} from "./ui.js";

let trace = indexTrace([]);
let source, category, pid, target, selected, view, sources;
let processCategory, processTime;
const collapsed = new Set();
const rows = new WeakMap();

function selectSource(name, filter = "all") {
  source = name;
  category = filter;
  for (const tab of document.querySelectorAll("[data-source]")) {
    tab.setAttribute("aria-pressed", tab.dataset.source === source);
  }
  el("target-label").textContent = {file: "Path", network: "Address / Port", debug: "Path / Target"}[source];
  el("filters").replaceChildren(...Object.entries(sources[source]).map(([key, label]) => {
    const tab = button(label, () => {
      category = key;
      drawLog();
    }, label, node("span"));
    tab.dataset.kind = key;
    return tab;
  }));
}

export function follow(id, kind = "all", path = null) {
  pid = id;
  target = path;
  el("search").value = "";
  el("log-important").checked = false;
  if (kind === "file" || kind === "network") selectSource(kind);
  else selectSource("debug", kind);
  pane("activity");
  drawLog();
  drawTree();
}

function eventDetails(event, group = null) {
  const row = node("li");
  const details = node("details");
  const summary = node("summary");
  const result = node("span", event.result, "result " + event.level);
  result.title = event.result;
  summary.append(node("time", stamp(event.ms)), result);
  const repeated = group?.length > 1;
  if (group) {
    const label = node("span", event.call + "  " + event.target);
    if (repeated) label.append(node("b", " × " + group.length));
    summary.append(label);
  } else {
    summary.className = "columns";
    const filter = event.pid == null ? node("span", "—") : button("Filter by PID " + event.pid, e => {
      e.preventDefault();
      follow(event.pid);
    }, String(event.pid));
    filter.setAttribute("aria-label", filter.title);
    const path = node("span", event.target);
    path.title = event.target;
    summary.append(filter, node("strong"), node("span", event.call), path);
  }
  summary.append(icon("next"));
  details.append(summary, node("p", repeated ?
    group.map(item => stamp(item.ms) + "   " + item.detail).join("\n") : event.detail));
  row.append(details);
  return row;
}

function drawLog(reset = true) {
  const query = el("search").value.toLowerCase().trim();
  const filtered = trace.events.filter(event => {
    if (source !== "debug" && source !== event.kind) return false;
    if (pid !== null && pid !== event.pid) return false;
    if (target && target !== event.target) return false;
    if (el("log-important").checked && !event.important) return false;
    const name = trace.processes.get(event.pid)?.name;
    return !query || [event.pid, name, event.call, event.target, event.detail, event.result].join(" ").toLowerCase().includes(query);
  });
  for (const tab of el("filters").children) {
    const key = tab.dataset.kind;
    tab.setAttribute("aria-pressed", key === category);
    const count = filtered.filter(event => matches(event, key)).length;
    tab.firstElementChild.textContent = count;
    tab.firstElementChild.classList.toggle("zero", !count);
  }
  const events = filtered.filter(event => matches(event, category)).reverse();
  const clear = el("clear");
  clear.hidden = pid === null && !target;
  if (!clear.hidden) {
    const title = target || "PID " + pid;
    clear.title = "Clear filter for " + title;
    clear.replaceChildren(node("span", title), icon("x"));
  }
  const scroll = el("scroll");
  const previousTop = scroll.scrollTop, height = scroll.scrollHeight;
  const items = events.map(event => {
    if (!rows.has(event)) rows.set(event, eventDetails(event));
    const row = rows.get(event);
    row.querySelector("strong").textContent = trace.processes.get(event.pid)?.name || "—";
    return row;
  });
  el("events").replaceChildren(...items);
  el("empty").hidden = !!events.length;
  el("empty").textContent = trace.events.length ? "No events match these filters." : "No events recorded yet.";
  el("count").textContent = events.length + " / " + trace.events.length + " events";
  scroll.scrollTop = reset || !previousTop ? 0 : previousTop + scroll.scrollHeight - height;
}

function selectProcess(id) {
  selected = id;
  drawPeek();
  for (const row of el("tree").querySelectorAll(".proc")) {
    row.classList.toggle("selected", row.dataset.pid === String(id));
  }
  el("tree").querySelector(".proc.selected")?.scrollIntoView({block: "nearest"});
}

function treeRow(proc) {
  const row = node("div", undefined, "proc");
  row.dataset.pid = proc.id;
  row.classList.toggle("selected", selected === proc.id);
  const failed = proc.events.some(event => event.level === "failed");
  const color = failed ? "var(--amber)" : proc.important ? "var(--mint)" : "#4596c7";
  row.style.setProperty("--signal", color);
  const title = (proc.path || proc.name) + (proc.args ? " " + proc.args : "");
  const pick = button(title, () => selectProcess(proc.id), node("span", proc.id, "pid"),
    icon("terminal"), node("strong", proc.name), node("span", proc.args, "args"));
  pick.className = "pick-proc";
  pick.setAttribute("aria-label", "Inspect PID " + proc.id + " " + proc.name);
  const foot = node("div", undefined, "proc-foot");
  const brief = node("span", undefined, "brief");
  if (failed) {
    brief.append(icon("warning"));
    brief.title = "Includes failed calls";
  } else if (proc.important) {
    brief.append(icon("pulse"));
    brief.title = "Includes important activity";
  }
  foot.append(brief);
  for (const [kind, count] of Object.entries(proc.counts)) {
    const label = kinds[kind] + " for PID " + proc.id;
    const counter = button(label, () => follow(proc.id, kind),
      icon({file: "files", network: "network", process: "tree", registry: "report"}[kind]), String(count));
    counter.disabled = count === 0;
    counter.dataset.kind = kind;
    counter.dataset.selected = pid === proc.id && (category === kind || source === kind);
    counter.setAttribute("aria-label", label + " (" + count + ")");
    foot.append(counter);
  }
  row.append(pick, foot);
  return row;
}

function processTree(query, important) {
  const visible = visiblePids(trace.processes, query, important);
  const seen = new Set();
  function branch(proc, list, depth) {
    if (!visible.has(proc.id) || seen.has(proc.id) || seen.size >= 256) return;
    seen.add(proc.id);
    const item = node("li");
    list.append(item);
    const line = node("div", undefined, "branch");
    item.append(line);
    const children = proc.children.filter(child => visible.has(child.id));
    const folded = !query && collapsed.has(proc.id);
    let twist = node("span");
    if (children.length) {
      const label = (folded ? "Expand" : "Collapse") + " PID " + proc.id;
      twist = button(label, () => {
        if (folded) collapsed.delete(proc.id);
        else collapsed.add(proc.id);
        drawTree();
      }, icon("next"));
      twist.setAttribute("aria-label", label);
      twist.setAttribute("aria-expanded", !folded);
      twist.disabled = !!query;
    }
    twist.className = "twist";
    line.append(twist, treeRow(proc));
    if (!folded && children.length) {
      const group = node("ul", undefined, depth < 7 ? "children" : "");
      item.append(group);
      for (const child of children) branch(child, group, depth + 1);
    }
  }
  const list = node("ul");
  for (const proc of trace.processes.values()) if (!proc.parent) branch(proc, list, 0);
  if (seen.size) el("tree").append(list);
  if (seen.size === 256 && visible.size > seen.size) {
    el("tree").append(node("p", "Showing 256 processes. Filter by PID or name to see others."));
  }
}

function drawTree() {
  const query = el("process-search").value.toLowerCase().trim();
  const important = el("important").checked;
  const tree = el("tree");
  const scroll = tree.scrollTop;
  for (const tab of document.querySelectorAll("[data-view]")) {
    const name = tab.dataset.view;
    tab.setAttribute("aria-pressed", name === view);
    tab.querySelector("span").textContent = name === "tree" ? trace.processes.size : trace.resources[name].size;
  }
  tree.replaceChildren();
  if (view === "tree") {
    processTree(query, important);
  } else {
    for (const [path, events] of trace.resources[view]) {
      if (important && !events.some(event => event.important)) continue;
      if (query && !path.toLowerCase().includes(query) && !events.some(event => String(event.pid).includes(query))) continue;
      const row = button("Filter events for " + path, () => follow(null, events[0].kind, path),
        icon(view === "changes" ? "file" : "network"), node("span", path, "resource-name"),
        node("span", events.length + (events.length === 1 ? " call" : " calls")));
      row.className = "resource-row";
      tree.append(row);
    }
  }
  if (!tree.childElementCount) {
    tree.append(node("p", query || important ? "No matches." :
      {tree: "No processes yet.", changes: "No file changes yet.", sockets: "No network attempts yet."}[view]));
  }
  tree.scrollTop = scroll;
}

function command(proc) {
  if (sources !== linuxSources) return "Command line not collected";
  return proc.path ? [proc.path, proc.args].filter(Boolean).join(" ") : "No successful exec recorded";
}

function activityRing(proc) {
  const total = proc.events.length;
  const ring = node("div", undefined, "ring");
  const text = node("div");
  text.append(node("strong", total), node("span", total === 1 ? "event" : "events"));
  ring.append(text);
  if (total) {
    const files = 100 * proc.counts.file / total;
    const network = files + 100 * proc.counts.network / total;
    const process = network + 100 * proc.counts.process / total;
    ring.style.background = "conic-gradient(var(--blue) " + files + "%, var(--mint) " +
      files + "% " + network + "%, #a9acff " + network + "% " + process + "%, var(--amber) " + process + "%)";
  }
  return ring;
}

function drawPeek() {
  const proc = trace.processes.get(selected);
  el("peek").hidden = !proc || view !== "tree";
  if (!proc) return;
  el("peek-pid").textContent = "PID " + proc.id;
  const info = [node("strong", proc.name), node("span", proc.path || "No recorded image"),
    node("span", "First seen " + stamp(proc.ms))];
  if (proc.parent) info.push(button("Inspect parent process", () => selectProcess(proc.parent), "Parent " + proc.parent));
  info.push(activityRing(proc));
  el("peek-overview").replaceChildren(...info);
  el("command").textContent = command(proc);
  el("copy-cmd").disabled = !proc.path || sources !== linuxSources;
  el("follow").disabled = !proc.events.length;
}

function drawProcessEvents() {
  const proc = trace.processes.get(selected);
  if (!proc) return;
  const last = proc.events.findLast(event => event.ms != null)?.ms ?? proc.ms;
  range(el("process-timeline"), last, processTime, Math.max(0, proc.ms - 1));
  el("process-time").textContent = stamp(processTime ?? last);
  const events = proc.events.filter(event => matches(event, processCategory) &&
    (processTime === null || (event.ms != null && event.ms <= processTime)));
  const grouped = el("group").getAttribute("aria-pressed") === "true";
  const groups = grouped ? groupEvents(events) : events.map(event => [event]);
  el("process-total").textContent = events.length + (events.length === 1 ? " event" : " events") +
    (grouped ? " in " + groups.length + (groups.length === 1 ? " group" : " groups") : "");
  el("process-events").replaceChildren(...groups.map(group => eventDetails(group[0], group)));
  if (!events.length) el("process-events").append(node("li", "No events in this range."));
}

function inspect(id) {
  selectProcess(id);
  processTime = null;
  processCategory = "all";
  dialog("process", "Process details · [" + id + "] " + trace.processes.get(id).name);
  drawInspector();
  el("process-switch").querySelector("[aria-pressed=true]").scrollIntoView({block: "nearest"});
}

function drawInspector() {
  const proc = trace.processes.get(selected);
  const legend = node("div");
  for (const [kind, count] of Object.entries(proc.counts)) {
    const key = node("div", undefined, "legend-" + kind);
    key.append(node("span", kinds[kind]), node("b", count));
    legend.append(key);
  }
  el("process-stats").replaceChildren(activityRing(proc), legend);
  describeList("process-info", {
    Name: proc.name, PID: proc.id, Parent: proc.parent ?? "Trace root", "First seen": stamp(proc.ms),
    "Last event": proc.events.length ? stamp(proc.events.at(-1).ms) : "None observed",
    Image: proc.path || "Unavailable", "Command line": command(proc),
    Children: proc.children.map(child => child.id).join(", ") || "None observed",
    ...(sources.debug.failed ? {[sources.debug.failed]: proc.events.filter(event => event.level === "failed").length} : {})
  });
  const categories = el("process-categories");
  const filters = sources === capeSources ? {...sources.debug, file: "Files", network: "Network"} : sources.debug;
  categories.replaceChildren(...Object.entries(filters).map(([kind, label]) => {
    const count = proc.events.filter(event => matches(event, kind)).length;
    const tab = button(label, () => {
      processCategory = kind;
      for (const item of categories.children) item.setAttribute("aria-pressed", item === tab);
      drawProcessEvents();
    }, node("span", label), String(count));
    tab.setAttribute("aria-pressed", processCategory === kind);
    return tab;
  }));
  const menu = el("process-switch");
  menu.replaceChildren(...Array.from(trace.processes.values(), other => {
    const entry = button(command(other), () => inspect(other.id), node("span", other.name), String(other.id));
    entry.setAttribute("aria-pressed", proc.id === other.id);
    return entry;
  }));
  drawProcessEvents();
}

function status() {
  const event = trace.events.findLast(item => item.important) || trace.events.at(-1);
  el("status-event").disabled = !event;
  el("status-kind").dataset.level = event?.level || "";
  el("status-kind").textContent = !event ? "Ready" : event.level === "failed" ? sources.debug.failed : kinds[event.kind];
  el("status-pid").textContent = event?.pid != null ? "[" + event.pid + "] " + trace.processes.get(event.pid).name : "";
  el("status-message").textContent = event ? event.call + " " + event.target + " · " + event.result :
    el("home").hidden ? "Waiting for activity." : "Start a task to see activity.";
  el("status-event").onclick = () => {
    follow(event.pid);
    const row = rows.get(event);
    row.querySelector("details").open = true;
    row.scrollIntoView({block: "center"});
  };
}

export function render(events) {
  trace = indexTrace(events);
  drawTree();
  drawPeek();
  if (el("drawer").open && !el("process-panel").hidden && trace.processes.has(selected)) drawInspector();
  drawLog(false);
  status();
}

export function reset(pool) {
  sources = pool === "cape" ? capeSources : pool === "windows" ? windowsSources : linuxSources;
  collapsed.clear();
  pid = target = selected = null;
  view = "tree";
  el("search").value = el("process-search").value = "";
  el("important").checked = el("log-important").checked = false;
  el("process-search").placeholder = "Filter by PID or name";
  el("process-search").setAttribute("aria-label", "Filter processes");
  selectSource("debug");
  expand(false);
  pane("activity");
  render([]);
}

function expand(value) {
  el("console").classList.toggle("expanded", value);
  const toggle = el("expand-log");
  toggle.setAttribute("aria-pressed", value);
  toggle.title = value ? "Restore desktop" : "Expand event log";
  toggle.setAttribute("aria-label", toggle.title);
  el("screen").inert = value;
}

el("expand-log").onclick = () => expand(!el("console").classList.contains("expanded"));
el("process-timeline").oninput = event => {
  processTime = event.target.value === event.target.max ? null : Number(event.target.value);
  drawProcessEvents();
};
for (const tab of [el("group"), el("deep")]) {
  tab.onclick = () => {
    el("group").setAttribute("aria-pressed", tab.id === "group");
    el("deep").setAttribute("aria-pressed", tab.id === "deep");
    drawProcessEvents();
  };
}
el("search").oninput = el("log-important").onchange = () => drawLog();
el("process-search").oninput = el("important").onchange = () => {
  drawTree();
  el("tree").querySelector(".proc.selected")?.scrollIntoView({block: "nearest"});
};
el("dismiss-pid").onclick = () => selectProcess(null);
el("copy-cmd").onclick = () => copy(el("command").textContent);
el("more").onclick = () => inspect(selected);
el("follow").onclick = () => follow(selected);
el("clear").onclick = () => {
  pid = target = null;
  drawLog();
  drawTree();
};
for (const tab of document.querySelectorAll("[data-source]")) {
  tab.onclick = () => {
    target = null;
    selectSource(tab.dataset.source);
    drawLog();
    drawTree();
  };
}
for (const tab of document.querySelectorAll("[data-view]")) {
  tab.onclick = () => {
    view = tab.dataset.view;
    const input = el("process-search");
    input.value = "";
    input.placeholder = view === "tree" ? "Filter by PID or name" : "Filter by PID or target";
    input.setAttribute("aria-label", input.placeholder);
    el("tree").scrollTop = 0;
    drawTree();
    drawPeek();
  };
}
