import {follow} from "./analysis.js";
import {button, clock, copy, dialog, el, icon, node} from "./ui.js";
import {format} from "./machine.js";
import {kinds} from "./trace.js";

const phases = {
  pending: "Waiting for a CAPEv2 guest", distributed: "Assigned to a CAPEv2 node",
  running: "Analysing on CAPEv2", completed: "Processing the report",
  distributed_completed: "Collecting the report", reported: "Verifying the report"
};
const icons = {process: "tree", file: "files", network: "network", registry: "report", system: "terminal"};
export let selected = false;
let environments = [];
export const mode = () => el("cape-action").value;
export const importing = () => selected && mode() === "cape-import";
export const environment = () => environments.find(item => item.id === el("cape-profile").value);
export const viewing = job => job?.status === "running" && job.cape?.phase === "running" && job.cape.live === "connected";
export const remoteNotice = "Stopping tracking in C4 does not cancel an accepted CAPEv2 task. Check the private server before submitting again.";
const drafts = new Map();
export const settings = () => drafts.get(environment()?.id);
const fields = {
  package: "Analysis package", arguments: "Arguments", duration: "Time limit", enforce_timeout: "Run for full duration",
  network: "Network", route: "Network route", vcpus: "Processors", memory_mib: "Memory",
  resolution: "Resolution", priority: "Task priority", memory: "Capture memory dump", procdump: "Process dumps"
};
function display(key, value) {
  if (format[key]) return format[key](value);
  if (key === "network") return value === "web" ? "Public web + DNS" : "Offline";
  if (key === "package") return ({auto: "Auto-detect", bash: "Bash", python: "Python",
    generic: "Generic executable"})[value] || value;
  if (typeof value === "boolean") return value ? "Yes" : "No";
  return String(value) || "None";
}

export function describe(values) {
  return Object.fromEntries(Object.entries(values || {}).map(([key, value]) => [fields[key], display(key, value)]));
}

function edit(values) {
  const item = environment();
  el("cape-settings-title").textContent = item.label;
  el("cape-settings-note").textContent = item.managed ?
    "Each run starts a fresh guest. Public web access allows the file to send data to external sites." :
    "The private CAPEv2 server controls guest hardware and any settings omitted here.";
  const children = [];
  for (const [key, title] of Object.entries(fields)) {
    const options = item.choices[key];
    if (!options) continue;
    const label = node("label", title), select = node("select");
    select.name = key;
    select.replaceChildren(...options.map(v => new Option(display(key, v), String(v))));
    select.selectedIndex = values ? options.indexOf(values[key]) : 0;
    select.disabled = options.length === 1;
    label.append(select);
    children.push(label);
  }
  el("cape-fields").replaceChildren(...children);
}

el("cape-advanced").onclick = () => {
  edit(settings());
  dialog("cape-settings", "CAPEv2 run settings");
  el("cape-fields").querySelector("select:enabled")?.focus();
};
el("cape-cancel").onclick = () => el("drawer").close();
el("cape-defaults").onclick = () => edit(null);

export function configure(config, change) {
  environments = config?.environments || [];
  el("engines").hidden = el("cape-help").hidden = !config;
  if (!el("cape-settings-panel").hidden) el("drawer").close();
  drafts.clear();
  for (const item of environments) {
    drafts.set(item.id, Object.fromEntries(Object.entries(item.choices).map(([k, v]) => [k, v[0]])));
  }
  el("cape-action").value = environments.length ? "cape-submit" : "cape-import";
  el("cape-profile").replaceChildren(...environments.map(item => new Option(
    [item.label, item.live && !item.managed && "Live desktop"].filter(Boolean).join(" · "), item.id)));
  el("cape-action").querySelector('[value="cape-submit"]').disabled = !environments.length;
  el("interactive-engine").onclick = () => switchTo(false, !importing());
  el("cape-engine").onclick = () => switchTo(true, selected || mode() === "cape-submit");
  el("cape-action").onchange = () => switchTo(true);
  el("cape-profile").onchange = () => switchTo(true, true);
  el("cape-settings-panel").onsubmit = event => {
    event.preventDefault();
    const item = environment();
    for (const select of el("cape-fields").querySelectorAll("select")) {
      settings()[select.name] = item.choices[select.name][select.selectedIndex];
    }
    el("drawer").close();
    switchTo(true, true);
  };
  function switchTo(value, preserveFile = false) {
    selected = value;
    const submit = selected && !importing();
    el("interactive-engine").setAttribute("aria-pressed", !selected);
    el("cape-engine").setAttribute("aria-pressed", selected);
    el("cape-mode").hidden = !selected || !environments.length;
    el("cape-options").hidden = !selected;
    el("cape-machines").hidden = !submit;
    el("interactive-options").hidden = selected;
    el("pick-title").textContent = !selected ? "1. Choose a file to analyse" :
      submit ? "Choose a file to send to CAPEv2" : "Choose a CAPEv2 file report";
    el("file").accept = importing() ? ".json,application/json" : "";
    el("demo").hidden = el("launch").querySelector(".or").hidden = submit;
    const live = submit && environment()?.live;
    if (submit) {
      const values = settings();
      const summary = ["package", "arguments", "duration", "network", "route", "vcpus", "memory_mib", "resolution"]
        .filter(k => values[k]).map(k => display(k, values[k]));
      if (values.procdump || values.memory) summary.push("Memory capture");
      if (values.enforce_timeout === false) summary.push("Allow early finish");
      el("cape-summary").textContent = summary.join(" · ");
      el("cape-advanced").classList.toggle("custom", Object.entries(values).some(([k, v]) => environment().choices[k][0] !== v));
    }
    el("start").querySelector("span").textContent = live ? "Start live analysis" : !selected ? "Start analysis" :
      submit ? "Submit to private CAPEv2" : "Open report";
    el("cape-policy").textContent = submit && environment().managed ?
      "C4 starts a fresh guest. Use the live desktop while CAPEv2 collects activity, then review the verified report." : live ?
      "Use the live desktop and watch activity as it happens. The verified report replaces this preview. The private server controls network access and retention." : submit ?
      "The private server will run this file using its own network and retention policies. Results appear after processing." :
      "Open an uncompressed report.json from a file analysis. C4 imports the evidence without running or forwarding the sample.";
    change(preserveFile);
  }
  switchTo(false);
}

export function updateDemo() {
  if (!selected) return;
  const demo = el("demo");
  demo.title = "View a synthetic CAPEv2 report";
  demo.querySelector("strong").textContent = "Open example";
  demo.querySelector("span").textContent = "Synthetic report";
  demo.querySelector("use").setAttribute("href", "/static/icons.svg#report");
}

export function metadata(job, pendingFile) {
  const isCape = job ? job.pool === "cape" : selected;
  el("meters").hidden = isCape;
  el("cape-counts").hidden = !isCape;
  el("architecture").textContent = isCape ? "" : "x86-64";
  el("screen").setAttribute("aria-label", isCape ? "CAPEv2 analysis" : "Guest desktop");
  el("task").querySelector(".guest use").setAttribute("href", "/static/icons.svg#" + (isCape ? "report" : "monitor"));
  if (!isCape) return;
  const local = job ? job.mode === "cape-import" : importing();
  const finding = job?.findings;
  const id = job?.cape.task_id;
  const live = viewing(job);
  const managed = job ? job.cape.managed : !local && environment()?.managed;
  const values = job ? job.settings : settings();
  el("strip").textContent = live ? (job.telemetry.gap ? "Live · Capture gap" : "Live · Activity preview") :
    local ? "Imported report" : "Private CAPEv2 analysis";
  el("strip").classList.toggle("live", live);
  if (live) el("screen").setAttribute("aria-label", "Live CAPEv2 desktop");
  el("network-label").textContent = local ? "No execution" : managed ? (values.network === "web" ? "Web" : "Offline") : "Remote";
  el("network-label").title = local ? "Read an existing JSON report" : managed ? display("network", values.network) : "Guest networking is managed by CAPEv2";
  el("guest-name").textContent = live ? job.label : "CAPEv2";
  el("architecture").textContent = managed && job ? job.id.slice(0, 8) : id ? "Task #" + id : "";
  el("name").textContent = job?.name || pendingFile?.name || (local ? "CAPEv2 report" : environment()?.label);
  el("hash-label").textContent = job ? "SHA-256" : local ? "Source" : "Guest";
  el("hash").textContent = job ? job.sha256 || "Pending report" : local ? "Report JSON" : environment()?.label;
  el("hash").disabled = !job?.sha256;
  el("hash").title = job?.sha256 ? "Copy SHA-256 · " + job.sha256 : "";
  el("date-label").textContent = job ? local ? "Import" : "Sent" : "Limit";
  el("before-task").textContent = local ? "Report only" : managed ? "C4 guest" : "Server-managed guest";
  el("cape-signatures-label").textContent = live ? "Events" : "Signatures";
  el("cape-signatures").textContent = live ? job.count : job?.cape.signatures ?? "—";
  el("cape-artifacts").textContent = live ? job.cape.preview_artifacts : job?.cape.artifacts ?? "—";
  el("timer").textContent = live ? clock(job.elapsed_ms / 1000) : finding?.duration_ms != null ? clock(finding.duration_ms / 1000) :
    !local && values ? clock(values.duration) : "—";
  el("timer-label").textContent = live ? "Live elapsed" : finding ? "Reported duration" : local ? "No guest" : "Analysis limit";
  el("report").hidden = !finding;
  el("details").disabled = el("name").disabled = !job;
  el("stop").querySelector("span").textContent = job?.status === "queued" || local ? "Cancel" : managed ? "End analysis" : "Stop tracking";
  el("stop").title = local || managed ? "" : remoteNotice;
}

function summaryList(fields) {
  const list = node("dl");
  for (const [key, value] of Object.entries(fields)) {
    if (value !== "" && value != null) list.append(node("dt", key), node("dd", String(value)));
  }
  return list;
}

function signatures(items) {
  const list = node("ol", undefined, "cape-list");
  for (const item of items) {
    const row = node("li");
    const label = node("b", item.severity === null ? "Match" : "Severity " + item.severity);
    label.classList.toggle("high", item.severity >= 3);
    const text = node("div");
    text.append(node("strong", item.description || item.name));
    const note = [item.description && item.name, ...item.ttps].filter(Boolean);
    if (note.length) text.append(node("small", note.join(" · ")));
    row.append(label, text);
    list.append(row);
  }
  if (!items.length) list.append(node("li", "No signatures supplied in the report."));
  return list;
}

function artifacts(items) {
  const list = node("ol", undefined, "cape-list");
  for (const item of items) {
    const row = node("li"), text = node("div");
    text.append(node("strong", item.name));
    text.append(node("small", [item.type, item.size != null && (item.size.toLocaleString() + " bytes")].filter(Boolean).join(" · ")));
    if (item.sha256) text.append(button("Copy artifact SHA-256", () => copy(item.sha256), icon("copy"), item.sha256));
    row.append(node("b", item.kind), text);
    list.append(row);
  }
  if (!items.length) list.append(node("li", "No dropped files or payload metadata supplied."));
  return list;
}

function overview(data, events, selectTab) {
  const grid = node("div", undefined, "cape-overview");
  const identity = node("section"), evidence = node("section");
  identity.append(node("h3", "Analysis details"), summaryList({
    Target: data.name, Type: data.file_type, Platform: data.platform, Package: data.package,
    Started: data.started, Version: data.version, "CAPE score": data.score,
    Families: data.families.join(", "), "YARA rules": data.rules.join(", ")
  }));
  evidence.append(node("h3", "Filter activity"));
  for (const kind of ["process", "file", "network", "registry", "system"]) {
    const count = events.filter(item => item.kind === kind).length;
    const action = button("Show " + kinds[kind].toLowerCase() + " in the event log", () => {
      if (!el("latest").hidden) el("latest").click();
      follow(null, kind);
    },
      icon(icons[kind]), node("span", kinds[kind]), node("b", String(count)), icon("next"));
    action.disabled = !count;
    evidence.append(action);
  }
  const matches = node("section", undefined, "cape-preview");
  matches.append(button("View all CAPEv2 signatures", () => selectTab("Signatures"),
    node("h3", "Signatures"), node("span", String(data.signatures.length)), icon("next")),
    signatures(data.signatures.slice(0, 3)));
  grid.append(identity, evidence, matches);
  return grid;
}

export function reset() {
  el("cape-board").replaceChildren();
  el("cape-board").hidden = true;
}

function runDetails(job) {
  const grid = node("div", undefined, "cape-overview");
  const target = node("section"), choices = node("section");
  target.append(node("h3", "Submission"), summaryList({
    File: job.name, "SHA-256": job.sha256, Environment: job.label,
    "C4 session": job.id, "CAPEv2 task": job.cape.task_id, "CAPEv2 revision": job.cape.revision,
    "Catalog revision": job.config_revision
  }));
  choices.append(node("h3", "Requested settings"), summaryList(describe(job.settings)));
  grid.append(target, choices);
  return grid;
}

export function show(job, events) {
  const board = el("cape-board");
  const data = job.findings;
  el("screen-status").hidden = true;
  board.hidden = false;
  if (!data) {
    const running = ["queued", "booting", "running"].includes(job.status);
    const status = {waiting: "Connecting to the live desktop…", unavailable: "Live view unavailable. Waiting for the report.",
      ended: "Desktop closed. Waiting for the report."};
    const progress = job.cape.phase === "running" && status[job.cape.live];
    let text = job.cape.error || (running ? progress || phases[job.cape.phase] : "");
    if (!text && job.status === "queued") text = "Queued" + (job.position ? " · #" + job.position : "");
    const msg = node("div", undefined, "cape-progress");
    msg.append(icon(running ? "clock" : "report"),
      node("h2", (job.cape.managed ? job.label : job.cape.task_id ? "CAPEv2 task #" + job.cape.task_id : "CAPEv2") +
        (running ? "" : " · " + job.status)),
      node("p", text || (running ? "Preparing analysis…" : "No report was received.")));
    if (job.mode === "cape-submit" && !job.cape.managed && job.status !== "queued") msg.append(node("small", remoteNotice));
    board.replaceChildren(msg);
    return;
  }

  const top = node("header"), nav = node("div", undefined, "cape-tabs"), body = node("div", undefined, "cape-body");
  const source = data.version === "Synthetic example" ? "Synthetic example" :
    job.mode === "cape-import" ? "Imported JSON" : "Verified task and SHA-256";
  const title = job.cape.managed ? job.label : "Task #" + data.task_id;
  top.append(icon("report"), node("h2", "CAPEv2 · " + title), node("span", source));
  const sections = {
    Overview: () => overview(data, events, selectTab),
    Signatures: () => signatures(data.signatures),
    Artifacts: () => artifacts(data.artifacts)
  };
  if (job.settings) sections["Run settings"] = () => runDetails(job);
  function selectTab(name) {
    for (const tab of nav.children) tab.setAttribute("aria-pressed", tab.dataset.tab === name);
    body.replaceChildren(sections[name]());
    body.scrollTop = 0;
  }
  for (const name of Object.keys(sections)) {
    const tab = button(name, () => selectTab(name), name);
    tab.dataset.tab = name;
    if (["Signatures", "Artifacts"].includes(name)) tab.append(node("span", String(data[name.toLowerCase()].length)));
    nav.append(tab);
  }
  selectTab("Overview");
  board.replaceChildren(top, nav);
  if (data.has_errors || data.truncated) board.append(node("p",
    [data.has_errors && "CAPEv2 reported processing errors.", data.truncated && "Only part of the report is shown."].filter(Boolean).join(" "),
    "cape-warning"));
  board.append(body);
}
