import * as analysis from "./analysis.js";
import * as cape from "./cape.js";
import * as machine from "./machine.js";
import * as viewer from "./viewer.js";
import {describe} from "./trace.js";
import {button, clock, copy, describeList, dialog, el, icon, message, node, range, stamp} from "./ui.js";

const modes = {inspect: "Manual inspection", run: "Executable", shell: "Bash script",
  "cape-import": "CAPEv2 JSON", "cape-submit": "CAPEv2 task"};
const states = {
  queued: "Queued", booting: "Starting", running: "Running", preparing: "Preparing", stopped: "Stopped",
  expired: "Expired", cancelled: "Cancelled", failed: "Failed", completed: "Completed"
};
const stateLabel = job => job?.status === "running" && job.cape?.phase === "preparing" ?
  "Preparing" : states[job.status];
const active = job => job && ["queued", "booting", "running"].includes(job.status);
const date = job => new Date(job.created).toLocaleString();
const bytes = item => item.size == null ? "Unknown size" : item.size.toLocaleString() + " bytes";
const compactSize = item => item.size < 1024 ? bytes(item) : item.size < 1048576 ?
  (item.size / 1024).toFixed(1) + " KiB" : (item.size / 1048576).toFixed(1) + " MiB";
const example = new File([
  "#!/bin/bash\nprintf 'Sandbox example\\n' > example.txt\ncat example.txt\n" +
  "mkdir -p results\ncp example.txt results/review.txt\nls -l results\n" +
  "(echo hello >/dev/tcp/127.0.0.1/9) 2>/dev/null || echo 'Local connection refused as expected.'\n" +
  "echo 'Try typing ls or cat example.txt in this window.'\n"
], "example.sh", {type: "application/octet-stream"});
const textExample = new File(["C4 Sandbox\r\nHarmless text for manual inspection.\r\n"], "example.txt");
let selected, current, file, pending = false, refreshing = false, signedOut = false;
let sessions = [], events = [], position = null, generation = 0;
let uploadMiB = 0;
const dropLabel = () => "Drop here · Up to " + uploadMiB + " MiB";

async function api(path, options) {
  const response = await fetch("/api/sessions" + path, options);
  if (response.status === 401) {
    signedOut = true;
    select(null);
    sessions = [];
    history();
    throw Error("Your session expired. Reload the page to sign in.");
  }
  if (response.status === 404) throw Error("This report has expired or the service restarted.");
  if (!response.ok) {
    const text = await response.text();
    throw Error(text.startsWith("<") ? "Request failed (HTTP " + response.status + ")." : text);
  }
  return response.json();
}

function launchControls() {
  const disabled = pending || signedOut || !machine.profile();
  el("profile").disabled = el("advanced").disabled = el("demo").disabled = disabled;
  for (const id of ["interactive-engine", "cape-engine", "cape-profile", "cape-action", "cape-advanced"]) el(id).disabled = disabled;
  el("file").disabled = disabled;
  el("start").disabled = disabled || !file;
}

function choose(item) {
  if (!item || pending || !machine.profile()) return;
  const valid = item.size > 0 && item.size <= uploadMiB * 1024 * 1024;
  message(valid ? "" : "Choose a nonempty file up to " + uploadMiB + " MiB.");
  file = valid ? item : null;
  el("filename").textContent = item.name;
  el("filesize").textContent = bytes(item);
  launchControls();
  el("launch").elements.mode.value = "inspect";
  summary(null);
}

el("file").onchange = event => choose(event.target.files[0]);
for (const type of ["dragover", "dragleave", "drop"]) {
  el("drop").addEventListener(type, event => {
    event.preventDefault();
    el("drop").classList.toggle("drag", type === "dragover");
    if (type === "drop") choose(event.dataTransfer.files[0]);
  });
}
el("launch").onchange = () => summary(null);

function clearFile() {
  file = null;
  el("launch").elements.mode.value = "inspect";
  el("file").value = "";
  el("filename").textContent = cape.importing() ? "Choose report.json" : "Upload file";
  el("filesize").textContent = dropLabel();
}

async function submit(item, mode) {
  if (!item || !machine.profile() || pending || signedOut) return;
  pending = true;
  launchControls();
  message("");
  try {
    const query = new URLSearchParams({name: item.name, mode});
    const headers = {"Content-Type": "application/octet-stream", "X-C4-Environment": machine.revision};
    if (mode === "cape-submit") {
      query.set("profile", cape.environment().id);
      headers["X-C4-CAPE-Settings"] = JSON.stringify(cape.settings());
    } else if (mode !== "cape-import") {
      query.set("profile", machine.profile().id);
      for (const [key, value] of Object.entries(machine.settings())) query.set(key, value);
    }
    const job = await api("?" + query, {
      method: "POST", body: item, headers
    });
    clearFile();
    sessions.unshift(job);
    select(job.id);
    render(job);
  } catch (error) {
    message(error.message);
  } finally {
    pending = false;
    launchControls();
  }
}
el("launch").onsubmit = event => {
  event.preventDefault();
  submit(file, cape.selected ? cape.mode() : el("launch").elements.mode.value);
};
el("demo").onclick = async () => {
  if (!cape.selected) return machine.profile().modes.includes("shell") ? submit(example, "shell") : submit(textExample, "inspect");
  if (!cape.importing() || pending) return;
  const revision = generation;
  try {
    const response = await fetch("/static/cape-example.json");
    if (!response.ok || !response.headers.get("content-type")?.includes("application/json")) throw Error();
    const data = await response.blob();
    if (revision === generation && cape.importing()) submit(new File([data], "example-report.json"), "cape-import");
  } catch {
    message("Could not load the CAPEv2 example. Check your session and retry.");
  }
};

function summary(job) {
  el("strip").classList.remove("live");
  const running = job?.status === "running";
  const done = job && !active(job);
  const mode = job ? job.mode : cape.selected ? cape.mode() : el("launch").elements.mode.value;
  const guest = job || machine.profile();
  const vm = job?.settings || machine.settings();
  machine.capacity(job?.pool || (cape.selected ? "cape" : guest?.pool));
  el("guest-name").textContent = guest?.label || "";
  el("network-label").textContent = guest ? guest.network === "web" ? "Web" : "Offline" : "";
  el("network-label").title = guest?.connectivity || "";
  el("before-task").textContent = guest?.connectivity || "";
  el("console").dataset.state = job?.status || "ready";
  el("state").textContent = job ? stateLabel(job) : "Ready";
  el("strip").textContent = running ? "Interactive session" : done ? "Private report" : "Private analysis";
  el("name").textContent = job?.name || file?.name || "C4 Sandbox";
  el("name").title = job ? job.name + " · File details" : "C4 Sandbox";
  el("name").disabled = el("hash").disabled = el("details").disabled = !job;
  el("hash-label").textContent = job ? "SHA-256" : "Guest";
  el("hash").textContent = job?.sha256 || (vm ? machine.hardware(vm) : "");
  el("hash").title = job ? "Copy SHA-256 · " + job.sha256 : "";
  el("date-label").textContent = job ? "Start" : "Limit";
  el("created").textContent = job ? date(job) : uploadMiB ? uploadMiB + " MiB per file" : "";
  el("format").textContent = modes[mode];
  el("size").hidden = (job || file)?.size == null;
  el("size").textContent = job || file ? compactSize(job || file) : "";
  el("size").title = job || file ? bytes(job || file) : "";
  el("timer").textContent = running ? clock(job.remaining) : done ? clock(job.elapsed_ms / 1000) : clock(vm?.duration || 0);
  el("timer-label").textContent = running ? "Remaining" : done ? "Duration" : "Time limit";
  el("before-task").hidden = !!job;
  el("report").hidden = !job;
  if (job) el("report").href = "/api/sessions/" + job.id + "/report";
  else el("report").removeAttribute("href");
  const pcap = job?.pcap ? "/api/sessions/" + job.id + "/pcap" : null;
  for (const id of ["pcap", "pcap-save"]) {
    el(id).hidden = !pcap;
    if (pcap) el(id).href = pcap;
    else el(id).removeAttribute("href");
  }
  el("stop").hidden = !active(job);
  el("stop").title = "";
  el("stop").querySelector("span").textContent = job?.status === "queued" ? "Cancel" : "End session";
  el("restart").hidden = !done;
  el("truncated").hidden = !job?.truncated;
  for (const metric of ["cpu", "ram"]) {
    const value = job?.resources?.[metric];
    const meter = el(metric);
    meter.querySelector("strong").textContent = value === undefined ? "—" : value + "%";
    meter.querySelector("i").style.width = (value || 0) + "%";
    meter.style.setProperty("--meter", value >= 85 ? "#ef7169" : value >= 35 ? "#ddb055" : "var(--teal)");
    meter.title = (done ? "Last recorded guest " : "Guest ") + metric.toUpperCase();
  }
  cape.metadata(job, file);
}

function timeline() {
  const last = events.findLast(item => item.ms != null)?.ms || 0;
  const end = current?.pool === "cape" && !cape.viewing(current) ? last : Math.max(last, current?.elapsed_ms || 0);
  range(el("timeline"), end, position);
  el("timeline").setAttribute("aria-valuetext", stamp(position ?? end));
  el("latest").hidden = position === null;
  el("scrub-time").hidden = position === null;
  if (position !== null) {
    el("scrub-time").textContent = stamp(position);
    el("scrub-time").style.left = "clamp(0px, " + 100 * position / end + "% - 32px, 100% - 70px)";
  }
}

function seek(ms) {
  position = ms;
  timeline();
  if (current?.pool !== "cape" || cape.viewing(current)) viewer.review(position);
  analysis.render(position === null ? events : events.filter(event => event.ms != null && event.ms <= position));
}
el("timeline").oninput = event => {
  const input = event.target;
  seek(input.value === input.max ? null : Number(input.value));
};
el("latest").onclick = () => seek(null);

function render(job) {
  const added = job.events || [];
  if (cape.viewing(current) && !cape.viewing(job)) {
    viewer.reset();
    position = null;
    analysis.render(events);
  }
  if (job.reset_events) {
    el("drawer").close();
    position = null;
    events = [];
    analysis.reset("cape");
  }
  current = job;
  events.push(...added.map(describe));
  summary(job);
  if (job.pool === "cape" && !cape.viewing(job)) cape.show(job, events);
  else {
    if (cape.viewing(job)) cape.reset();
    viewer.update(job, position);
  }
  timeline();
  if (added.length && position === null) analysis.render(events);
}

function select(id) {
  generation++;
  el("drawer").close();
  viewer.reset(!!id);
  cape.reset();
  message("");
  selected = id;
  current = position = null;
  events = [];
  el("home").hidden = !!id;
  el("new").classList.toggle("current", !id);
  analysis.reset(id ? sessions.find(job => job.id === id)?.pool : cape.selected ? "cape" : machine.profile()?.pool);
  summary(null);
  timeline();
  history();
}

function openTask(id) {
  el("drawer").close();
  if (id !== selected) select(id);
  refresh();
}

async function end(job, startNew = false) {
  if (!job || pending) return;
  pending = true;
  el("stop").disabled = el("end-new").disabled = true;
  const revision = ++generation;
  try {
    if (job.id === selected) await viewer.sample(true);
    const stopped = await api("/" + job.id + "?after=" + (job.id === selected ? events.length : 0) +
      (job.cape?.live ? "&preview=1" : ""), {method: "DELETE"});
    sessions = sessions.map(item => item.id === job.id ? stopped : item);
    if (generation !== revision) return;
    if (startNew) select(null);
    else render(stopped);
    history();
  } catch (error) {
    message(error.message);
  } finally {
    pending = false;
    launchControls();
    el("stop").disabled = el("end-new").disabled = false;
  }
}

function newTask() {
  const task = sessions.find(active);
  if (!task) {
    select(null);
    return;
  }
  const remote = task.mode === "cape-submit" && !task.cape.managed && task.status !== "queued";
  el("active-note").textContent = remote ? cape.remoteNotice : "You already have a task in progress. End it before starting a new one.";
  el("end-new").textContent = remote ? "Stop tracking and start new task" : "End and start new task";
  dialog("active", "Task in progress");
}
el("new").onclick = el("return").onclick = el("restart").onclick = newTask;
el("upload").onclick = () => {
  newTask();
  if (!el("drawer").open) el("file").click();
};
el("stop").onclick = () => end(current);
el("resume").onclick = () => openTask(sessions.find(active)?.id || null);
el("end-new").onclick = () => end(sessions.find(active), true);

function history() {
  const query = el("history-search").value.toLowerCase().trim();
  const matches = sessions.filter(job => [job.name, job.label, job.sha256].join(" ").toLowerCase().includes(query));
  el("history").replaceChildren(...matches.map(job => {
    const row = button(job.name, () => openTask(job.id), node("strong", job.name), node("span", stateLabel(job)),
      node("time", date(job)), node("small", job.label + " · " + job.count + " events"));
    row.classList.toggle("current", job.id === selected);
    return row;
  }));
  if (!matches.length) el("history").append(node("p", query ? "No matching tasks." : "No tasks yet."));
  el("recent").replaceChildren(...sessions.slice(0, 3).map(job => {
    const row = button(job.name + " · " + stateLabel(job), () => openTask(job.id),
      icon(job.pool === "cape" ? "report" : "monitor"), node("span", job.name));
    row.classList.toggle("current", selected === job.id);
    return row;
  }));
}
el("past").onclick = () => {
  el("history-search").value = "";
  history();
  dialog("history", "Task history");
  el("history-search").focus();
};
el("history-search").oninput = history;
el("help").onclick = () => dialog("help", "C4 Sandbox help");

el("name").onclick = el("details").onclick = () => {
  if (current.pool === "cape") {
    const data = current.findings;
    describeList("file-info", {
      Filename: current.name, "SHA-256": current.sha256, Size: bytes(current),
      Source: current.telemetry.source, "CAPEv2 task": current.cape.task_id || "Pending", Environment: current.label,
      ...cape.describe(current.settings),
      Platform: data?.platform || "Unreported", "Reported package": data?.package || "Unreported",
      "Reported start": data?.started || "Unreported", "Collected by C4": date(current),
      Coverage: "Selected metadata. The original report and payloads are excluded from this export."
    });
  } else describeList("file-info", {
    Filename: current.name, "SHA-256": current.sha256, Size: bytes(current), Submitted: date(current),
    Environment: current.label + " · x86-64", Hardware: machine.hardware(current.settings),
    "Time limit": clock(current.settings.duration), Network: current.connectivity,
    Mode: modes[current.mode], Path: current.path, Coverage: current.coverage,
    Collector: current.telemetry.source + (current.telemetry.activity ? " · Events received" : " · No events received"),
    "Guest metrics": current.telemetry.resource_samples ? "Received" : "No samples received",
    "Capture notes": [
      current.telemetry.gap && "A telemetry gap was detected.",
      current.telemetry.unfinished && (current.telemetry.unfinished + " calls still in progress."),
      current.truncated && "The event limit was reached."
    ].filter(Boolean).join(" ") || "No gaps detected. A quiet run does not establish safety."
  });
  el("save").href = el("report").href;
  dialog("file", "File details");
};
el("hash").onclick = el("copy").onclick = () => {
  el("drawer").close();
  copy(current.sha256);
};

async function refresh() {
  if (refreshing || pending || signedOut) return;
  refreshing = true;
  const revision = generation;
  try {
    const data = await api("");
    if (revision !== generation || pending) return;
    uploadMiB = data.upload_mib;
    if (machine.sync(data, current)) {
      if (file) message("Guest settings changed. Review the environment and choose your file again.");
      cape.configure(data.cape, preserveFile => {
        if (!preserveFile) clearFile();
        machine.update();
        el("demo").title = "Run a harmless example";
        el("demo").querySelector("use").setAttribute("href", "/static/icons.svg#play");
        cape.updateDemo();
        if (!selected) {
          analysis.reset(cape.selected ? "cape" : machine.profile().pool);
          summary(null);
        }
        launchControls();
      });
      const age = data.retention % 60 ? data.retention + " sec" : data.retention / 60 + " min";
      el("report-retention").textContent = "Reports expire after " + age + " or a service restart. " +
        "The service keeps up to " + data.retained_reports + " completed reports across all operators.";
      el("truncated").textContent = "Capture limit reached. First " + data.event_limit.toLocaleString() + " events shown.";
      launchControls();
      if (!selected) summary(null);
    }
    if (!selected && cape.selected) machine.capacity("cape");
    const key = list => list.map(job => job.id + job.status + job.count).join(",");
    const changed = key(sessions) !== key(data.sessions);
    sessions = data.sessions;
    if (changed) history();
    if (selected && !sessions.some(job => job.id === selected)) {
      select(null);
      message("The report expired or the service restarted.");
      return;
    }
    const live = sessions.find(active);
    if (!selected && live) select(live.id);
    if (selected && (!current || active(current))) {
      const request = generation;
      const job = await api("/" + selected + "?after=" + events.length + (current?.cape?.live ? "&preview=1" : ""));
      if (request === generation && !pending) render(job);
    }
  } catch (error) {
    message(error.message);
  } finally {
    refreshing = false;
  }
}

select(null);
refresh();
setInterval(refresh, 1000);
window.addEventListener("pagehide", () => viewer.reset());
window.addEventListener("pageshow", event => { if (event.persisted) location.reload(); });
