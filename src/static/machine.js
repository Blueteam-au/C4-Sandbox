import {dialog, el, message} from "./ui.js";

const selector = el("profile");
const panel = el("vm-panel");
const drafts = new Map();
const key = id => "c4.sandbox.vm.v1." + id;
export const format = {
  vcpus: n => n + (n === 1 ? " vCPU" : " vCPUs"),
  memory_mib: n => n % 256 ? n + " MiB" : n / 1024 + " GiB",
  resolution: value => value.replace("x", " × "),
  duration: n => n % 60 ? n + " sec" : n / 60 + " min"
};
let catalog, pools = {};
export let revision;

export const hardware = vm => [format.vcpus(vm.vcpus), format.memory_mib(vm.memory_mib),
  format.resolution(vm.resolution)].join(" · ");
export const profile = () => catalog?.find(item => item.id === selector.value);
export const settings = () => drafts.get(selector.value)?.values;

function load(item) {
  let saved;
  try {
    saved = JSON.parse(localStorage.getItem(key(item.id)));
  } catch { /* Storage is optional. */ }
  const values = {};
  for (const [field, choices] of Object.entries(item.choices)) {
    values[field] = choices.includes(saved?.[field]) ? saved[field] : choices[0];
  }
  return {values, remember: !!saved};
}

export function capacity(pool) {
  const stats = pools[pool];
  if (!stats) return;
  const free = stats.workers - stats.busy;
  const name = pool === "cape" ? "CAPEv2" : pool === "windows" ? "Windows" : "Linux";
  const slots = stats.workers ? free + " of " + stats.workers + " " + name +
    (stats.workers === 1 ? " worker free" : " workers free") : "Waiting for " + name + " workers";
  el("capacity").textContent = slots + " · " + stats.queued + " queued";
  el("capacity").classList.toggle("busy", !free);
}

export function update() {
  const item = profile();
  const vm = settings();
  el("vm-policy").textContent = item.network === "web" ? "Public web access" : item.connectivity;
  el("vm-policy").title = item.connectivity;
  el("vm-limit").textContent = format.duration(vm.duration);
  el("advanced").title = hardware(vm);
  el("advanced").classList.toggle("custom", Object.entries(vm).some(([k,v]) => item.choices[k][0] !== v));
  for (const input of el("launch").elements.mode) {
    input.disabled = !item.modes.includes(input.value);
    input.parentElement.hidden = input.disabled;
  }
  const script = item.modes.includes("shell");
  el("demo").querySelector("strong").textContent = script ? "Run example" : "Open example";
  el("demo").querySelector("span").textContent = script ? "Harmless Bash script" : "Harmless text file";
  capacity(item.pool);
}

export function sync(data, job) {
  pools = data.pools;
  const changed = !catalog || revision !== data.config_revision;
  if (changed) {
    const previous = selector.value;
    if (catalog && !panel.hidden) el("drawer").close();
    catalog = data.profiles;
    revision = data.config_revision;
    drafts.clear();
    selector.replaceChildren(...catalog.map(item => new Option(item.label, item.id)));
    for (const item of catalog) drafts.set(item.id, load(item));
    selector.value = drafts.has(previous) ? previous : data.default_profile;
    el("launch").elements.mode.value = "inspect";
    update();
  }
  capacity(job?.pool || profile().pool);
  return changed;
}

selector.onchange = () => {
  el("launch").elements.mode.value = "inspect";
  update();
};

el("advanced").onclick = () => {
  const item = profile();
  el("vm-title").textContent = item.label + " · x86-64";
  el("vm-network").textContent = item.connectivity + " · " + item.path;
  el("vm-coverage").textContent = item.coverage;
  el("remember-vm").checked = drafts.get(item.id).remember;
  for (const [field, choices] of Object.entries(item.choices)) {
    const select = panel.elements[field];
    select.replaceChildren(...choices.map(value => new Option(format[field](value), value)));
    select.value = settings()[field];
    select.disabled = choices.length === 1;
  }
  dialog("vm", "Virtual machine settings");
  (panel.querySelector("select:enabled") || el("remember-vm")).focus();
};
el("vm-cancel").onclick = () => el("drawer").close();
el("defaults").onclick = () => {
  for (const select of panel.querySelectorAll("select")) select.selectedIndex = 0;
  el("remember-vm").checked = false;
};
panel.onsubmit = event => {
  event.preventDefault();
  const item = profile();
  const remember = el("remember-vm").checked;
  const values = {};
  for (const [field, choices] of Object.entries(item.choices)) {
    values[field] = choices[panel.elements[field].selectedIndex];
  }
  drafts.set(item.id, {values, remember});
  try {
    if (remember) localStorage.setItem(key(item.id), JSON.stringify(values));
    else localStorage.removeItem(key(item.id));
  } catch {
    message("Browser storage is unavailable. Settings apply in this tab only.");
  }
  update();
  el("drawer").close();
  el("launch").dispatchEvent(new Event("change"));
};
