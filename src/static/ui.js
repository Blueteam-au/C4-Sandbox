export const el = id => document.getElementById(id);

export function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}

export function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const use = document.createElementNS(svg.namespaceURI, "use");
  svg.classList.add("icon");
  svg.setAttribute("aria-hidden", "true");
  use.setAttribute("href", "/static/icons.svg#" + name);
  svg.append(use);
  return svg;
}

export function button(title, action, ...children) {
  const item = node("button");
  item.type = "button";
  item.title = title;
  item.onclick = action;
  item.append(...children);
  return item;
}

export function describeList(id, entries) {
  el(id).replaceChildren(...Object.entries(entries).flatMap(([term, value]) => [
    node("dt", term), node("dd", value)
  ]));
}

export function dialog(panel, title) {
  const drawer = el("drawer");
  for (const child of drawer.querySelectorAll("[id$=-panel]")) child.hidden = child.id !== panel + "-panel";
  drawer.classList.toggle("wide", panel === "process");
  el("panel-title").textContent = title;
  if (!drawer.open) drawer.showModal();
  drawer.scrollTop = 0;
}
el("close").onclick = () => el("drawer").close();

let dismiss;
export function message(text, success = false) {
  clearTimeout(dismiss);
  el("error").querySelector("span").textContent = text;
  el("error").classList.toggle("success", success);
  el("error").hidden = !text;
  if (success) dismiss = setTimeout(() => message(""), 2400);
}
el("error").querySelector("button").onclick = () => message("");

export async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    message("Copied to clipboard", true);
  } catch {
    message("Clipboard unavailable. Select the text to copy it manually.");
  }
}

export function clock(seconds) {
  return [Math.floor(seconds / 60), Math.floor(seconds % 60)].map(number => String(number).padStart(2, "0")).join(":");
}

export const stamp = ms => ms == null ? "—" : (ms / 1000).toFixed(3) + "s";

export function range(element, end, position, start = 0) {
  element.disabled = !end;
  element.min = start;
  element.max = end || 1;
  element.value = position ?? end;
  element.style.setProperty("--fill", 100 * (element.value - start) / (element.max - start) + "%");
}

export function pane(name) {
  el("console").dataset.pane = name;
  for (const tab of document.querySelectorAll("#mobile-tabs button")) tab.setAttribute("aria-pressed", tab.dataset.pane === name);
}
for (const tab of document.querySelectorAll("#mobile-tabs button")) tab.onclick = () => pane(tab.dataset.pane);
