import RFB from "./novnc/core/rfb.js";
import {releaseCapture} from "./novnc/core/util/events.js";
import {clock, dialog, el, message} from "./ui.js";

const display = el("display");
const still = el("still");
const badge = el("desktop-badge");
let client, connected, disconnected, popup, job, cursor, badgeTimer, typing;
const frames = [];
let bytes = 0, recording = false, muted = false;

function notice(title, text, waiting = false) {
  el("notice-title").textContent = title;
  el("notice-text").textContent = text;
  el("loader").hidden = !waiting;
  el("screen-status").hidden = !title;
  el("screen").classList.toggle("placeholder", !!title);
}

function tip(label, text) {
  badge.querySelector("b").textContent = label;
  badge.querySelector("span").textContent = text;
  badge.hidden = false;
  clearTimeout(badgeTimer);
  badgeTimer = setTimeout(() => { badge.hidden = true; }, 7000);
}
badge.querySelector("button").onclick = () => {
  if (!still.hidden) muted = true;
  badge.hidden = true;
};

// Only one authenticated VNC stream is allowed. Move the existing viewer to the new window.
function restore() {
  const previous = popup;
  if (!previous) return;
  popup = null;
  releaseCapture();
  el("screen").prepend(display);
  if (!previous.closed) previous.close();
  refresh();
}

el("return-view").onclick = restore;
el("pop").onclick = () => {
  const canvas = display.querySelector("canvas");
  const [width, height] = job.settings?.resolution?.split("x") || [canvas.width, canvas.height];
  popup = window.open("", "_blank", "popup,width=" + width + ",height=" + height);
  if (!popup) {
    message("Allow pop-ups for this site to open the desktop separately.");
    return;
  }
  popup.document.title = "C4 Sandbox · Guest desktop";
  popup.document.body.style.cssText = "margin:0;overflow:hidden;background:#021c32;";
  const style = popup.document.createElement("style");
  style.textContent = "#display { width:100vw; height:100dvh; overflow:hidden }";
  popup.document.head.append(style);
  popup.document.body.append(display);
  // noVNC installs its mouse capture listener on the window that loaded the module.
  popup.addEventListener("mouseup", releaseCapture, true);
  popup.addEventListener("pagehide", restore, {once: true});
  refresh();
  client.focus();
};
el("full").onclick = () => display.requestFullscreen().catch(error => message(error.message));
el("paste").onclick = () => {
  dialog("text", "Send text");
  el("text").value = "";
  el("text").focus();
};

// QEMU maps each printable keysym to a physical key. Its US guest layout also
// needs explicit modifiers for capital letters and shifted punctuation.
async function typeLine(rfb, line) {
  const token = {};
  typing = token;
  refresh();
  for (const character of line) {
    if (typing !== token || client !== rfb || rfb.viewOnly) return;
    const shift = /[A-Z~!@#$%^&*()_+{}|:"<>?]/.test(character);
    if (shift) rfb.sendKey(0xffe1, "ShiftLeft", true);
    rfb.sendKey(character.charCodeAt(0));
    if (shift) rfb.sendKey(0xffe1, "ShiftLeft", false);
    await new Promise(resolve => setTimeout(resolve, 22));
  }
  if (typing !== token) return;
  typing = null;
  refresh();
  if (client === rfb && !rfb.viewOnly) rfb.focus();
}

el("text-panel").onsubmit = event => {
  event.preventDefault();
  const input = el("text");
  if (!/^[ -~]{1,256}$/.test(input.value)) {
    input.setCustomValidity("Enter up to 256 printable ASCII characters.");
    input.reportValidity();
    return;
  }
  el("drawer").close();
  if (!connected || client.viewOnly) return;
  // Send key events to the focused guest window. Never submit the line.
  typeLine(client, input.value);
  input.value = "";
};
el("text").oninput = event => event.target.setCustomValidity("");

function download(blob) {
  if (!blob) return;
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.download = "c4-desktop-" + Date.now() + (blob.type === "image/webp" ? ".webp" : ".png");
  link.href = url;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}

el("capture").onclick = () => {
  if (!still.hidden) download(frameAtCursor()?.blob);
  else if (connected) client.toBlob(download, "image/png");
};

// Compressed local samples are for review only. Never store them on the server or in reports.
function frameAtCursor() {
  return cursor === null ? frames.at(-1) : frames.findLast(frame => frame.ms <= cursor);
}

function showFrame(frame) {
  clearTimeout(badgeTimer);
  if (still.src !== frame.url) still.src = frame.url;
  badge.querySelector("b").textContent = clock(frame.ms / 1000);
  badge.querySelector("span").textContent = job.status === "running" ?
    "Reviewing · Select Latest to resume control" : "Local preview · Move to review, click to select";
  badge.hidden = muted;
}

function discard() {
  const frame = frames.shift();
  bytes -= frame.blob.size;
  URL.revokeObjectURL(frame.url);
}

export async function sample(force = false) {
  if (!connected || !job || (recording && !force)) return;
  const ms = job.elapsed_ms;
  if (!force && frames.length && ms - frames.at(-1).ms < 3000) return;
  const source = client;
  recording = true;
  try {
    const blob = await new Promise(resolve => source.toBlob(resolve, "image/webp", .78));
    if (!blob || source !== client || ms < (frames.at(-1)?.ms ?? 0)) return;
    frames.push({ms, blob, url: URL.createObjectURL(blob)});
    bytes += blob.size;
    while (frames.length > 100 || bytes > 16 * 1024 * 1024) discard();
  } finally {
    recording = false;
  }
}

function disconnect() {
  const previous = client;
  connected = false;
  client = null;
  if (popup) restore();
  releaseCapture();
  if (document.fullscreenElement === display) document.exitFullscreen().catch(() => {});
  previous?.disconnect();
  display.replaceChildren();
}

export function reset(loading = false) {
  job = cursor = null;
  disconnected = muted = false;
  disconnect();
  while (frames.length) discard();
  still.removeAttribute("src");
  el("hint").textContent = "";
  el("text").value = "";
  refresh();
  if (loading) notice("Opening task", "Loading the report…", true);
}

function connect() {
  if (client || job?.status !== "running") return;
  disconnected = false;
  el("hint").textContent = "Connecting to the desktop…";
  const rfb = new RFB(display, "wss://" + location.host + "/api/sessions/" + job.id + "/desktop");
  client = rfb;
  rfb.scaleViewport = true;
  rfb.background = "#021c32";
  rfb.addEventListener("connect", () => {
    if (rfb !== client) return;
    connected = true;
    el("hint").textContent = job.pool === "cape" ?
      "Click inside the desktop to type. Stop tracking closes this view while CAPEv2 continues." :
      "Click inside the desktop to type. Use End session to stop the guest.";
    tip("Interactive", "Click inside the desktop to type");
    refresh();
  });
  rfb.addEventListener("disconnect", () => {
    if (rfb !== client) return;
    client = null;
    connected = false;
    disconnected = true;
    if (popup) restore();
    el("hint").textContent = "Desktop disconnected. Close any other viewer before reconnecting.";
    refresh();
  });
  refresh();
}
el("connect").onclick = connect;

function refresh() {
  const status = job?.status;
  const running = status === "running";
  const reviewing = cursor !== null;
  const done = job && !running && !["queued", "booting"].includes(status);
  const frame = (done || reviewing) && frameAtCursor();
  const wasReviewing = !still.hidden;
  if (client && client.viewOnly !== reviewing) client.viewOnly = reviewing;
  if (reviewing || !connected) typing = null;
  display.inert = reviewing || !!typing;
  still.hidden = !frame;
  el("capture").disabled = !frame && (!connected || reviewing);
  el("pop").disabled = el("paste").disabled = !connected || reviewing || !!popup || !!typing;
  el("full").disabled = !document.fullscreenEnabled || el("pop").disabled;
  el("connect").hidden = !running || !disconnected || reviewing;
  el("return").hidden = !done || !!frame;
  el("return-view").hidden = !popup;
  if (!connected || reviewing || popup || wasReviewing) badge.hidden = true;
  notice("", "");
  if (!job) return;
  if (frame) {
    showFrame(frame);
  } else if (reviewing) {
    notice("No desktop frame at this time", "The event log is filtered to the selected time. Select Latest to return.");
  } else if (popup) {
    notice("Desktop in a separate window", "Return the controls to this tab at any time.");
  } else if (status === "queued") {
    notice("Queued" + (job.position ? " · #" + job.position : ""), "Waiting for " + job.label +
      ". Your " + clock(job.settings.duration) + " timer starts when the guest is ready.", true);
  } else if (status === "booting") {
    notice("Starting " + job.label, "Preparing your isolated desktop…", true);
  } else if (running && disconnected) {
    notice("Desktop disconnected", "Close any other viewer before reconnecting.");
  } else if (running && !connected) {
    notice("Connecting to the desktop", "The guest is ready.", true);
  } else if (done) {
    notice(status === "failed" ? "Session failed" : "Session ended",
      "You can still inspect captured events and download this report.");
  }
}

export function update(summary, position) {
  const ended = job?.status === "running" && summary.status !== "running";
  job = summary;
  cursor = position;
  if (ended) {
    disconnect();
    el("hint").textContent = "Session ended.";
  }
  if (job.status === "running" && !client && !disconnected) connect();
  if (connected) sample();
  refresh();
}

export function review(position) {
  cursor = position;
  if (popup && position !== null) restore();
  refresh();
}

function preview(event) {
  const fraction = Math.max(0, Math.min(1, event.offsetX / still.clientWidth));
  return frames[Math.round((frames.length - 1) * fraction)];
}
still.onpointermove = event => {
  if (job && job.status !== "running" && frames.length) showFrame(preview(event));
};
still.onpointerleave = () => {
  const frame = frameAtCursor();
  if (frame) showFrame(frame);
};
still.onclick = event => {
  if (!job || job.status === "running" || !frames.length) return;
  const slider = el("timeline");
  slider.value = preview(event).ms;
  slider.dispatchEvent(new Event("input"));
};
