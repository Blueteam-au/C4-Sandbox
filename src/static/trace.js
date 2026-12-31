// Keep the report intact. All grouping and display labels below are derived from its calls.
export const kinds = {file: "Files", network: "Network", process: "Processes", registry: "Registry", system: "System"};
export const sources = {
  debug: {all: "All events", process: "Processes", file: "Files", network: "Network", failed: "Failed"},
  network: {all: "All attempts", connect: "Connections", bind: "Binds", sendto: "Sends", failed: "Failed"},
  file: {all: "All files", open: "Write opens", create: "Create", move: "Rename", remove: "Remove", chmod: "Mode", failed: "Failed"}
};
export const windowsSources = {
  debug: {...sources.debug, failed: "Blocked"},
  network: {all: "All decisions", allowed: "Allowed", failed: "Blocked"},
  file: {all: "Audited workspace access"}
};
export const capeSources = {
  debug: {all: "All events", process: "Processes", registry: "Registry", system: "System", api: "API calls"},
  network: {all: "All traffic", dns: "DNS", http: "HTTP(S)", tcp: "TCP", udp: "UDP", domain: "Domains"},
  file: {all: "All files", read: "Read", write: "Write", remove: "Delete", artifact: "Artifacts", api: "API calls"}
};

export function describe(event) {
  const {detail, call, kind, child} = event;
  if (event.group) {
    return {...event, args: "", result: "Observed", level: "observed",
      important: kind === "network" || kind === "process" || ["write", "artifact", "remove"].includes(event.group)};
  }
  if (event.event_id) {
    const blocked = event.event_id === 5157;
    const group = kind === "network" ? "connect" : kind === "file" ? "open" : call;
    return {...event, group, args: "", result: blocked ? "Blocked" : event.event_id === 5156 ? "Allowed" : "Observed",
      level: blocked ? "failed" : "success", important: kind !== "process" || /\\sample\.bin$/i.test(event.target)};
  }
  const quoted = [...detail.matchAll(/"((?:\\.|[^"\\])*)"/g)].map(match => match[1]);
  const error = detail.match(/ = -1 ([A-Z0-9_]+)(?: \([^\n]*\))?$/)?.[1];
  const result = error || (/ = [0-9]+$/.test(detail) ? "Success" : "Unknown");
  const level = error ? "failed" : result === "Success" ? "success" : "pending";
  let target = "", group = call, args = "";
  if (kind === "network") {
    const port = detail.match(/htons\((\d+)\)/)?.[1];
    const address = detail.match(/(?:inet_addr\(|inet_pton\(AF_INET6, )"([^"]+)"/)?.[1];
    target = address?.includes(":") ? "[" + address + "]" : address || "";
    if (port) target += ":" + port;
  } else if (kind === "file") {
    target = quoted.join(" → ");
    if (call.startsWith("open")) group = "open";
    if (call.startsWith("mkdir") || call === "creat") group = "create";
    if (call.startsWith("rename")) group = "move";
    if (call.startsWith("unlink") || call === "rmdir") group = "remove";
  } else if (call.startsWith("execve")) {
    target = quoted[0] || "";
    args = quoted.slice(2).join(" ");
  } else if (child) {
    target = "PID " + child;
  }
  const important = !!error || kind === "network" || (kind === "file" && !target.startsWith("/dev/")) ||
    (kind === "process" && quoted.some(arg => /^(?:\.\/|\/home\/analyst\/)?sample$/.test(arg)));
  return {...event, target: target || "—", group, args, result, level, important};
}

export function matches(event, category) {
  if (category === "allowed") return event.event_id === 5156;
  if (category === "failed") return event.level === "failed";
  return category === "all" || category === event.kind || category === event.group;
}

export function groupEvents(events) {
  const groups = new Map();
  for (const event of events) {
    const key = JSON.stringify([event.call, event.target, event.result, event.mask]);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(event);
  }
  return Array.from(groups.values());
}

export function indexTrace(events) {
  const processes = new Map();
  const resources = {changes: new Map(), sockets: new Map()};
  function ensure(id, ms) {
    if (!processes.has(id)) {
      processes.set(id, {
        id, ms, path: "", name: "Process", args: "", parent: null, children: [],
        counts: {file: 0, network: 0, process: 0}, events: [], important: false
      });
    }
    return processes.get(id);
  }
  for (const event of events) {
    if (event.kind === "file" || event.kind === "network") {
      const map = event.kind === "file" ? resources.changes : resources.sockets;
      if (!map.has(event.target)) map.set(event.target, []);
      map.get(event.target).push(event);
    }
    if (event.pid == null) continue;
    const proc = ensure(event.pid, event.ms);
    proc.events.push(event);
    proc.counts[event.kind] = (proc.counts[event.kind] || 0) + 1;
    proc.important ||= event.important;
    if (event.child && event.child !== proc.id) {
      const child = ensure(event.child, event.ms);
      if (!child.parent) {
        child.parent = proc.id;
        proc.children.push(child);
      }
    }
    if (event.group === "start" || ((event.call.startsWith("execve") || event.event_id === 4688) && event.level === "success")) {
      proc.path = event.target;
      proc.name = proc.path.split(/[\\/]/).pop() || "Process";
      proc.args = event.args;
    }
  }
  // A report may list children before their parents. Ignore a link that closes a cycle.
  for (const event of events) {
    const proc = processes.get(event.pid), parent = processes.get(event.parent);
    if (!proc || !parent || proc.parent) continue;
    const seen = new Set();
    let ancestor = parent;
    while (ancestor && ancestor !== proc && !seen.has(ancestor)) {
      seen.add(ancestor);
      ancestor = processes.get(ancestor.parent);
    }
    if (ancestor) continue;
    proc.parent = parent.id;
    parent.children.push(proc);
  }
  // A fork may have no recorded exec. Leave its identity explicit in that case.
  for (const proc of processes.values()) {
    if (!proc.path && proc.parent) proc.name = "Fork of " + proc.parent;
  }
  return {events, processes, resources};
}

export function visiblePids(processes, query, important) {
  const visible = new Set();
  for (const proc of processes.values()) {
    if (important && !proc.important) continue;
    if (query && ![proc.id, proc.name, proc.path, proc.args].join(" ").toLowerCase().includes(query)) continue;
    let current = proc;
    while (current && !visible.has(current.id)) {
      visible.add(current.id);
      current = processes.get(current.parent);
    }
  }
  return visible;
}
