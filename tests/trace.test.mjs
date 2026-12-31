import assert from "node:assert/strict";
import {test} from "node:test";
import {describe, groupEvents, indexTrace, matches, visiblePids} from "../src/static/trace.js";

function call(pid, kind, detail, extra = {}) {
  return describe({ms: 100, pid, kind, call: detail.split("(")[0], detail, ...extra});
}

test("Windows audit rows describe permitted and blocked connections without claiming a successful request", () => {
  const events = [
    {pid: 10, event_id: 4688, parent: 0, kind: "process", target: "C:\\Windows\\explorer.exe"},
    {pid: 12, event_id: 4688, parent: 10, kind: "process", target: "C:\\Windows\\notepad.exe"},
    {pid: 12, event_id: 4663, kind: "file", target: "C:\\Sandbox\\notes.txt"},
    {pid: 12, event_id: 5156, kind: "network", target: "192.0.2.1:443"},
    {pid: 12, event_id: 5157, kind: "network", target: "192.0.2.1:8080"}
  ].map((event, ms) => describe({...event, ms, call: "Windows audit"}));
  const trace = indexTrace(events);
  assert.equal(trace.processes.get(12).name, "notepad.exe");
  assert.equal(trace.processes.get(12).parent, 10);
  assert.equal(trace.processes.get(10).children[0], trace.processes.get(12));
  assert.equal(trace.processes.get(10).children[0].name, "notepad.exe");
  assert.equal(events[3].result, "Allowed");
  assert.equal(events[4].result, "Blocked");
  assert.equal(matches(events[3], "connect"), true);
  assert.equal(matches(events[3], "allowed"), true);
  assert.equal(matches(events[4], "allowed"), false);
  assert.equal(groupEvents([{...events[2], mask: "0x2"}, {...events[2], mask: "0x4"}]).length, 2);
  assert.equal(matches(events[4], "failed"), true);
  assert.equal(trace.resources.changes.get("C:\\Sandbox\\notes.txt").length, 1);
});

test("connection attempts keep their address, outcome and raw call", () => {
  const failure = call(14, "network", 'connect(3, {sa_family=AF_INET, sin_port=htons(9), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 ECONNREFUSED (Connection refused)');
  assert.equal(failure.target, "127.0.0.1:9");
  assert.equal(failure.result, "ECONNREFUSED");
  assert.ok(matches(failure, "connect") && matches(failure, "failed") && failure.important);
  assert.match(failure.detail, /Connection refused/);
  const local = call(14, "network", 'bind(3, {sa_family=AF_INET6, sin6_port=htons(8080), inet_pton(AF_INET6, "::1", &sin6_addr)}, 28) = 0');
  assert.equal(local.target, "[::1]:8080");
  assert.ok(matches(local, "bind") && !matches(local, "failed"));
  assert.equal(indexTrace([failure, local]).resources.sockets.size, 2);
});

test("file labels preserve escaped quotes, arrows and grouped targets", () => {
  const open = call(12, "file", 'openat(AT_FDCWD, "a\\"b.txt", O_CREAT|O_WRONLY, 0644) = 3');
  assert.equal(open.target, 'a\\"b.txt');
  assert.equal(open.level, "success");
  assert.ok(matches(open, "file") && matches(open, "open"));
  assert.equal(indexTrace([open, open]).resources.changes.get(open.target).length, 2);
  const move = call(12, "file", 'rename("one", "two") = 0');
  assert.equal(move.target, "one → two");
  assert.ok(matches(move, "move"));
  assert.equal(call(12, "file", 'unlink("/dev/null") = 0').important, false);
  assert.equal(call(12, "file", 'unlink("/dev/null") = -1 EPERM (Operation not permitted)').important, true);
});

test("failed and incomplete launches do not replace the last observed executable", () => {
  const parent = call(1, "process", 'execve("/bin/bash", ["bash", "./sample"], 0x123) = 0');
  const failed = call(1, "process", 'execve("/missing", ["missing"], 0x123) = -1 ENOENT (No such file or directory)');
  const unknown = call(1, "process", 'execve("/path", ["abc", "long argument"');
  const {processes} = indexTrace([parent, failed, unknown]);
  assert.equal(processes.get(1).name, "bash");
  assert.equal(processes.get(1).args, "./sample");
  assert.equal(processes.get(1).counts.process, 3);
  assert.equal(unknown.level, "pending");
  assert.ok(parent.important);
});

test("process search and importance include ancestors while hiding unrelated forks", () => {
  const events = [
    call(1, "process", "clone(...) = 2", {child: 2}),
    call(1, "process", "fork() = 4", {child: 4}),
    call(3, "process", 'execve("/bin/touch", ["touch", "notes.txt"], 0x123) = 0'),
    call(2, "process", "clone(...) = 3", {child: 3}),
    call(3, "file", 'open("notes.txt", O_WRONLY) = 3')
  ];
  const {processes} = indexTrace(events);
  assert.equal(processes.get(2).children[0].id, 3);
  assert.equal(processes.get(3).counts.file, 1);
  for (const query of ["touch", "notes.txt", "3", ""]) {
    assert.deepEqual(visiblePids(processes, query, true), new Set([1, 2, 3]));
  }
  assert.deepEqual(visiblePids(processes, "", false), new Set([1, 2, 3, 4]));
  assert.equal(indexTrace(events.slice(0, 2)).processes.has(3), false);
});

test("grouping combines repeated operations without hiding different outcomes or losing time", () => {
  const open = call(3, "file", 'open("notes.txt", O_WRONLY) = 3');
  const failed = call(3, "file", 'open("notes.txt", O_WRONLY) = -1 EACCES (Permission denied)');
  const remove = call(3, "file", 'unlink("notes.txt") = 0');
  const later = {...open, ms: 180};
  assert.deepEqual(groupEvents([open, failed, later, remove]), [[open, later], [failed], [remove]]);
});

test("CAPEv2 summary activity remains unattributed and does not imply success", () => {
  const request = describe({kind: "network", group: "http", call: "HTTP GET", target: "example.com/", http_status: 200});
  assert.equal(request.result, "HTTP 200");
  const dns = describe({kind: "network", group: "dns", call: "DNS", target: "example.com", pid: null, ms: null});
  const key = describe({kind: "registry", group: "write", call: "Write key", target: "HKCU", pid: null, ms: null});
  const trace = indexTrace([dns, key]);
  assert.equal(trace.processes.size, 0);
  assert.deepEqual(trace.resources.sockets.get("example.com"), [dns]);
  assert.equal(dns.ms, null);
  assert.equal(dns.result, "Observed");
  assert.equal(matches(dns, "allowed"), false);
  assert.equal(matches(dns, "dns"), true);
  assert.equal(matches(dns, "network"), true);
  assert.equal(matches(key, "registry"), true);
  assert.equal(matches(key, "file"), false);
});

test("Live CAPEv2 forks cannot create a cycle when process IDs repeat", () => {
  const fork = (pid, child) => describe({pid, child, kind: "process", group: "fork", call: "clone", ms: 1});
  const {processes} = indexTrace([fork(1, 2), fork(2, 3), fork(3, 1)]);
  assert.equal(processes.get(1).parent, null);
  assert.equal(processes.get(2).parent, 1);
  assert.equal(processes.get(3).parent, 2);
  assert.equal(processes.get(3).children.length, 0);
});

test("CAPEv2 processes link in either order without cycles or invented parents", () => {
  const process = (pid, parent, target) =>
    describe({pid, parent, kind: "process", group: "start", call: "Process", target, ms: null});
  const activity = describe({kind: "registry", group: "api", call: "RegOpenKey", target: "HKCU", pid: 12, ms: 15});
  const {processes} = indexTrace([activity, process(12, 10, "C:\\example\\reader.exe"),
    process(10, 12, "desktop.exe"), process(20, 999, "other.exe")]);
  assert.equal(processes.get(12).name, "reader.exe");
  assert.equal(processes.get(12).parent, 10);
  assert.equal(processes.get(10).parent, null);
  assert.equal(processes.get(10).children[0], processes.get(12));
  assert.equal(processes.get(12).counts.registry, 1);
  assert.equal(matches(activity, "api"), true);
  assert.equal(processes.has(999), false);
  assert.deepEqual(visiblePids(processes, "reader", false), new Set([12, 10]));
});
