"""Incremental, display-only projection of one CAPE Linux task's own evidence."""

from collections import OrderedDict
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import stat
import struct
from urllib.parse import urlsplit

import dpkt


LINE = re.compile(r"^\s*(?:\[pid\s+)?([0-9]{1,9})\]?\s+[0-9:]{8}\.[0-9]+\s+(.*)$")
CALL = re.compile(r"^([a-z0-9_]+)\((.*)\)\s+=\s+(-?[0-9]{1,16})(?:\s.*)?$")
QUOTED = re.compile(r'"((?:[^"\\]|\\.){1,512})"')
CONNECT = re.compile(r'sin_port=htons\(([0-9]{1,5})\), sin_addr=inet_addr\("([.0-9]{7,15})"\)')
LIMIT = 8192
BLOCK = 65536
DNS_TYPES = {1: "A", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}


def event(kind, group, call, target, **extra):
    text = "".join(c if c.isprintable() else " " for c in target[:320]).strip()
    if text:
        return dict(kind=kind, group=group, call=call, target=text, **extra)


def remember(cache, key, value):
    cache[key] = value
    cache.move_to_end(key)
    if len(cache) > 1024:
        cache.popitem(last=False)


class Trace:
    def __init__(self):
        self.files = OrderedDict()
        self.pending = OrderedDict()

    def parse(self, line):
        match = LINE.match(line)
        if not match:
            return
        pid, raw = int(match[1]), match[2]
        if raw.startswith(("+++ exited with ", "+++ killed by ")):
            self.files = OrderedDict((key, value) for key, value in self.files.items() if key[0] != pid)
            self.pending.pop(pid, None)
            return event("process", "exit", "Exit", f"PID {pid}", pid=pid)
        # Retain only calls we use. Never send argv, raw syscall lines or return strings.
        if raw.endswith("<unfinished ...>"):
            remember(self.pending, pid, raw.removesuffix("<unfinished ...>").rstrip())
            return
        if resumed := re.match(r"<\.\.\. ([a-z0-9_]+) resumed>", raw):
            prefix = self.pending.pop(pid, "")
            if not prefix.startswith(resumed[1] + "("):
                return
            raw = prefix + raw[resumed.end():]
        match = CALL.match(raw)
        if not match:
            return
        name, args, result = match[1], match[2], int(match[3])
        if name == "connect":
            address = CONNECT.search(args)
            if address and 0 < int(address[1]) <= 65535:
                return event("network", "connect", "connect", f"{IPv4Address(address[2])}:{address[1]}", pid=pid)
        if result < 0:
            return
        if name in ("clone", "clone3", "vfork", "fork") and 0 < result < 2**32:
            return event("process", "fork", name, f"PID {result}", pid=pid, child=result)
        if name in ("close", "read", "write"):
            key = (pid, args.split(",", 1)[0])
            if name == "close":
                self.files.pop(key, None)
            elif result > 0 and key in self.files:
                return event("file", name, name, self.files[key], pid=pid)
            return
        if name not in {"execve", "execveat", "open", "openat", "openat2", "creat", "rename", "renameat",
                        "renameat2", "mkdir", "mkdirat", "unlink", "unlinkat", "rmdir", "chmod", "fchmodat"}:
            return
        if name in ("open", "openat", "openat2", "creat"):
            self.files.pop((pid, str(result)), None)
        # Match the pathname in its own position. An empty execveat path can
        # otherwise turn an argv string into an apparent executable name.
        start = args.find(", ") + 2 if name in {
            "execveat", "openat", "openat2", "mkdirat", "renameat", "renameat2", "unlinkat", "fchmodat"
        } else 0
        path = QUOTED.match(args, start)
        if path is None:
            return
        target = path[1]
        if name.startswith("execve"):
            return event("process", "start", name, target, pid=pid)
        if name in ("open", "openat", "openat2", "creat"):
            remember(self.files, (pid, str(result)), target)
            if name != "creat" and not re.search(r"O_(WRONLY|RDWR|CREAT|TRUNC)", args[path.end():]):
                return
        elif name.startswith("rename"):
            dest = QUOTED.search(args, path.end())
            if not dest:
                return
            target += " → " + dest[1]
        group = "remove" if name in ("unlink", "unlinkat", "rmdir") else "api"
        return event("file", group, name, target, pid=pid)


class Packets:
    """Read classic Ethernet PCAP incrementally. Never infer a process from an address."""

    def __init__(self, guest, ports):
        self.guest = IPv4Address(guest)
        self.ports = set(ports)
        self.buffer = bytearray()
        self.order = None

    def feed(self, data):
        self.buffer.extend(data)
        if self.order is None:
            if len(self.buffer) < 24:
                return
            self.order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
                          b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(bytes(self.buffer[:4]))
            if not self.order or struct.unpack_from(self.order + "I", self.buffer, 20)[0] != 1:
                raise ValueError("Unsupported PCAP format")
            del self.buffer[:24]
        while len(self.buffer) >= 16:
            size = struct.unpack_from(self.order + "I", self.buffer, 8)[0]
            if not 0 < size <= 262144:
                raise ValueError("Invalid record length")
            if len(self.buffer) < 16 + size:
                return
            raw = bytes(self.buffer[16:size + 16])
            del self.buffer[:size + 16]
            try:
                row = self.packet(raw)
            except (dpkt.UnpackError, ValueError, IndexError, struct.error, RecursionError):
                continue
            if row:
                yield row

    def packet(self, raw):
        ip = dpkt.ethernet.Ethernet(raw).data
        if not isinstance(ip, dpkt.ip.IP):
            return
        packet = ip.data
        outgoing = self.guest.packed == ip.src
        if not outgoing and self.guest.packed != ip.dst:
            return
        if isinstance(packet, dpkt.udp.UDP) and outgoing and packet.dport == 53 and len(packet.data) <= 4096:
            dns = dpkt.dns.DNS(packet.data)
            if not dns.qr and dns.qd:
                question = dns.qd[0]
                return event("network", "dns", f"DNS {DNS_TYPES.get(question.type, question.type)}", question.name)
        if not isinstance(packet, dpkt.tcp.TCP):
            return
        if outgoing and packet.flags & dpkt.tcp.TH_SYN and not packet.flags & dpkt.tcp.TH_ACK:
            return event("network", "tcp", "TCP SYN", f"{IPv4Address(ip.dst)}:{packet.dport}")
        if (packet.dport if outgoing else packet.sport) not in self.ports:
            return
        lines = packet.data[:8192].split(b"\r\n")
        if not outgoing:
            response = re.match(rb"HTTP/1\.[01] ([1-5][0-9]{2})\b", lines[0])
            if response:
                return event("network", "http", "HTTP response", f"{IPv4Address(ip.src)}:{packet.sport}",
                             http_status=int(response[1]))
            return
        request = re.fullmatch(rb"(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) (/[^ ]*) HTTP/1\.[01]", lines[0])
        if not request:
            return
        for header in lines[1:]:
            if not header:
                break
            if header.lower().startswith(b"host:"):
                host = header[5:].strip().decode("ascii")
                if re.fullmatch(r"[a-zA-Z0-9.-]+(?::[0-9]{1,5})?", host):
                    path = urlsplit(request[2].decode("ascii")).path
                    return event("network", "http", "HTTP " + request[1].decode(), host + path)
                break


def artifact(line):
    data = json.loads(line)
    if not isinstance(data, dict) or not isinstance(data.get("path"), str):
        return
    if re.fullmatch(r"files/[0-9a-f]{64}", data["path"]):
        source = data.get("filepath")
        name = Path(source).name if isinstance(source, str) and source else data["path"][6:]
        return event("file", "artifact", "Dropped file", name)


class Evidence:
    """Follow the same open file across CAPE's final atomic rename. Bound memory on malformed input."""

    def __init__(self, directory, guest, http_ports):
        self.directory = directory
        self.trace = Trace()
        self.packets = Packets(guest, http_ports)
        self.opened = {}
        self.disabled = set()
        self.partial = {}
        self.gap = False
        self.backlog = False

    def close(self):
        for stream in self.opened.values():
            stream.close()

    def read(self, name):
        if name not in self.opened:
            path = self.directory / name
            if name == "logs/strace.log":
                if path.parent.is_symlink():
                    raise ValueError("Invalid logs directory")
                path = next(path.parent.glob(".c4_trace_*"), path)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                raise ValueError("Expected regular file")
            self.opened[name] = os.fdopen(fd, "rb", buffering=0)
        return self.opened[name].read(BLOCK)

    def poll(self):
        rows = []
        self.backlog = False
        for name, parse in (("logs/strace.log", self.trace.parse), ("files.json", artifact), ("dump.pcap", None)):
            if name in self.disabled:
                continue
            try:
                block = self.read(name)
                if not block:
                    continue
                self.backlog |= len(block) == BLOCK
                if parse is None:
                    rows.extend(self.packets.feed(block))
                    continue
                chunks = (self.partial.get(name, b"") + block).split(b"\n")
                tail = chunks.pop()
                self.partial[name] = tail[:LIMIT + 1]
                for line in chunks:
                    if len(line) > LIMIT:
                        self.gap = True
                        continue
                    try:
                        row = parse(line.decode("utf-8", "replace"))
                    except (ValueError, RecursionError):
                        self.gap = True
                        continue
                    if row:
                        rows.append(row)
            except FileNotFoundError:
                continue
            except (OSError, ValueError):
                self.disabled.add(name)
                self.gap = True
        return rows
