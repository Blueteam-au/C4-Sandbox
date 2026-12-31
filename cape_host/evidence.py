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


def _bson_cstring(data, offset, limit):
    end = data.find(b"\0", offset, limit)
    if end < 0:
        raise ValueError("Unterminated BSON string")
    return data[offset:end].decode("utf-8", "replace"), end + 1


def _bson_string(data, offset, limit):
    if offset + 4 > limit:
        raise ValueError("Truncated BSON string length")
    size = struct.unpack_from("<i", data, offset)[0]
    offset += 4
    if size < 1 or offset + size > limit or data[offset + size - 1] != 0:
        raise ValueError("Invalid BSON string")
    return data[offset:offset + size - 1].decode("utf-8", "replace"), offset + size


def _bson_value(kind, data, offset, limit, depth):
    if kind == 0x01:
        if offset + 8 > limit:
            raise ValueError("Truncated BSON double")
        return struct.unpack_from("<d", data, offset)[0], offset + 8
    if kind == 0x02:
        return _bson_string(data, offset, limit)
    if kind in (0x03, 0x04):
        document, end = _bson_document(data, offset, limit, depth + 1)
        if kind == 0x03:
            return document, end
        try:
            values = [document[key] for key in sorted(document, key=int)]
        except ValueError:
            values = list(document.values())
        return values, end
    if kind == 0x05:
        if offset + 5 > limit:
            raise ValueError("Truncated BSON binary")
        size = struct.unpack_from("<i", data, offset)[0]
        if size < 0 or offset + 5 + size > limit:
            raise ValueError("Invalid BSON binary")
        return bytes(data[offset + 5:offset + 5 + size]), offset + 5 + size
    if kind in (0x06, 0x0A, 0x7F, 0xFF):
        return None, offset
    if kind == 0x07:
        if offset + 12 > limit:
            raise ValueError("Truncated BSON ObjectId")
        return bytes(data[offset:offset + 12]), offset + 12
    if kind == 0x08:
        if offset + 1 > limit:
            raise ValueError("Truncated BSON boolean")
        return data[offset] != 0, offset + 1
    if kind in (0x09, 0x11, 0x12):
        if offset + 8 > limit:
            raise ValueError("Truncated BSON integer")
        return struct.unpack_from("<q", data, offset)[0], offset + 8
    if kind == 0x0B:
        _, offset = _bson_cstring(data, offset, limit)
        _, offset = _bson_cstring(data, offset, limit)
        return None, offset
    if kind == 0x0C:
        _, offset = _bson_string(data, offset, limit)
        if offset + 12 > limit:
            raise ValueError("Truncated BSON pointer")
        return None, offset + 12
    if kind in (0x0D, 0x0E):
        return _bson_string(data, offset, limit)
    if kind == 0x0F:
        if offset + 4 > limit:
            raise ValueError("Truncated BSON code scope")
        size = struct.unpack_from("<i", data, offset)[0]
        if size < 4 or offset + size > limit:
            raise ValueError("Invalid BSON code scope")
        end = offset + size
        _, offset = _bson_string(data, offset + 4, end)
        _, offset = _bson_document(data, offset, end, depth + 1)
        return None, end
    if kind == 0x10:
        if offset + 4 > limit:
            raise ValueError("Truncated BSON int32")
        return struct.unpack_from("<i", data, offset)[0], offset + 4
    if kind == 0x13:
        if offset + 16 > limit:
            raise ValueError("Truncated BSON decimal")
        return None, offset + 16
    raise ValueError(f"Unsupported BSON type {kind}")


def _bson_document(data, offset, limit, depth=0):
    if depth > 8 or offset + 5 > limit:
        raise ValueError("Truncated BSON document")
    size = struct.unpack_from("<i", data, offset)[0]
    if not 5 <= size <= LIMIT or offset + size > limit:
        raise ValueError("Invalid BSON document length")
    end = offset + size
    if data[end - 1] != 0:
        raise ValueError("Missing BSON document terminator")
    position = offset + 4
    document = {}
    while position < end - 1:
        kind = data[position]
        position += 1
        key, position = _bson_cstring(data, position, end - 1)
        value, position = _bson_value(kind, data, position, end - 1, depth)
        document[key] = value
    if position != end - 1:
        raise ValueError("Trailing BSON data")
    return document, end


def _decode_bson(data):
    if not 5 <= len(data) <= LIMIT:
        raise ValueError("Invalid BSON message length")
    if struct.unpack_from("<i", data, 0)[0] != len(data):
        raise ValueError("Mismatched BSON length")
    document, end = _bson_document(data, 0, len(data))
    if end != len(data):
        raise ValueError("Trailing BSON message data")
    return document


def _text(value):
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return None


def _bounded(value, size):
    if not isinstance(value, str):
        return ""
    return "".join(char if char.isprintable() else " " for char in value[:size]).strip()


def _positive(value):
    if type(value) is int and 0 < value <= 0xffffffff:
        return value
    return None


class WindowsEvidence:
    """Tail the BSON streams CAPEv2's Windows monitor writes plus the task pcap."""

    def __init__(self, directory, guest, http_ports):
        self.directory = Path(directory)
        self.packets = Packets(guest, http_ports)
        self.opened = {}
        self.files = {}
        self.disabled = set()
        self.gap = False
        self.backlog = False

    def close(self):
        for stream in self.opened.values():
            stream.close()

    def _open(self, name):
        if name not in self.opened:
            path = self.directory / name
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                raise ValueError("Expected regular file")
            self.opened[name] = os.fdopen(fd, "rb", buffering=0)
        return self.opened[name]

    def _log_names(self):
        logs = self.directory / "logs"
        if logs.is_symlink():
            raise ValueError("Invalid logs directory")
        try:
            entries = os.listdir(logs)
        except FileNotFoundError:
            return []
        except NotADirectoryError as error:
            raise ValueError("Invalid logs directory") from error
        return sorted("logs/" + name for name in entries
                      if re.fullmatch(r"[0-9]{1,9}\.(?:bson|protobuf)", name))

    def _map(self, state, document):
        if not isinstance(document, dict):
            raise ValueError("Invalid BSON document")
        if document.get("type") == "info":
            index = document.get("I")
            name = document.get("name")
            args = document.get("args")
            category = document.get("category") or "unknown"
            if (type(index) is not int or not isinstance(name, str) or not name
                    or not isinstance(args, list) or not isinstance(category, str)
                    or len(args) > 64
                    or (len(state["infomap"]) >= 4096 and index not in state["infomap"])):
                raise ValueError("Invalid BSON info record")
            names = []
            for item in args:
                if isinstance(item, dict):
                    argument = item.get("name")
                elif isinstance(item, (list, tuple)) and item:
                    argument = item[0]
                else:
                    argument = item
                if not isinstance(argument, str) or not argument:
                    raise ValueError("Invalid BSON argument name")
                names.append(argument)
            state["infomap"][index] = (name, names, category.lower())
            return None

        index = document.get("I")
        if type(index) is not int or index not in state["infomap"]:
            raise ValueError("Unknown BSON API index")
        name, names, category = state["infomap"][index]
        args = document.get("args")
        if not isinstance(args, list) or len(args) != len(names):
            raise ValueError("Inconsistent BSON argument count")
        positions = {}
        for position, argument in enumerate(names):
            positions.setdefault(argument, position)

        def argument(key):
            position = positions.get(key)
            return args[position] if position is not None else None

        pid = state["pid"]
        process = _positive(argument("ProcessIdentifier")) or pid
        extra = {"pid": process} if process else {}
        if name == "__process__" or category == "process":
            module = _text(argument("ModulePath"))
            if not module:
                return None
            parent = _positive(argument("ParentProcessIdentifier"))
            if parent:
                extra["parent"] = parent
            return event("process", "start", "Process", module, **extra)

        api = _bounded(name, 32)
        if not api:
            return None
        extra = {"pid": pid} if pid else {}
        if category in ("filesystem", "file"):
            for key in ("FileName", "FilePath", "DirectoryName", "Path"):
                value = _text(argument(key))
                if value and value.strip():
                    return event("file", "api", api, value, **extra)
            return None
        if category == "network":
            value = None
            for key in ("HostName", "IpAddress", "Address"):
                candidate = _text(argument(key))
                if candidate and candidate.strip():
                    value = candidate
                    break
            if not value:
                return None
            status = document.get("http_status")
            if type(status) is not int:
                status = argument("http_status")
            if type(status) is int and 100 <= status <= 599:
                return event("network", "http", api, value, http_status=status, **extra)
            return event("network", "connect", api, value, **extra)
        # Registry and other categories stay out of the live preview schema.
        return None

    def _parse(self, state):
        rows = []
        buffer = state["buffer"]
        while len(buffer) >= 4:
            size = struct.unpack_from("<I", buffer, 0)[0]
            if not 5 <= size <= LIMIT:
                self.gap = True
                buffer.clear()
                break
            if len(buffer) < size:
                break
            raw = bytes(buffer[:size])
            del buffer[:size]
            try:
                if raw[-1] != 0:
                    raise ValueError("Missing BSON terminator")
                row = self._map(state, _decode_bson(raw))
            except (ValueError, RecursionError, UnicodeError):
                self.gap = True
                continue
            if row:
                rows.append(row)
        return rows

    def poll(self):
        rows = []
        self.backlog = False
        if "logs" not in self.disabled:
            try:
                names = self._log_names()
            except (OSError, ValueError):
                self.disabled.add("logs")
                self.gap = True
                names = []
            for name in names:
                if name in self.disabled:
                    continue
                if name not in self.opened:
                    try:
                        self._open(name)
                    except FileNotFoundError:
                        continue
                    except (OSError, ValueError):
                        self.disabled.add(name)
                        self.gap = True
                        continue
                    pid = int(name.rsplit("/", 1)[-1].split(".", 1)[0])
                    self.files[name] = {
                        "buffer": bytearray(), "infomap": {},
                        "protobuf": name.endswith(".protobuf"),
                        "pid": pid if 0 < pid <= 0xffffffff else None,
                    }
                state = self.files[name]
                try:
                    block = self.opened[name].read(BLOCK)
                except (OSError, ValueError):
                    self.disabled.add(name)
                    self.gap = True
                    continue
                if not block:
                    continue
                self.backlog |= len(block) == BLOCK
                if state["protobuf"]:
                    # The pinned Windows monitor emits BSON; do not guess a schema.
                    self.gap = True
                    self.disabled.add(name)
                    continue
                state["buffer"].extend(block)
                rows.extend(self._parse(state))
        if "dump.pcap" not in self.disabled:
            try:
                block = self._open("dump.pcap").read(BLOCK)
            except FileNotFoundError:
                block = b""
            except (OSError, ValueError):
                self.disabled.add("dump.pcap")
                self.gap = True
                block = b""
            if block:
                self.backlog |= len(block) == BLOCK
                try:
                    rows.extend(self.packets.feed(block))
                except ValueError:
                    self.disabled.add("dump.pcap")
                    self.gap = True
        return rows
