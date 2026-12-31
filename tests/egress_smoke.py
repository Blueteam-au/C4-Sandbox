"""Check nftables counters with synthetic destinations in an isolated Docker network."""

import json
from pathlib import Path
import socket
import subprocess

from egress import excluded, policy
from environments import CONFIG


def command(*args):
    return subprocess.check_output(args, text=True)


def counters():
    table = json.loads(command("nft", "-j", "list", "chain", "inet", "c4_guest", "output"))
    return [expr["counter"]["packets"] for entry in table["nftables"]
            for expr in entry.get("rule", {}).get("expr", []) if "counter" in expr]


def check(address, port, index, kind=socket.SOCK_STREAM):
    # Every synthetic destination routes only to this isolated test's loopback.
    assert " dev lo " in command("ip", "route", "get", address)
    before = counters()
    with socket.socket(type=kind) as client:
        client.setblocking(False)
        if kind == socket.SOCK_DGRAM:
            try:
                client.sendto(b"fixture", (address, port))
            except PermissionError:
                # A local firewall drop can also be reported to the caller.
                assert index == 7
        else:
            client.connect_ex((address, port))
    after = counters()
    assert after[index] > before[index], (address, port, before, after)


if __name__ == "__main__":
    if (not Path("/.dockerenv").exists() or command("ip", "route").strip()
            or any(row and row["ifname"] != "lo" for row in json.loads(command("ip", "-j", "link", "show", "up")))):
        raise RuntimeError("Run only in a temporary Docker container with --network none.")
    command("ip", "route", "add", "local", "default", "dev", "lo")
    site = "93.184.216.34"
    custom = "93.184.216.35"
    edge = "93.184.216.36"
    web = CONFIG["web"] | {"blocked_hosts": [], "blocked_cidrs": [custom + "/32"]}
    subprocess.run(["nft", "-f", "-"], input=policy(web, excluded(web, [edge])), text=True, check=True)
    # Check the output rule hit, without requiring a listener or sending application data.
    for private in ("10.20.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "127.0.0.1", custom, edge):
        check(private, 443, 1)
    for port in web["tcp_ports"]:
        check(site, port, 6)
    check(web["dns"][0], 53, 4, socket.SOCK_DGRAM)
    check(web["dns"][0], 53, 5)
    check(site, 53, 7, socket.SOCK_DGRAM)
    check(site, 8080, 7)
    print("Guest firewall permitted public web and configured DNS. All negative cases dropped.")
