"""Install the guest-only network namespace policy before accepting a web job."""

from ipaddress import IPv4Address, IPv4Network, collapse_addresses
import os
from pathlib import Path
import socket
import subprocess

from environments import CONFIG, REVISION


# A catalog can narrow access further. It cannot opt a guest into non-public
# networks, link-local services, multicast, documentation or benchmark space.
NON_PUBLIC = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
)


def excluded(web, extra=()):
    networks = [IPv4Network(cidr) for cidr in (*NON_PUBLIC, *web["blocked_cidrs"], *extra)]
    for host in web["blocked_hosts"]:
        try:
            records = socket.getaddrinfo(host, None, socket.AF_INET)
        except socket.gaierror as error:
            # An unpublished name has no address. Transient resolver failures
            # must not silently remove an existing exclusion.
            if error.errno != socket.EAI_NONAME:
                raise
            continue
        networks.extend(IPv4Network(record[4][0]) for record in records)
    return list(collapse_addresses(networks))


def policy(web, blocked, *, output_rules="", input_rules=""):
    dns = ", ".join(str(IPv4Address(ip)) for ip in web["dns"])
    denied = ", ".join(map(str, blocked))
    ports = ", ".join(map(str, web["tcp_ports"]))
    rate = web["connections_per_second"]
    return f"""table inet c4_guest {{
    chain output {{
        type filter hook output priority -150; policy drop;
        meta nfproto != ipv4 counter drop{output_rules}
        ip daddr {{ {denied} }} counter drop
        ct state invalid counter drop
        ct state established counter accept
        ip daddr {{ {dns} }} udp dport 53 limit rate {rate}/second counter accept
        ip daddr {{ {dns} }} tcp dport 53 limit rate {rate}/second counter accept
        tcp dport {{ {ports} }} ct state new limit rate {rate}/second counter accept
        counter drop
    }}
    chain input {{
        type filter hook input priority filter; policy drop;{input_rules}
        ct state established,related counter accept
    }}
    chain forward {{
        type filter hook forward priority filter; policy drop;
    }}
}}
"""


def main():
    # This program belongs only in the private, dedicated Compose service.
    if not Path("/.dockerenv").exists() or os.environ.get("C4_GUEST_NAMESPACE") != "1":
        raise RuntimeError("Refusing to run outside the guest network container.")
    ready = Path("/policy/ready")
    ready.unlink(missing_ok=True)
    web = CONFIG["web"]
    edges = os.environ["C4_DENY_IPS"].split()
    if not edges:
        raise RuntimeError("Guest web access requires gateway addresses in C4_DENY_IPS.")
    deny = excluded(web, edges)
    subprocess.run(["nft", "-f", "-"], input=policy(web, deny), text=True, check=True)
    ready.write_text(f"{Path('/proc/self/ns/net').stat().st_ino} {REVISION}\n")
    ready.chmod(0o444)
    os.execlp("sleep", "sleep", "infinity")


if __name__ == "__main__":
    main()
