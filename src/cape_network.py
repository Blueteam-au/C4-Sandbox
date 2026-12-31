"""Create one private tap per CAPE worker, then permanently shed bootstrap privileges."""

from ipaddress import IPv4Network
import os
from pathlib import Path
import subprocess

from egress import excluded, policy
from environments import CAPE, CONFIG, cape_choices


def firewall(web, blocked, managed):
    link = IPv4Network(managed["control_cidr"])
    port = managed["result_port"]
    # The tap services only CAPE agent and result traffic. QEMU user networking
    # creates ordinary local sockets, subject to the same deny list as native C4.
    outgoing = f"""
        oifname "c4ctl" ip saddr {link[1]} ip daddr {link[2]} tcp dport 8000 counter accept
        oifname "c4ctl" ip saddr {link[1]} ip daddr {link[2]} tcp sport {port} ct state established counter accept
        oifname "c4ctl" counter drop"""
    incoming = f"""
        iifname "c4ctl" ip saddr {link[2]} ip daddr {link[1]} tcp dport {port} counter accept
        iifname "c4ctl" ip saddr {link[2]} ip daddr {link[1]} tcp sport 8000 ct state established counter accept
        iifname "c4ctl" counter drop"""
    return policy(web, blocked, output_rules=outgoing, input_rules=incoming)


def main():
    if not Path("/.dockerenv").exists() or os.environ.get("C4_GUEST_NAMESPACE") != "1":
        raise RuntimeError("Refusing to run outside the CAPE worker.")
    managed = CAPE["managed"]
    if Path("/opt/CAPEv2/.c4-revision").read_text().strip() != managed["revision"]:
        raise RuntimeError("Rebuild CAPEv2 for the selected source revision.")
    work = Path("/work")
    if work.is_dir():
        for root, dirs, files in os.walk(work):
            os.chown(root, 10001, 10001)
            for name in (*dirs, *files):
                os.lchown(os.path.join(root, name), 10001, 10001)
    edges = os.environ["C4_DENY_IPS"].split()
    if not edges and any("web" in cape_choices(entry)["network"] for entry in CAPE["environments"]):
        raise RuntimeError("Configure gateway addresses in C4_DENY_IPS.")
    link = IPv4Network(managed["control_cidr"])
    web = CONFIG["web"]
    rules = firewall(web, excluded(web, edges), managed)
    subprocess.run(["ip", "tuntap", "add", "dev", "c4ctl", "mode", "tap", "user", "10001"], check=True)
    subprocess.run(["ip", "addr", "add", f"{link[1]}/{link.prefixlen}", "dev", "c4ctl"], check=True)
    subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True)
    subprocess.run(["ip", "link", "set", "dev", "c4ctl", "up"], check=True)
    os.umask(0o077)
    os.environ.update(USER="cape", LOGNAME="cape", HOME="/work")
    os.execlp("setpriv", "setpriv", "--reuid=10001", "--regid=10001", "--groups", str(Path("/dev/kvm").stat().st_gid),
              "--bounding-set=-all", "--no-new-privs", "python3", "cape_worker.py")


if __name__ == "__main__":
    main()
