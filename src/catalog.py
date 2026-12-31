"""Read the operator's environment catalog. Browser input can only select catalog entries."""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
import json
import re


@dataclass(frozen=True)
class Settings:
    vcpus: int
    memory_mib: int
    resolution: str
    duration: int


SETTING_KEYS = tuple(Settings.__annotations__)
PRIVATE_LANS = tuple(IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


@dataclass(frozen=True)
class Profile:
    id: str
    label: str
    pool: str
    image: str
    network: str
    web_ports: tuple
    modes: tuple
    boot_timeout: int
    vcpus: tuple
    memory_mib: tuple
    resolution: tuple
    duration: tuple

    @property
    def path(self):
        return "/home/analyst/sample" if self.pool == "linux" else r"C:\Sandbox\sample.bin"

    @property
    def coverage(self):
        if self.pool == "linux":
            return "Selected system calls in the terminal subtree. Attempts can fail."
        return "Windows Security events for analyst processes, audited workspace writes and connection decisions."

    @property
    def connectivity(self):
        if self.network == "offline":
            return "Offline"
        protocols = [{80: "HTTP", 443: "HTTPS"}[port] for port in self.web_ports]
        return "Public " + ", ".join(protocols) + " and DNS"

    def describe(self):
        return dict(id=self.id, label=self.label, pool=self.pool, modes=self.modes,
                    path=self.path, network=self.network, connectivity=self.connectivity, coverage=self.coverage,
                    choices={key: getattr(self, key) for key in SETTING_KEYS})


def require(ok, message):
    if not ok:
        raise ValueError(message)


def number(value, low, high):
    return type(value) is int and low <= value <= high


def fields(obj, names, section):
    require(isinstance(obj, dict) and set(obj) == set(names.split()), f"Invalid fields in {section}.")


def identifier(name):
    return isinstance(name, str) and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,47}", name)


def unique_list(items):
    return isinstance(items, list) and len(items) == len(set(items))


def check_network(web):
    fields(web, "tcp_ports dns blocked_hosts blocked_cidrs connections_per_second", "web")
    for key in ("tcp_ports", "dns", "blocked_hosts", "blocked_cidrs"):
        require(unique_list(web[key]), f"Expected a list of distinct values in web.{key}.")
    require(web["tcp_ports"] and all(type(p) is int and p in (80, 443) for p in web["tcp_ports"]),
            "Only public web ports are permitted.")
    require(1 <= len(web["dns"]) <= 3 and all(isinstance(ip, str) and IPv4Address(ip).is_global
            and not IPv4Address(ip).is_multicast for ip in web["dns"]), "Use public IPv4 DNS resolvers.")
    require(all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", host) for host in web["blocked_hosts"]),
            "Invalid blocked hostname.")
    for network in web["blocked_cidrs"]:
        require(isinstance(network, str) and str(IPv4Network(network)) == network
                and not any(IPv4Address(ip) in IPv4Network(network) for ip in web["dns"]),
                "Use canonical IPv4 deny ranges that exclude the configured DNS resolvers.")
    require(number(web["connections_per_second"], 1, 500), "Invalid web connection limit.")


def check_linux(pool):
    fields(pool, "workers worker_memory_mib worker_cpus scratch_mib hostname locale timezone guest_cidr "
           "boot_timeout modes packages modules images", "linux")
    require(number(pool["workers"], 0, 32) and number(pool["worker_cpus"], 1, 64)
            and number(pool["worker_memory_mib"], 2048, 262144) and number(pool["scratch_mib"], 128, 8192),
            "Invalid Linux worker limits.")
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,62}", pool["hostname"])
            and re.fullmatch(r"[a-zA-Z0-9_.-]+", pool["locale"])
            and re.fullmatch(r"[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*", pool["timezone"]),
            "Invalid Linux hostname, locale or time zone.")
    lan = IPv4Network(pool["guest_cidr"])
    require(lan.prefixlen == 24 and any(lan.subnet_of(item) for item in PRIVATE_LANS),
            "Choose a private /24 for the virtual LAN.")
    require(isinstance(pool["images"], dict) and unique_list(pool["packages"]) and pool["packages"]
            and unique_list(pool["modules"]) and pool["modules"], "Invalid Linux image, package or module list.")
    for name, image in pool["images"].items():
        fields(image, "base os_release kernel module_packages default_user", name)
        require(identifier(name) and unique_list(image["module_packages"])
                and re.fullmatch(r"[a-z0-9][a-z0-9/:._-]*@sha256:[0-9a-f]{64}", image["base"])
                and re.fullmatch(r"[a-z0-9.-]+:[0-9.]+", image["os_release"])
                and re.fullmatch(r"[a-z0-9_-]*", image["default_user"]), "Invalid Linux image.")
        for package in [image["kernel"], *image["module_packages"], *pool["packages"], *pool["modules"]]:
            require(re.fullmatch(r"[a-z0-9][a-z0-9+._-]*", package), "Invalid package or module.")


def check_windows(pool, *, resolved=False):
    fields(pool, "workers deployment deployment_tag region vpc_cidr role_arn subnet security_group collector_port boot_timeout modes images", "windows")
    require(number(pool["workers"], 0, 8) and number(pool["collector_port"], 1024, 65535),
            "Invalid Windows capacity or collector port.")
    require(re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", pool["deployment_tag"])
            and pool["deployment_tag"] not in {"C4SandboxPool", "C4SandboxLease"}, "Invalid deployment tag.")
    network = IPv4Network(pool["vpc_cidr"])
    require(16 <= network.prefixlen <= 26 and any(network.subnet_of(item) for item in PRIVATE_LANS)
            and pool["collector_port"] != 3389,
            "Use a dedicated private Windows VPC and distinct RDP and collector ports.")
    require(isinstance(pool["images"], dict) and re.fullmatch(r"[a-z]{2}-[a-z]+-\d+", pool["region"]),
            "Invalid Windows images or region.")
    if resolved and pool["workers"]:
        require(re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", pool["deployment"])
                and re.fullmatch(r"arn:aws:iam::[0-9]{12}:role/[\w+=,.@/-]+", pool["role_arn"])
                and re.fullmatch(r"subnet-[0-9a-f]{17}", pool["subnet"])
                and re.fullmatch(r"sg-[0-9a-f]{17}", pool["security_group"]),
                "Windows workers require a dedicated role, region, private subnet and guest security group.")
    for name, image in pool["images"].items():
        fields(image, "ami name_prefix instance_type disk_gib", name)
        require(identifier(name) and ((image["ami"] == "" and not (resolved and pool["workers"]))
                or re.fullmatch(r"ami-[0-9a-f]{17}", image["ami"]))
                and re.fullmatch(r"Windows_Server-[0-9]{4}-English-Full-Base-", image["name_prefix"])
                and re.fullmatch(r"[a-z0-9-]+\.[a-z0-9]+", image["instance_type"])
                and number(image["disk_gib"], 30, 1024), "Invalid Windows Server image.")


def check_run(row, maximum, *, managed=False):
    """The first configured choice is the default. Never accept opaque CAPE options."""
    valid = {
        "duration": lambda v: number(v, 30, maximum),
        "package": lambda v: isinstance(v, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,39}", v),
        "arguments": lambda v: isinstance(v, str) and re.fullmatch(r"[a-zA-Z0-9_.: /+-]{0,160}", v),
        "enforce_timeout": lambda v: type(v) is bool,
    }
    if managed:
        valid["network"] = lambda v: v in ("offline", "web")
        valid["procdump"] = lambda v: type(v) is bool
    else:
        valid.update(priority=lambda v: number(v, 1, 10), memory=lambda v: type(v) is bool,
                     route=identifier)
    choices = row.get("run", {})
    require(isinstance(choices, dict) and choices.keys() <= valid.keys(), "Unsupported CAPEv2 run option.")
    for key, items in choices.items():
        require(isinstance(items, list) and 1 <= len(items) <= 24 and all(valid[key](item) for item in items)
                and unique_list(items), f"Invalid CAPEv2 choices for {key}.")
    if "duration" in choices:
        require(choices["duration"][0] == row["analysis_seconds"], "CAPE duration must start with the default.")


def uses_local_windows(config):
    cape = config.get("cape") if isinstance(config, dict) else None
    managed = cape.get("managed") if isinstance(cape, dict) else None
    windows = managed.get("windows") if isinstance(managed, dict) else None
    environments = cape.get("environments") if isinstance(cape, dict) else None
    return (windows is not None and isinstance(environments, list)
            and any(isinstance(row, dict) and row.get("platform") == "windows" for row in environments))


def check_local_windows(windows, worker, profiles, config):
    if config is None:
        ports = next((profile.web_ports for profile in profiles.values() if profile.web_ports), (80, 443))
        config = {"web": {"tcp_ports": list(ports)}}
    names = "images profiles" + (" license" if "license" in windows else "")
    fields(windows, names, "cape.managed.windows")
    require(isinstance(windows["images"], dict) and windows["images"]
            and isinstance(windows["profiles"], dict) and windows["profiles"],
            "Configure Windows images and profiles.")
    if "license" in windows:
        license = windows["license"]
        require(isinstance(license, dict) and set(license) <= {"key", "kms", "activate"},
                "Invalid Windows license configuration.")
        if "key" in license:
            require(isinstance(license["key"], str)
                    and re.fullmatch(r"[A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4}", license["key"]),
                    "Invalid Windows license key.")
        if "kms" in license:
            kms = license["kms"]
            require(isinstance(kms, str) and re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]{1,5})?", kms),
                    "Invalid Windows KMS endpoint.")
            if ":" in kms:
                require(1 <= int(kms.rsplit(":", 1)[1]) <= 65535, "Invalid Windows KMS port.")
        if "activate" in license:
            require(type(license["activate"]) is bool, "Invalid Windows activation setting.")
    paths = set()
    for name, image in windows["images"].items():
        fields(image, "path sha256 kind firmware secure_boot tpm disk_gib", f"Windows image {name}")
        require(identifier(name) and isinstance(image["path"], str)
                and re.fullmatch(r"/app/windows/[a-z0-9][a-z0-9._-]{0,63}\.qcow2", image["path"])
                and image["path"] not in paths, "Invalid or duplicate Windows image path.")
        paths.add(image["path"])
        require(isinstance(image["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", image["sha256"])
                and image["kind"] in ("server", "client") and image["firmware"] in ("bios", "uefi")
                and type(image["secure_boot"]) is bool and type(image["tpm"]) is bool
                and number(image["disk_gib"], 32, 256), "Invalid Windows image.")
        require((not image["secure_boot"] and not image["tpm"]) or image["firmware"] == "uefi",
                "Secure Boot and TPM require UEFI firmware.")
        require(image["kind"] != "client"
                or (image["firmware"] == "uefi" and image["secure_boot"] and image["tpm"]),
                "Windows client images require UEFI, Secure Boot and TPM.")
    new_profiles = {}
    for name, row in windows["profiles"].items():
        fields(row, "label image vcpus memory_mib resolution duration boot_timeout network",
               f"Windows profile {name}")
        require(identifier(name) and name not in profiles and name not in new_profiles,
                "Invalid or duplicate Windows profile.")
        require(row["image"] in windows["images"]
                and isinstance(row["label"], str) and row["label"].isprintable() and 0 < len(row["label"]) <= 40
                and row["network"] in ("offline", "web") and number(row["boot_timeout"], 60, 1800),
                "Invalid Windows profile.")
        for key in ("vcpus", "memory_mib", "resolution", "duration"):
            require(isinstance(row[key], list) and row[key] and unique_list(row[key]),
                    f"Invalid Windows profile {key} choices.")
        require(all(number(value, 1, 64) for value in row["vcpus"])
                and all(number(value, 1024, 262144) for value in row["memory_mib"])
                and all(number(value, 30, 3600) for value in row["duration"]),
                "Invalid Windows profile CPU, memory or duration.")
        for resolution in row["resolution"]:
            require(isinstance(resolution, str) and re.fullmatch(r"[1-9]\d{2,3}x[1-9]\d{2,3}", resolution),
                    "Invalid resolution.")
            width, height = map(int, resolution.split("x"))
            require(800 <= width <= 3840 and 600 <= height <= 2160, "Resolution out of bounds.")
        new_profiles[name] = Profile(
            name, row["label"], "windows-cape", row["image"], row["network"],
            tuple(config["web"]["tcp_ports"]), ("inspect",), row["boot_timeout"],
            **{key: tuple(row[key]) for key in ("vcpus", "memory_mib", "resolution", "duration")})
    require(max(max(p.vcpus) for p in new_profiles.values()) <= worker["worker_cpus"]
            and max(max(p.memory_mib) for p in new_profiles.values()) + 2048 <= worker["worker_memory_mib"],
            "The managed CAPE worker must fit the largest Windows guest.")
    profiles.update(new_profiles)


def check_managed(worker, linux, profiles=None, config=None):
    fields(worker, "revision control_cidr result_port poll_ms worker_cpus worker_memory_mib scratch_mib" +
           (" windows" if "windows" in worker else ""), "cape.managed")
    require(isinstance(worker["revision"], str) and re.fullmatch(r"[a-f0-9]{40}", worker["revision"])
            and number(worker["result_port"], 1024, 65535) and number(worker["poll_ms"], 50, 2000)
            and number(worker["worker_cpus"], 1, 64) and number(worker["worker_memory_mib"], 3072, 262144)
            and number(worker["scratch_mib"], 512, 8192), "Invalid managed CAPEv2 build or resource limits.")
    link = IPv4Network(worker["control_cidr"])
    require(link.prefixlen == 30 and any(link.subnet_of(item) for item in PRIVATE_LANS)
            and not link.overlaps(IPv4Network(linux["guest_cidr"])), "Use a separate private /30 for CAPE control.")
    if "windows" in worker:
        check_local_windows(worker["windows"], worker, {} if profiles is None else profiles, config)


def check_cape(cape, profiles, linux, config=None):
    require(isinstance(cape, dict), "Invalid CAPEv2 configuration.")
    managed = "managed" in cape
    fields(cape, "workers api_url environments deadline_seconds poll_seconds report_mib" +
           (" managed" if managed else ""), "cape")
    if managed:
        check_managed(cape["managed"], linux, profiles, config)
        require(cape["api_url"] == "" and linux["workers"], "Managed CAPEv2 needs C4 Linux and no remote API.")
    require(number(cape["workers"], 0, 8) and number(cape["deadline_seconds"], 60, 7200)
            and number(cape["poll_seconds"], 2, 60) and number(cape["report_mib"], 1, 32),
            "Invalid CAPEv2 capacity, deadline, polling interval or report size.")
    require(isinstance(cape["environments"], list) and len(cape["environments"]) <= 64,
            "Configure a list of CAPEv2 environments.")
    ids = set()
    for row in cape["environments"]:
        keys = "id label machine platform analysis_seconds" + (" profile" if managed else "")
        require(isinstance(row, dict), "Invalid CAPEv2 environment.")
        fields(row, keys + "".join(" " + key for key in ("live", "run") if key in row), "CAPE environment")
        live = row.get("live", False)
        require(type(live) is bool and (not live or ((managed or cape["api_url"]) and row["machine"]
                                                    and (row["platform"] == "linux"
                                                         or (managed and row["platform"] == "windows")))),
                "Live CAPEv2 requires a private endpoint and named machine.")
        require(identifier(row["id"]) and row["id"] not in ids
                and isinstance(row["label"], str) and row["label"].isprintable() and 0 < len(row["label"]) <= 40
                and isinstance(row["machine"], str)
                and re.fullmatch(r"[a-zA-Z0-9._-]{0,64}", row["machine"]) and row["machine"].lower() != "all"
                and row["platform"] in ("", "linux", "windows")
                and number(row["analysis_seconds"], 30, min(3600, cape["deadline_seconds"] - 30)),
                "Invalid or duplicate CAPEv2 environment.")
        maximum = cape["deadline_seconds"] - 30
        if managed:
            worker = cape["managed"]
            require(live and identifier(row["profile"]) and row["profile"] in profiles
                    and re.fullmatch(r"[a-z][a-z0-9_-]{2,39}", row["machine"])
                    and row["machine"] not in ("c4", "yes", "true", "off", "false", "none", "first"),
                    "Choose a live C4 profile and a named machine.")
            profile = profiles[row["profile"]]
            if row["platform"] == "windows":
                require(profile.pool == "windows-cape" and cape["workers"] == 1,
                        "Choose a live local Windows profile and one CAPE worker.")
                require(row["analysis_seconds"] + profile.boot_timeout <= maximum
                        and max(profile.vcpus) <= worker["worker_cpus"]
                        and max(profile.memory_mib) + 2048 <= worker["worker_memory_mib"],
                        "Allow space and time for the Windows VM, boot, CAPE and report generation.")
            else:
                maximum -= profile.boot_timeout
                require(profile.pool == "linux" and row["analysis_seconds"] <= maximum
                        and max(profile.vcpus) <= worker["worker_cpus"]
                        and max(profile.memory_mib) + worker["scratch_mib"] + 1536 <= worker["worker_memory_mib"],
                        "Allow space and time for the Linux VM, boot, CAPE and report generation.")
        check_run(row, min(3600, maximum), managed=managed)
        if managed:
            choices = row.get("run", {})
            if row["platform"] == "windows":
                require(profile.network == "web" or "web" not in choices.get("network", []),
                        "An offline Windows profile cannot gain web access.")
            else:
                require(profile.network == "web" or "web" not in choices.get("network", []),
                        "An offline Linux profile cannot gain web access.")
                require(set(choices.get("package", [])) <= {"auto", "generic", "bash", "python"},
                        "Unsupported CAPEv2 Linux package.")
        ids.add(row["id"])
    require(not managed or ids, "Choose at least one managed CAPEv2 environment.")
    if cape["api_url"] == "":
        return
    require(ids, "Private CAPEv2 submissions need at least one approved environment.")
    # The connector may contact one operator-supplied private IP. No browser-provided host or DNS.
    require(isinstance(cape["api_url"], str), "Set api_url to a private CAPEv2 endpoint or an empty string.")
    match = re.fullmatch(r"https://([0-9.]+)(?::([1-9][0-9]{0,4}))?/apiv2", cape["api_url"])
    require(match and int(match[2] or 443) <= 65535 and any(IPv4Address(match[1]) in lan for lan in PRIVATE_LANS),
            "Use an HTTPS CAPEv2 endpoint on a private IPv4 address ending in /apiv2.")


def catalog(config):
    sections = "version default_profile limits web linux windows hardware profiles"
    fields(config, sections + (" cape" if "cape" in config else ""), "environments")
    require(type(config["version"]) is int and config["version"] == 1, "Unknown configuration version.")
    limits = config["limits"]
    fields(limits, "upload_mib parallel_uploads upload_timeout queued_jobs pending_mib queue_timeout "
           "events retained_reports retention", "limits")
    # These maxima protect the front proxy and bounded, in-memory report store.
    for field, maximum in dict(upload_mib=8, parallel_uploads=16, upload_timeout=300, queued_jobs=512,
                               pending_mib=256, queue_timeout=7200, events=8192,
                               retained_reports=256, retention=86400).items():
        require(number(limits[field], 1, maximum), f"Invalid limit for {field}.")
    require(limits["pending_mib"] >= limits["upload_mib"], "One upload must fit the queue.")
    check_network(config["web"])
    check_linux(config["linux"])
    check_windows(config["windows"])
    require(isinstance(config["profiles"], list) and isinstance(config["hardware"], dict)
            and all(identifier(name) for name in config["hardware"]), "Invalid profiles or hardware mapping.")
    for family, supported in (("linux", {"inspect", "shell", "run"}), ("windows", {"inspect"})):
        pool = config[family]
        modes = pool["modes"]
        require(unique_list(modes) and "inspect" in modes and set(modes) <= supported
                and number(pool["boot_timeout"], 15, 1800), f"Invalid launch modes or boot timeout for {family}.")
    result = {}
    for row in config["profiles"]:
        fields(row, "id label pool image hardware network", "profile")
        name, family = row["id"], row["pool"]
        require(identifier(name) and name not in result and family in ("linux", "windows")
                and isinstance(row["label"], str) and row["label"].isprintable() and 0 < len(row["label"]) <= 40,
                "Invalid or duplicate profile.")
        pool = config[family]
        require(row["image"] in pool["images"] and row["network"] in ("web", "offline")
                and row["hardware"] in config["hardware"], f"Unknown image, network or hardware for {name}.")
        modes = pool["modes"]
        values = config["hardware"][row["hardware"]]
        fields(values, " ".join(SETTING_KEYS), row["hardware"])
        for field, options in values.items():
            require(unique_list(options) and options,
                    f"Invalid choices for {name} {field}.")
        for resolution in values["resolution"]:
            require(isinstance(resolution, str) and re.fullmatch(r"[1-9]\d{2,3}x[1-9]\d{2,3}", resolution),
                    "Invalid resolution.")
            width, height = map(int, resolution.split("x"))
            require(800 <= width <= 3840 and 600 <= height <= 2160, "Resolution out of bounds.")
        require(all(number(value, 30, 3600) for value in values["duration"])
                and all(number(value, 1, 64) for value in values["vcpus"])
                and all(number(value, 1024, 262144) for value in values["memory_mib"]),
                "Invalid session length, CPU or memory.")
        if family == "linux":
            require(max(values["vcpus"]) <= pool["worker_cpus"]
                    and max(values["memory_mib"]) + pool["scratch_mib"] + 256 <= pool["worker_memory_mib"],
                    "The Linux worker must fit the largest guest, scratch space and QEMU overhead.")
        else:
            require(len(values["vcpus"]) == len(values["memory_mib"]) == 1, "EC2 determines CPU and memory.")
        result[name] = Profile(name, row["label"], family, row["image"], row["network"],
                               tuple(config["web"]["tcp_ports"]), tuple(modes),
                               pool["boot_timeout"], **{key: tuple(v) for key, v in values.items()})
    require(config["default_profile"] in result and config[result[config["default_profile"]].pool]["workers"],
            "The default profile must be enabled.")
    for family in ("linux", "windows"):
        require(not config[family]["workers"] or any(p.pool == family for p in result.values()),
                f"No profiles for enabled {family} workers.")
    require(len({p.network for p in result.values() if p.pool == "windows"}) <= 1,
            "Profiles using one Windows subnet must share its network policy.")
    if "cape" in config:
        check_cape(config["cape"], result, config["linux"], config)
    return result


def unique_fields(items):
    require(len(items) == len(dict(items)), "Duplicate configuration key.")
    return dict(items)


def read_config(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
