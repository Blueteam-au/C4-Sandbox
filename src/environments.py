"""Resolve a validated environment for a single deployment and encode broker messages."""

from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path

from catalog import SETTING_KEYS, Settings, catalog, check_windows, read_config, unique_fields

FILE = Path(__file__).resolve().with_name("environments.json")
if not FILE.is_file():
    FILE = FILE.parent.parent / FILE.name
CONFIG_FILE = Path(os.environ.get("C4_ENVIRONMENTS_FILE", FILE)).resolve()
CONFIG = read_config(CONFIG_FILE)
PROFILES = catalog(CONFIG)
DEFAULT_PROFILE = CONFIG["default_profile"]
LIMITS = CONFIG["limits"]
CAPE = CONFIG.get("cape", {"workers": 0, "api_url": ""})
CAPE_MODES = ("cape-import", "cape-submit")
MAX_FILE = LIMITS["upload_mib"] * 1024 * 1024
REVISION = sha256(json.dumps(CONFIG, sort_keys=True).encode()).hexdigest()
if os.environ.get("C4_EXPECTED_REVISION", REVISION) != REVISION:
    raise ValueError("The mounted environment catalog changed. Regenerate the Compose settings.")


def resolve(profile_id, mode, values):
    """Allow only complete, canonical choices. No paths or VM flags cross this boundary."""
    if not isinstance(profile_id, str) or profile_id not in PROFILES:
        raise ValueError("Select an available operating system.")
    profile = PROFILES[profile_id]
    if mode not in profile.modes:
        raise ValueError("Choose a supported launch mode for this operating system.")
    if not isinstance(values, dict) or set(values).difference(SETTING_KEYS):
        raise ValueError("Unsupported virtual machine setting.")
    settings = {}
    for key in SETTING_KEYS:
        options = getattr(profile, key)
        incoming = values.get(key, options[0])
        for option in options:
            if (type(incoming) is type(option) and incoming == option) or incoming == str(option):
                settings[key] = option
                break
        else:
            raise ValueError(f"Unsupported value for {key}.")
    return profile, Settings(**settings)


def cape_environment(mode, profile):
    if CAPE["workers"]:
        if mode == "cape-import" and profile is None:
            return None
        if mode == "cape-submit" and CAPE["api_url"]:
            for item in CAPE["environments"]:
                if profile == item["id"]:
                    return item
    raise ValueError("Select an available CAPEv2 option.")


def encode_job(job):
    if job.profile.pool == "cape":
        header = dict(version=1, revision=REVISION, name=job.name, mode=job.mode, profile=job.profile.id)
        return json.dumps(header, ensure_ascii=False).encode() + b"\n" + job.sample
    header = dict(version=1, revision=REVISION, profile=job.profile.id, mode=job.mode, settings=asdict(job.settings))
    return json.dumps(header, separators=(",", ":")).encode() + b"\n" + job.sample


def decode_job(data, pool):
    boundary = data.find(b"\n", 0, 1025)
    if boundary < 1 or not 0 < len(data) - boundary - 1 <= MAX_FILE:
        raise ValueError("Invalid job size.")
    header = json.loads(data[:boundary], object_pairs_hook=unique_fields)
    if (not isinstance(header, dict) or set(header) != {"version", "revision", "profile", "mode", "settings"}
            or header["revision"] != REVISION
            or type(header["version"]) is not int or header["version"] != 1):
        raise ValueError("Incompatible job header.")
    profile, settings = resolve(header["profile"], header["mode"], header["settings"])
    if profile.pool != pool or set(header["settings"]) != set(SETTING_KEYS):
        raise ValueError("Incompatible job for this worker.")
    return profile, settings, header["mode"], data[boundary + 1:]


def compose_env():
    check_windows(CONFIG["windows"], resolved=True)
    # Keep the selected file when Compose runs later, even in a different shell.
    path = str(CONFIG_FILE)
    if not path.isprintable() or any(char in path for char in ":'\\"):
        raise ValueError("Use a printable environment file path without colons, backslashes or single quotes.")
    linux = CONFIG["linux"]
    files = ["compose.yml"]
    if linux["workers"]:
        files.append("compose.linux.yml")
        if any(p.network == "web" and p.pool == "linux" for p in PROFILES.values()):
            files.append("compose.web.yml")
    if CONFIG["windows"]["workers"]:
        files.append("compose.windows.yml")
    cape = CONFIG.get("cape", {})
    if cape.get("workers"):
        files.append("compose.cape.yml")
        if cape["api_url"]:
            files.append("compose.cape-api.yml")
    return dict(COMPOSE_FILE=":".join(files), C4_ENVIRONMENTS_FILE=f"'{path}'",
                CONFIG_REVISION=REVISION, WORKERS=linux["workers"],
                WORKER_CPUS=linux["worker_cpus"], WORKER_MEMORY_MIB=linux["worker_memory_mib"],
                SCRATCH_MIB=linux["scratch_mib"], WINDOWS_WORKERS=CONFIG["windows"]["workers"],
                CAPE_WORKERS=cape.get("workers", 0))


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Validate the catalog and print Docker Compose settings.")
    parser.add_argument("--check", action="store_true",
                        help="Validate before cloud resource IDs are available. Do not emit Compose settings.")
    if not parser.parse_args().check:
        for name, value in compose_env().items():
            print(f"{name}={value}")
