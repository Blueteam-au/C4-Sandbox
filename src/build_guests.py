"""Build each configured diskless Linux image once using Docker's local exporter."""

import argparse
import os
from pathlib import Path
import subprocess

from environments import CONFIG, PROFILES


def build_command(image, output):
    linux = CONFIG["linux"]
    args = dict(GUEST_BASE=image["base"], RELEASE=image["os_release"], KERNEL=image["kernel"],
                MODULE_PACKAGES=" ".join(image["module_packages"]), DEFAULT_USER=image["default_user"],
                PACKAGES=" ".join(linux["packages"]), MODULES=" ".join(linux["modules"]),
                TIMEZONE=linux["timezone"], SCRATCH_MIB=linux["scratch_mib"])
    cmd = ["docker", "buildx", "build", "--platform", "linux/amd64", "--target", "image",
           "--output", f"type=local,dest={output}"]
    for key, value in args.items():
        cmd.extend(("--build-arg", f"{key}={value}"))
    return cmd + ["."]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("boot"))
    args = parser.parse_args()
    if not CONFIG["linux"]["workers"]:
        return
    os.umask(0o022)
    args.output.mkdir(parents=True, exist_ok=True)
    args.output.chmod(0o755)
    for name in sorted({p.image for p in PROFILES.values() if p.pool == "linux"}):
        output = args.output / name
        subprocess.run(build_command(CONFIG["linux"]["images"][name], output), check=True)
        output.chmod(0o755)
        for file in ("kernel", "guest.gz"):
            (output / file).chmod(0o644)
            if not (output / file).stat().st_size:
                raise ValueError(f"Empty {name} {file}.")


if __name__ == "__main__":
    main()
