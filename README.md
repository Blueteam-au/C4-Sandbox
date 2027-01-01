# C4 Sandbox

C4 Sandbox opens a disposable desktop in the browser. Choose Debian 13 or Ubuntu 24.04 LTS, interact with the guest and review process activity, file operations and network attempts. Both shipped Linux profiles allow public HTTP, HTTPS and DNS. A file running inside the guest can send data to public sites.

**Interactive** is the default engine. Choose **[CAPEv2](docs/capev2.md) → Run a file** to send a binary and its settings to a disposable CAPE worker on the same host. **Run settings** selects the package, argument preset, time limit, connectivity and virtual hardware. **Start live analysis** opens the guest while CAPE records activity. Managed CAPEv2 supports Linux guests plus local Windows Server 2025 and Windows 11 guests when their base images are staged on the host. Review the verified report and the settings from the same workspace. C4 can also [import a report](docs/capev2.md#open-a-report) or connect to a [private CAPEv2 server](docs/capev2.md#connect-a-private-service).

One controller holds the queue and private reports. An experimental Windows Server 2025 EC2 pool is disabled by default and is separate from local managed CAPEv2 Windows guests. Use benign inputs while evaluating the service. C4 does not offer URL submission or public sharing.

![C4 Sandbox showing the Ubuntu desktop, event table and process tree for a harmless Bash example](docs/session.png)

[New analysis](docs/launch.png) · [Advanced settings](docs/advanced.png) · [Process details](docs/process.png) · [More Info](docs/inspection.png) · [CAPEv2 settings](docs/cape-settings.png) · [Live CAPEv2](docs/cape-managed.png) · [CAPEv2 report](docs/cape.png)

[Install](#standalone-installation) · [Set up OIDC](#oidc-single-sign-on) · [Configure environments](#configuring-the-runtime) · [Run tests](#development-and-verification)

## Try the example

To explore a report without running a guest, choose **New task → CAPEv2 → Open an existing report → Open example**. The synthetic report includes a process tree, registry activity, files, DNS and HTTP. For a [live Linux analysis](docs/capev2.md#live-linux-sessions), use a harmless test program or script.

1. Open your sandbox and sign in through your identity provider. In **New analysis**, choose a Linux environment and check its Internet policy. Open **Advanced** to set CPU, memory, resolution and session length. Choose **Run example**. The script writes a text file, copies it and tries a loopback connection.
2. Click inside the desktop, type `touch keyboard.txt` and press Enter. Below the desktop, select **Files** and search for `keyboard.txt`. Expand the row to read the raw system call and its result.
3. In **Processes**, select `touch`. Its details open below the tree. Choose **Filter events** to see every call from that PID, or select a counter to see one type. Clear the PID chip to return to all processes.
4. Choose **Network** on the left of the event table and expand the connection to `127.0.0.1:9` to see the refusal. Choose **Debug** for the combined trace. The arrow above the source tabs expands the table.
5. Select **End session** or exit the terminal. Choose **Download JSON** before the report expires. **History** opens previous reports. Signing out clears the sandbox cookie. The upstream SSO session may remain active.

For your own authorised file, choose or drop it on **New analysis**. Manual inspection on Linux stages it at `/home/analyst/sample` and runs the guest's `file` utility to identify the format. The optional Windows environment stages it at `C:\Sandbox\sample.bin` with a desktop shortcut to the folder. The original filename is display metadata only. Only Linux profiles can offer executable or Bash launch modes.

**Remember these settings** saves only the four machine choices in this browser for the selected profile. Restore defaults and apply to clear them. Changing the environment or choosing a new file resets the launch mode to manual inspection.

## Workspace controls

- **Desktop**. The controls between the guest and its metadata open the same viewer in another window, enter full screen, send text or choose a file for a new task. Only one viewer can control a guest at a time. Send text types up to 256 printable ASCII characters into the focused window and leaves Enter to you. Check focus first. Snapshot downloads the visible frame.
- **Process tree**. The arrows fold branches. Search keeps matching processes and their ancestors visible. **Only important** includes the sample, network attempts, failed calls and file activity outside `/dev`. The colour bars and counters describe activity. They do not measure risk.
- **More Info**. Switch PIDs, narrow the process timeline or filter by event type. **Group** combines repeated calls with the same operation, target and result. Expand a group for its timestamps and raw calls. **Deep** shows calls in chronological order.
- **Timeline**. Drag the strip under the desktop to review earlier activity. Guest input pauses while the VM keeps running. **Latest** resumes control. After a session ends, move across the last frame to preview available snapshots and click to select a time. A missing preview leaves the event log available.
- **Small screens**. Switch between **Events** and **Processes** beneath the desktop. Use **Report** in the top row for the file details and JSON download.

Reloading reconnects to an active task. Closing the tab or signing out leaves the timer running. The browser keeps compressed desktop previews in memory while connected, sampled about every three seconds up to 100 frames or 16 MiB. Previews clear on reload, task change or sign-out. The server does not store them and JSON exports exclude them.

## Standalone installation

For the default catalog, use a dedicated x86-64 Linux host with KVM, TUN/TAP, nftables, Python 3.11 or newer, Docker Engine, Buildx and Compose v2. Budget for two 3 GiB Interactive workers, one CAPEv2 worker (5 GiB for Linux only, or 12 GiB with Windows guests), the controller and the host. Managed Windows needs room for two base qcow2 images plus sparse per-job overlays under `/var/lib/c4-sandbox/cape-work` (mounted at `/work`), and managed web runs retain PCAP files under `/var/lib/c4-sandbox/pcaps`; allow at least a 250 GiB root disk for the full Windows catalog and budget for capture growth. Image builds need GitHub, distribution and package registry access. The CAPEv2 build fetches an exact source revision. It needs no external CAPE credentials. Run the following commands from a clean checkout.

```sh
git clone https://github.com/Blueteam-au/C4-Sandbox.git
cd C4-Sandbox
chmod 700 .
cp environments.example.json environments.json
chmod 644 environments.json
umask 077
cp .env.example .env
mkdir -p proxy
sudo install -d -o 10001 -g 10001 -m 0700 pcaps
sudo install -d -o 10001 -g 10001 -m 0700 cape-vms
```

Managed CAPEv2 web runs retain their PCAP files under `pcaps/` (mounted at `/pcaps`). The worker and web containers run as UID 10001, so the directory must be writable by that user. Captures are not pruned automatically and remain until you remove `pcaps/`; treat them as sensitive raw network data.

Local Windows analysis caches immutable VM-state snapshots under `cape-vms/` (mounted writable at `/vms` only in the `cape` worker). The directory must be owned by UID/GID 10001 with mode `0700`; the worker validates the owner and mode and uses the cold-boot fallback for that run if `/vms` is missing, unusable or below its free-space budget. Snapshots key on catalog, image, host CPU/kernel/KVM, QEMU/OVMF/swtpm and hardware settings, persist across worker restarts until invalidated or removed, and contain guest disk/RAM state (including applied public licensing configuration), so keep the directory private. TPM snapshots stay disabled by default (`TPM_SNAPSHOTS_ENABLED = False`) until live Windows 11 TPM restore validation, so Windows 11 uses cold boot while Server 2025 snapshots work. `python3 src/cape_snapshots.py list|verify|prune|remove` maintains cached keys. On teardown `docker compose down` leaves `cape-vms/` in place; remove its contents while stopped to clear cached state, after which jobs fall back to cold boot or rebuild. Include snapshot growth in the disk budget alongside base images, `/work` overlays and `pcaps/`.

### OIDC single sign-on

Register a confidential OpenID Connect client with your identity provider. Enable the authorization code flow with PKCE (S256) and register exactly `https://<your-hostname>/oauth2/callback`. Supply a stable subject, a verified email address and a `groups` claim containing the operator group. Use a dedicated client for each deployment.

1. In [`.env`](.env.example), set `HOSTNAME_C4` to your DNS name without the scheme or port. Set `ISSUER` to the provider's exact HTTPS issuer URL and supply the client ID and secret. Preserve any trailing slash in the published issuer.
2. Set `OIDC_ALLOWED_GROUPS` to the operator group. The default scopes are `openid profile email`. If the provider needs a separate scope for group membership, include it in `OIDC_SCOPE`.
3. Set `COOKIE_SECRET` once to a new key. Keep the value private and stable across restarts. Generate it locally with `python3 -c 'import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())'`.
4. Put your TLS certificate chain in `proxy/certificate.pem` and its private key in `proxy/private.key`. Set `BIND` to the host's private address, or keep loopback for a gateway on the same machine. Forward TCP 443 to the TLS listener on port 8443. Use the registered name on HTTPS port 443 in the browser.

NGINX authenticates the workspace, API and desktop WebSocket through OAuth2 Proxy. It replaces the identity header with the authenticated user and removes browser cookies and authorization headers from application requests. The application uses that identity to restrict jobs and reports to their owner. Keep the web service on its internal network. Exposing it directly would bypass the login boundary. Signing out of the sandbox clears its local cookie. Your upstream login can remain active.

### Network and startup

For web access, put the public IPv4 addresses of your gateway and protected services in `C4_DENY_IPS`, separated by spaces. In `environments.json`, replace the example blocked hostnames with your own, including the sandbox and identity provider. Add protected IPv4 ranges to `web.blocked_cidrs`. To omit guest Internet access, set the network of each enabled profile to `offline` and use `"network": ["offline"]` in the managed CAPEv2 environments. See [runtime settings](#configuring-the-runtime).

Run the following for the default Linux installation. To keep the catalog outside your checkout, first [select its location](#configuring-the-runtime). The generator selects the Compose files for each enabled pool and its network policy.

```sh
set -eu
test -c /dev/kvm
test -c /dev/net/tun  # When using managed CAPEv2.
test -s proxy/private.key
test -s proxy/certificate.pem
python3 src/environments.py > .runtime.env
printf 'KVM_GID=%s\n' "$(stat -c %g /dev/kvm)" >> .runtime.env
printf 'TLS_REVISION=%s\n' "$(sha256sum proxy/certificate.pem | cut -d' ' -f1)" >> .runtime.env
docker compose --env-file .env --env-file .runtime.env config --quiet
python3 src/build_guests.py
docker compose --env-file .env --env-file .runtime.env up -d --build --remove-orphans --wait
docker compose --env-file .env --env-file .runtime.env ps
```

Check that an unauthenticated request to `https://<your-hostname>/api/sessions` returns HTTP 401. Sign in with a permitted account, wait for a free worker and [run the example](#try-the-example). Save any reports you need before stopping the service. Use `docker compose --env-file .env --env-file .runtime.env down` to stop it. Rotate and protect local credentials, and keep raw Compose output out of support requests.

### Experimental Windows pool

Windows is disabled in the example. The optional launcher requires a separately provisioned AWS network, a private controller with an instance role, and permission to assume a dedicated launcher role. The repository includes the application and guest bootstrap. It does not provision AWS resources. Confirm Windows Server and Remote Desktop licensing for your use before enabling it.

Use a dedicated VPC, guest subnet, network ACL, security group and approved Amazon-owned Windows Server Full Base AMI. Configure `windows.deployment`, `deployment_tag`, `role_arn`, `subnet`, `security_group` and the AMI IDs. The IAM policy must match the configured tag key. The launcher checks the selected image, capacity, private network and routing before launching a guest. Windows profiles share one network policy. Each request can incur EC2 and storage charges. An online subnet can also incur ongoing NAT and public IP charges.

This path has been tested with synthetic EC2 responses and local component checks. A complete Windows EC2 session still needs live verification. Before retiring a controller, drain any Windows sessions and verify termination and volume removal using the deployment tag, `C4SandboxPool` and `C4SandboxLease`. Removing the Compose stack alone does not remove cloud resources.

## Configuring the runtime

Copy [the example catalog](environments.example.json) to `environments.json` or point **`C4_ENVIRONMENTS_FILE`** at a separate JSON file. The file supplies the menu, allowed machine settings, Internet policy, worker capacity and CAPEv2 choices. Keep secrets outside it. On Linux, use a private parent directory and make the file readable by the containers' service users.

```sh
export C4_ENVIRONMENTS_FILE=/etc/c4-sandbox/lab.json
python3 src/environments.py --check
```

Keep the variable exported while running the [startup commands](#network-and-startup), including the guest builder. The generator records the absolute path and revision in `.runtime.env`. Compose mounts the same catalog read-only for each service that uses it. The web service refuses to start if the mounted revision differs. Workers must match that revision to receive jobs.

Configuration is read at startup. Drain jobs and export reports before switching files or editing a running deployment. Regenerate `.runtime.env`, rebuild affected guests and recreate the services with the startup commands. Use `unset C4_ENVIRONMENTS_FILE` to return to the default path before regenerating.

| Section | What to change |
| --- | --- |
| `profiles` and `default_profile` | The ordered menu of enabled environments. Each ID selects one pool, image, hardware group and network policy. The default must have workers. |
| `hardware` | Approved vCPU counts, memory in MiB, desktop sizes and durations in seconds. The first entry in each list is the default. Each Windows hardware group has one CPU and memory choice matching the EC2 type. |
| `linux` | Number of workers, per-worker CPU and memory limits, scratch space, boot deadline, modes, hostname, locale, time zone, virtual LAN, packages, modules and image definitions. |
| `windows` | Number of concurrent desktops, region, dedicated VPC range, collector port, boot deadline, AMI selection, EC2 instance type and root disk size. |
| [`cape`](docs/capev2.md#configuration) | Managed Linux and local Windows workers and images, optional public Windows licensing bootstrap, pinned CAPEv2 revision, run settings, deadlines, report size and optional private API. |
| `web` | Public TCP ports, DNS resolvers, extra blocked names and IPv4 ranges, and a Linux namespace connection rate limit. |
| `limits` | Upload, queue, event and report limits. Timeout and retention values are in seconds. |

To add an offline option, append this entry to `profiles`. It shares the same Linux build and worker queue as the web profile.

```json
{
  "id": "debian-offline",
  "label": "Debian 13 (offline)",
  "pool": "linux",
  "image": "debian-13",
  "hardware": "standard",
  "network": "offline"
}
```

For an offline-only deployment, set every Linux profile to `offline` and remove `web` from each managed environment's `run.network` list. This omits the Interactive egress service. Offline Interactive VMs have no NIC. Offline managed CAPEv2 guests have only a private control link to their worker. Set a pool's `workers` to zero to omit its services and hide its profiles. To use only Windows, remove the managed CAPEv2 configuration and set `default_profile` to an enabled Windows ID.

For another Debian-family release, add a digest-pinned base, expected OS ID and version, distribution kernel package and any matching module package prefixes to `linux.images`. Reference the image from a profile. The builder verifies the release and extracts the image's own kernel. Test that its packages, input drivers and display modes work before adding it to a shared deployment. A new OS family requires a compatible worker and collector.

## Capacity and retention

| Resource | Behaviour |
| --- | --- |
| Workers | Two Linux workers with 1 vCPU and 1,536 MiB per guest by default. Windows starts with no workers. One CAPEv2 worker runs one managed Linux or Windows guest or handles one JSON import at a time. A Windows-capable catalog must keep one CAPE worker. |
| Operator | One queued, starting or running session per identity. Other submissions from that identity return HTTP 409. |
| Upload | Up to 8 MiB each. Four uploads may be in progress, with a 30-second read deadline. |
| Queue | FIFO within each pool. Up to 32 waiting jobs and 64 MiB of pending file data across all pools. Excess requests receive HTTP 429. A waiting job expires after 10 minutes. |
| Interactive desktop | Boot deadlines are 90 seconds for Linux and 600 seconds for Windows. The selected 2, 5 or 10 minutes start at desktop readiness. |
| Events | The first 2,048 matching events are retained, with a truncation flag. The tree displays up to 256 PIDs. |
| Reports | Only the submitting operator can access their reports. Finished jobs expire after 30 minutes or eviction from the newest 64 across the service. Restarting the web service clears all jobs and reports. |
| Windows CAPE disk | Base images are read-only staged files; each job creates a sparse overlay sized from the catalog's `disk_gib` (64 GiB server, 80 GiB Windows 11 in the example). The worker refuses a job if the overlay plus an 8 GiB margin does not fit on the `cape-work` host directory (`/work`). Managed web-run PCAP files are retained in `pcaps/` for the lifetime of the instance. The first matching Windows job lazily builds a snapshot under `cape-vms` (mounted at `/vms`) after reporting `preparing`; building requires `memory_mib + 8 GiB` free there, and each profile/network/hardware variant adds a key, so include snapshot growth in the disk budget. If `/vms` is unavailable or full the job uses cold boot instead. |

If both Linux workers are busy and another 98 operators submit small files for Linux, at most 32 more can wait at once. At least 66 need to retry if no slot frees up during the burst. The local API test simulates this burst with two worker connections and 98 tiny uploads. Larger or slower uploads can reduce admissions further. Some waiting jobs will expire if earlier sessions use the full five minutes.

To increase Linux capacity, size the controller first, then change `linux.workers` in the catalog. The default limits are 3,072 MiB and two CPUs per worker. Allow for the web service, host and any Windows display relays. The configuration accepts up to 32 Linux workers and eight Windows desktops. These limits do not guarantee throughput. Extra edges route to the same controller. A hundred concurrent seats would require additional capacity and a shared scheduler.

## What the report means

For **Interactive** sessions, the broker timestamps events on receipt relative to desktop readiness. The UI polls once per second. Expand events to inspect results. **File details** shows the selected environment, network, telemetry source and any capture gaps. [CAPEv2 reports](docs/capev2.md#reading-the-report) use the times and process IDs available in the original evidence.

- Linux uses `strace` in the guest and a serial stream to the worker. It follows the terminal and its descendants, recording selected process launches and creation calls, file opens for writing, filesystem changes and socket calls. Some attempts fail. File reads, out-of-tree activity and packet contents are outside this scope.
- Windows uses Security log events for the analyst account. [4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) supplies process starts and parent IDs. Process exits remove PIDs from tracking. [4663](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4663) supplies audited workspace access. [5156](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5156) and [5157](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5157) distinguish allowed and blocked connections for tracked PIDs. An allowed connection does not prove a request succeeded. The Windows collector omits command lines.

Interactive reports include the filename, size, SHA-256, profile, image key, configuration revision, machine settings, connectivity, launch mode, timestamps and most recent whole-guest CPU and RAM readings. They flag truncation, unfinished Linux calls and detected gaps such as more than ten seconds without metrics. Both sensors run inside the guest. Guest activity can interrupt or distort a trace, and a quiet report cannot establish safety. Keep exported JSON private. Arguments may be sensitive. Avoid entering credentials in a guest.

## Isolation and limitations

- Separate Unix sockets dispatch Interactive Linux, Windows and CAPEv2 jobs. In Interactive mode, Linux workers drop all capabilities and add only the KVM device. A Linux guest has no persistent disk, host shares or cloud credentials. It runs the analyst session as an unprivileged user. Each job discards the VM and temporary staging area.
- Managed CAPEv2 uses a private control tap in a dedicated worker network namespace. The worker installs nftables before permanently dropping bootstrap capabilities. Its agent runs as root inside the disposable guest. Linux guests are diskless. A local Windows guest restores a cached clean snapshot from `/vms` (or cold-boots the read-only staged qcow2 base when the cache is unavailable) with a per-job overlay in the host `cape-work` directory mounted at `/work`, plus fresh OVMF variables and swtpm TPM state copies; the seed CD carries per-job networking and public licensing configuration. The worker removes the job directory after a Windows job, copies any completed web-run PCAP to the retained `pcaps` directory first, and clears stale `/work` and orphan `/vms` staging on startup while preserving committed snapshots. See [isolation and lifetime](docs/capev2.md#isolation-and-lifetime) and [managed Windows guests](docs/capev2.md#managed-windows-guests).
- Managed Windows live previews show the desktop over a per-task VNC socket, process/file/network events from CAPE monitor BSON logs, and DNS/TCP/HTTP from the host-side pcap. Raw command lines, URL query strings, credentials and license values are not shown in live events or reports. Malformed or unsupported logs produce a capture gap instead of guessing fields. See [privacy and live limitations](docs/capev2.md#privacy-and-live-limitations).
- For web-enabled Interactive Linux profiles, a dedicated container installs a default-deny nftables policy in the workers' network namespace. A worker checks the namespace identity and configuration revision before starting a web guest. Web profiles use IPv4, defaulting to TCP 80 and 443 plus UDP and TCP 53 to the configured resolvers. The policy blocks non-public ranges, metadata, gateway addresses and configured exclusions. Blocked hostnames resolve during service startup. Reconfigure after changes to protected addresses or DNS. Rate limits apply across the Linux namespace.
- Windows guests use a separate IPv4 VPC with its resolver disabled, a private subnet, controller-only inbound rules and no public IP, instance role or SSH key. The controller initiates the private TLS and RDP connections. One-time credentials travel over the pinned TLS stream. The display container has no external network and no AWS identity. RDP uses certificate pinning and network-level authentication. The subnet ACL denies private ranges and gateway addresses. The guest firewall also applies the configured exclusions.
- Web access is a destination and port policy. There is no TLS inspection or guarantee that traffic on a web port is HTTP. Public sites may receive uploaded content. Use an offline profile for files that must remain isolated.
- Treat the guest, serial data and desktop as untrusted. This pilot shares a host kernel and KVM across workers. Use controlled, benign inputs while evaluating it. Review containment, OS and hypervisor updates, host access, data handling and incident response before considering hostile files or wider access.

## Development and verification

Run the service and browser logic tests from the repository root. These use a synthetic catalog and mocked cloud calls. The fixture contains dummy image digests and is unsuitable for deployment. PowerShell 7 enables Windows bootstrap parsing and audit translation checks.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
C4_ENVIRONMENTS_FILE=environments.example.json python src/environments.py
C4_ENVIRONMENTS_FILE=tests/fixtures/runtime.json PYTHONPATH=src python -m unittest discover -s tests
node --test tests/*.test.mjs
```

For a live operator test on your own deployment, install Playwright with `python -m pip install playwright` and `python -m playwright install chromium`. Run `python tests/browser_smoke.py --origin https://sandbox.example.org` with your hostname. Sign in with an idle test account. This uses one worker at a time and checks both Linux desktops, saved choices, the timeline, process tree, reload, exports, mobile layout and sign-out. Add `--check-web` to request `example.com` over HTTP and HTTPS from both guests. Use `--cape-only` to exercise the synthetic CAPEv2 import without starting a guest or submitting a file to a remote server. Use `--cape-live cape-debian` with the example catalog to submit a harmless offline script, send keyboard input, reconnect and verify the settings and report. See the [test requirements](docs/capev2.md#verification-status) before using a customized profile.

## License

C4 Sandbox is available under the [MIT License](LICENSE). The CAPEv2 patches, CAPE-loaded modules, submission helper and handler check use [GPL version 3](cape_host/README.md#source-and-licence). Debian, Ubuntu, Linux, QEMU, [noVNC](https://github.com/novnc/noVNC), FreeRDP, TigerVNC, Roboto, NGINX, OAuth2 Proxy and other dependencies retain their respective licenses. The build fetches these components separately and serves the Roboto web font with its SIL Open Font License under `/static/roboto/`. Windows Server and Windows 11 are separately licensed and are not distributed by this repository; operators prepare and stage their own images from licensed media.
