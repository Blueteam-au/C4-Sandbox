# CAPEv2 in C4 Sandbox

The default catalog runs a disposable CAPEv2 worker on the C4 Sandbox host. Use the same OIDC login to submit a file, choose its guest and analysis settings, interact with the desktop and read the result. The worker launches CAPE only after the broker assigns it a submission. C4 also supports [local JSON imports](#open-a-report) and a [separate private server](#connect-a-private-service).

## Live Linux sessions

![CAPEv2 launch settings for a harmless Linux executable](cape-settings.png)

1. Open **New task → CAPEv2 → Run a file**. Choose an authorised binary or script and select Ubuntu 24.04 LTS or Debian 13. Both example environments allow public web access by default.
2. Select **Run settings**. Choose the analysis package, optional argument preset, duration, timeout behaviour, network, CPUs, memory and resolution. Select **Apply** to review the summary before submitting. Choices are kept per environment for the current page. Selecting a different environment keeps the chosen file.
3. Select **Start live analysis**. The worker transfers the file once. The desktop opens after C4 checks the task number, machine label and SHA-256. Click inside the desktop to type or use **Send text** and press Enter. One viewer can control a guest at a time.
4. Follow the process tree, **Files** and **Network**. The preview covers selected Linux system calls, collected file metadata, DNS, TCP connection attempts and plain HTTP. A dash indicates missing attribution. The analyst terminal is separate from the submitted process tree. CAPE does not trace every manual terminal command or provide CPU and memory meters.
5. Drag the timeline to review events with input paused. **Latest** restores control. Reload to reconnect. Browser snapshots stay in the current tab and disappear on reload or when the desktop closes.
6. When CAPE finishes, C4 checks the report against the task ID and file hash. The verified report replaces the preview. Counts can differ because the preview uses observed activity and the report processes the full trace. Use **Run settings** on the report for the submitted values, **File details** for task metadata and **Download JSON** for C4's export. **History** reopens retained reports.

![An uploaded Ubuntu ELF, browser keyboard input, process tree and live network events](cape-managed.png)

**End analysis** stops a managed job and discards the guest. It does not generate a completed report. **Cancel** removes a queued job. A live connection failure leaves report processing active. C4 never retries the file automatically. An external service uses **Stop tracking**, which leaves its accepted task under that server's control.

## Managed Windows guests

When the catalog includes a `cape.managed.windows` block and one or more Windows environments, **New task → CAPEv2 → Run a file** also offers **Windows Server 2025** and **Windows 11**. Both managed Windows environments must set `live: true`. The example catalog exposes Windows Server 2025 (web or offline runs) and Windows 11 (offline runs only). Choose an authorised executable or script, review **Run settings**, then **Start live analysis**.

- **Live desktop**: QEMU exposes the guest display on a per-task Unix VNC socket. The browser attaches through the same noVNC path as Linux, so keyboard, mouse, **Send text**, snapshots, timeline pause/resume and reload reconnect work while CAPE runs. For Windows 11 the firmware and TPM boot screen appears first.
- **Live events**: CAPE's Windows monitor streams process, file and network records to the result server as per-PID `.bson` logs in the task directory. C4 tails those logs and projects process starts and file/network API calls into the existing event table, and reads DNS/TCP/HTTP from the host-side `dump.pcap` for web runs. Registry and unsupported records stay out of the live preview. Malformed or unsupported records and `.protobuf` logs set the capture-gap flag rather than guessing fields.
- **Report replacement**: the live preview is observed activity only. When CAPE finishes, C4 verifies the report against the task ID and submitted SHA-256 and replaces the preview with the processed Windows report, which can include registry, signature and artifact evidence. Counts can change because the report processes the full trace.
- **Network**: offline runs attach only the private control link and have no web adapter or default route. Web runs add a host-side user-mode adapter captured to the pcap; policy deny rules still apply. Windows 11 images require UEFI, Secure Boot and TPM in the image manifest, and a catalog that violates that is rejected before launch.
- **Retained PCAP**: for managed local web runs, after the guest stops the worker copies the task pcap from `/work/storage/analyses/<task>/dump.pcap` to `/pcaps/<capture-name>.pcap` before `/work` is cleared. The web report offers **Download PCAP** while that report record is present, and the files remain in the host directory mounted at `/pcaps` (standalone `./pcaps`, Backbone `/var/lib/c4-sandbox/pcaps`) for the lifetime of the instance. They are not pruned automatically. Offline runs, imported reports and external-service submissions have no retained local pcap. Retained captures contain raw network traffic, including payloads and credentials that may not appear in the report; protect the host directory and download access.
- **Cancellation and timeout**: **End analysis**, **Cancel**, timeout or worker loss stops QEMU and swtpm with the worker. A worker killed hard can leave its per-job overlay and TPM state in the host `cape-work` directory until the replacement worker starts and clears `/work`; check disk usage if workers are repeatedly killed.

### Windows snapshot cache and lifecycle

Managed Windows guests use a lazy, immutable VM-state snapshot cache under `/vms` instead of cold-booting Windows for every task:

- **Lazy build and timing**: the first job for a snapshot key builds the snapshot before the task is submitted. The job reports the pre-task `preparing` phase; the broker accepts it only for a managed Windows job before a task ID exists, keeps the job cancellable and extends its deadline by the profile `boot_timeout`. The UI shows **Preparing**. The builder boots a clean guest without a sample, waits up to `boot_timeout` for the control agent and display, freezes the VM through QMP, writes the frozen overlay, VM state, OVMF variables and TPM state (when TPM is enabled) as staging under `/vms/.build-<random>`, writes and hashes `manifest.json`, and commits `/vms/<key>` with an atomic rename. The first job then restores that snapshot too, so no sample runs in the build VM. Later jobs with the same key verify the manifest metadata and restore into fresh per-job files without rebuilding.
- **Cache identity and invalidation**: the key is the SHA-256 of schema version, catalog revision, host CPU/kernel/KVM fingerprint, QEMU/swtpm versions, OVMF digests, full image entry, clean-boot seed digest, network, vCPUs, memory and resolution. Changing the catalog revision, image hash, firmware/TPM flags, QEMU/OVMF/swtpm or host CPU/kernel/KVM produces a new key; stale snapshots are not restored. A snapshot that fails validation, does not match the request inputs, or fails to restore (scheduler exit, missing display or bridge socket) is invalidated, fails that job before guest startup and lets the next run rebuild; samples are never retried automatically. Build errors and cancellation fail before task submission and remove staging.
- **Permissions and lifetime**: standalone Compose mounts the writable `./cape-vms` host directory at `/vms` for the `cape` worker only; Backbone uses `/var/lib/c4-sandbox/cape-vms`. Create the host directory owned by UID/GID 10001 with mode `0700` (`sudo install -d -o 10001 -g 10001 -m 0700 cape-vms`). The worker requires a real, worker-owned `0700` root; committed snapshot directories are `0500` and files `0400` owned by UID 10001. Snapshot directories contain `disk.qcow2`, `state.bin`, `ovmf_vars.fd` for UEFI, `tpm/` for TPM images and `manifest.json`; `manifest.json` contains only metadata and hashes, but the disk and RAM state contain transient guest data, including applied public licensing configuration. Treat `/vms` as sensitive like `cape-work` and `pcaps`. The mount is never exposed to the guest and base images remain root-owned read-only files under `/app/windows`. Committed snapshots persist across worker restarts and container re-creation until invalidated, pruned or removed.
- **Worker startup cleanup**: a killed builder can leave an orphan staging directory. Worker startup calls `cape_snapshots.cleanup_staging()` to remove `/vms/.build-*` staging directories left by interrupted builds while preserving committed key directories. Failed or interrupted builds also remove their own staging directory.
- **Cold-boot fallback**: if the `/vms` mount is missing, not a worker-owned `0700` directory, unwritable (including a read-only mount), or free space on `/vms` is below `memory_mib + 8 GiB` (`SNAPSHOT_MARGIN_MIB = 8192`), snapshot preparation is skipped with a generic local log line (no paths or secrets) naming the fallback reason, and the job uses the existing disposable cold-boot flow for that run (`snapshot=None`). This keeps deployments without the mount working and lets full caches continue on cold boot until pruned or expanded. Build and restore failures still fail closed as described above.
- **TPM gate**: `TPM_SNAPSHOTS_ENABLED = False` in `src/cape_snapshots.py` is the default until live validation proves deterministic cross-process Windows 11 TPM/Secure Boot restore (the Task 9 validation gate). While disabled, TPM images such as Windows 11 emit a generic fallback log line and use cold boot, while Server 2025 snapshots continue to work. After that live validation passes, set `TPM_SNAPSHOTS_ENABLED = True` in the worker image before deployment so TPM images restore Secure Boot OVMF variables and frozen TPM state into fresh per-job copies. Do not enable an unvalidated TPM snapshot path.
- **Disk budget**: budget the read-only base images under `/var/lib/c4-sandbox/windows/`, Docker layers, at least one per-job overlay under `/work` (`disk_gib + 8 GiB` admission), and committed snapshots under `/vms`. Snapshot admission requires `memory_mib + 8 GiB` free on `/vms` for each new key; actual snapshots include the VM-state file (`state.bin`), the frozen disk overlay, OVMF variables and TPM state. Multiple profiles, networks or hardware settings create separate keys, so limit run settings choices to bound cache growth and include snapshot growth in host capacity planning.
- **Maintenance, teardown and rollback**: `src/cape_snapshots.py` (also installed in the `cape-managed` worker image) provides `list`, `verify` (`--hashes` for full SHA-256 checks), `remove <key>` and `prune`. `prune` removes malformed snapshots and keys that do not match the current host, tool versions, OVMF digests or catalog revision. Run maintenance while the stack is stopped or drained. `docker compose down` and `down -v` do not remove host directories: standalone teardown leaves `./cape-work`, `./pcaps` and `./cape-vms` in place; clear `/var/lib/c4-sandbox/cape-vms/*` (or standalone `./cape-vms/*`) after stopping when removing cached state. On rollback or teardown remove the snapshot directory or its contents; jobs then either rebuild or fall back to cold boot while staged base images remain untouched. Rebuilt base images change the catalog/image key, so old snapshots are never restored.

### Image preparation and staging

Base images are never downloaded, built or committed by this repository. Prepare Windows Server 2025 and Windows 11 from licensed media with the committed build recipe in [guest/windows/build/README.md](../guest/windows/build/README.md) and [guest/windows/README.md](../guest/windows/README.md). On the sandbox host the committed recipe and `guest/windows/build/build.py` rebuild both base images at setup from the offline input bundle under `/var/lib/c4-sandbox/windows-media/`; no durable image store is kept. A fresh setup reruns the build, generates runtime image hashes/manifests and verifies the rebuilt images before workers start, and the image build is a long-running setup stage requiring extra temporary disk for media, one raw/install disk and compressed outputs. Routine reconfiguration reuses the staged host images and runtime catalog. Images are unactivated, with no baked product key, site addresses, keys or samples. Licensing is applied per job from the catalog's public `cape.managed.windows.license` block, carried in the read-only `C4SEED` CD.

Stage the compressed qcow2 files on the host in `/var/lib/c4-sandbox/windows/` as root-owned regular files with mode `0444` in a root-owned directory with mode `0711`. Each host filename must equal the basename of the corresponding catalog `path`: the example catalog uses `windows-server-2025-cape.qcow2` and `windows-11-cape.qcow2`, while the Backbone site catalog uses `server-2025.qcow2` and `client-11.qcow2`. Adjust the source names below if your catalog uses different paths.

```sh
sudo install -d -o root -g root -m 0711 /var/lib/c4-sandbox/windows
sudo install -o root -g root -m 0444 windows-server-2025-cape.qcow2 /var/lib/c4-sandbox/windows/
sudo install -o root -g root -m 0444 windows-11-cape.qcow2 /var/lib/c4-sandbox/windows/
sha256sum /var/lib/c4-sandbox/windows/*.qcow2
```

Copy each SHA-256 into `cape.managed.windows.images.<name>.sha256` in the catalog, then verify and write the manifest (the directory is root-owned `0711` and the command writes the root-owned `0444` manifest, so run it with `sudo`):

```sh
sudo env C4_ENVIRONMENTS_FILE=environments.json PYTHONPATH=src \
  python3 -m environments --verify-images /var/lib/c4-sandbox/windows
```

The directory must be a real non-group/world-writable directory, and each image must be a regular non-writable file matching the catalog hash. The command writes a root-owned `0444` `.verified.json` manifest recording the catalog revision and each image's name, size and SHA-256. Workers verify the manifest revision, file type, permissions and size at startup without rehashing multi-gigabyte images, and refuse to start if the manifest is missing, stale or mismatched. Re-run `--verify-images` after changing an image, its catalog hash or the catalog revision. The Ansible deployment runs the same verification during `configure`, so re-running `configure` repairs a stale manifest.

### Licensing bootstrap

`cape.managed.windows.license` is optional public configuration with bounded validation:

```json
"license": {
  "key": "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX",
  "kms": "kms.example.internal:1688",
  "activate": false
}
```

At boot the `C4Agent` scheduled task in the guest configures the fixed-MAC control and optional web adapters, installs an inbound Windows Firewall rule allowing TCP 8000 to the CAPE agent, and starts the agent. It also applies `key` with `slmgr.vbs /ipk`, `kms` with `/skms` and, only when `activate` is `true`, `/ato`. Each step has a bounded timeout (30 seconds), runs hidden, and logs only a generic local failure line. License failures never block the CAPE agent or the analysis. The key and command output are never sent to the live channel, saved in reports or baked into the base image, and the seed CD is removed with the per-job directory. Treat the values as public site configuration, not secrets.

### Capacity and disk budget

A Windows-capable catalog must set `cape.workers` to `1`: the disk-backed worker shares fixed `/work` paths and a second replica would collide. Size the shared `cape.managed` worker for the largest Windows profile plus overhead: the example uses 4 vCPUs and 12,288 MiB memory, with profiles up to 4 vCPUs and 8,192 MiB, and `max(memory_mib) + 2048 <= worker_memory_mib`. Scratch is the host directory `/var/lib/c4-sandbox/cape-work` mounted at `/work`.

Plan disk on the host for both compressed base images, Docker layers, and at most one sparse per-job overlay per run (the example declares 64 GiB for Server 2025 and 80 GiB for Windows 11). Before creating an overlay the worker checks free space on `/work` and rejects the job if `disk_gib + 8 GiB` does not fit. The worker exits after one job and clears its job directory, including overlay, OVMF variables, swtpm state, seed, sample, database, logs, reports and the job-local pcap after the retained copy is made; Linux jobs sharing `/work` are cleared on the next worker startup. Retained captures under the host `pcaps` directory accumulate for the lifetime of the instance, so include them in disk budgeting and monitoring. The reference Backbone sizing is a 250 GiB root disk. Increase capacity only after measuring image sizes, retained capture growth and real overlay consumption.

### Cleanup, retention and rollback

Managed Windows reports follow the same [C4 retention](../README.md#capacity-and-retention) as Linux: bounded in memory, private to the submitting operator, evicted after 30 minutes or the newest 64. The worker removes job state after each Windows job and at startup. On teardown, stop the stack with `docker compose --env-file .env --env-file .runtime.env down`; the host `cape-work`, `pcaps` and `cape-vms` directories are not removed by `down` or `down -v`. Clear stale work contents (`sudo rm -rf /var/lib/c4-sandbox/cape-work/*`) and cached snapshots (`sudo rm -rf /var/lib/c4-sandbox/cape-vms/*`) while stopped when needed. Retained PCAP files remain under the host `pcaps` directory until you remove them or the instance is destroyed. To roll back Windows support, drain CAPEv2 jobs, remove the Windows `cape.environments[]` entries and the `cape.managed.windows` block (or restore the previous catalog and pin), regenerate `.runtime.env`, rebuild/recreate services, and optionally delete the staged images and `.verified.json` from `/var/lib/c4-sandbox/windows/`. Linux managed CAPEv2 and Interactive Windows EC2 are unaffected.

### Privacy and live limitations

Live Windows projection is intentionally narrower than the final report. It shows process starts and bounded file/network API names with paths and destination hosts or addresses, plus DNS/TCP/HTTP metadata from the host-side pcap. It does not show raw command lines, URL query strings, HTTP headers, request/response bodies, raw memory buffers, credentials or registry values. File paths, names and process/module paths can still be sensitive. The live preview attributes network events from the pcap only where time and destination match; the responsible process may remain unknown, and an observed call does not prove success. Malformed or unsupported logs and pcap records produce a gap flag; a quiet preview cannot establish that a file is safe. Keep exported reports private and use benign inputs while evaluating the service.

## Open a report

1. Sign in and choose **New task → CAPEv2 → Open an existing report → Open example** to view [synthetic data](../src/static/cape-example.json). This runs no sample.
2. For your own report, select **Open an existing report** if the action picker is visible, choose an uncompressed UTF-8 `report.json` and select **Open report**. The file must contain `info.id` and `target.file.sha256` for a file analysis. Imports accept the same upload limit as interactive sessions, 8 MiB in the example.
3. Choose **Overview**, **Signatures** or **Artifacts**. To investigate a registry event, select **Registry** on the overview, expand the event, then follow its PID when available. **History** reopens retained reports. **Download JSON** exports the selected evidence in C4's format.

The import worker reads the JSON locally. It never runs the file or fetches URLs or attachments mentioned in it. An imported task ID and hash are claims from the report. Keep the original separately if you need a complete evidence record. Imports do not boot a VM or submit a task to CAPE.

## Configuration

Edit the [catalog](../environments.example.json) selected by [C4_ENVIRONMENTS_FILE](../README.md#configuring-the-runtime). Run `python3 src/environments.py --check` and follow the [startup procedure](../README.md#network-and-startup) after changes. The generated Compose files select one of three operating modes.

| Mode | Catalog |
| --- | --- |
| Managed Linux | Keep `cape.managed`, an empty `api_url`, at least one Linux worker and one or more live environments with a Linux `profile`. |
| Managed Linux and Windows | As above, plus `cape.managed.windows` with staged image hashes and profiles, one or more live `platform: windows` environments, and `cape.workers` set to 1. The `cape-work` host directory mounted at `/work` replaces the Linux `/work` tmpfs. |
| Import only | Remove `managed`, set `api_url` to an empty string and `environments` to `[]`. Keep a positive worker count. This mode disables worker networking. |
| External | Replace the entire `cape` section with the [private service settings](#external-configuration). |

Omit the entire `cape` section or set its worker count to zero to hide CAPEv2. Keep an enabled Interactive profile for the default workspace.

### Run settings

The operator defines lists of approved choices for each environment. The first value is the default. The UI renders fixed values read-only. A managed environment can use the following `run` object.

```json
{
  "duration": [120, 60, 300, 600],
  "package": ["auto", "bash", "python", "generic"],
  "arguments": ["", "--version", "--help"],
  "enforce_timeout": [true, false],
  "procdump": [false],
  "network": ["web", "offline"]
}
```

- `profile` links the guest image, boot timeout and allowed hardware to a Linux entry in `profiles`. CPU, RAM and resolution come from its `hardware` group. The first duration in seconds must match `analysis_seconds`. Reserve the boot timeout and at least 30 additional seconds in `deadline_seconds` for startup and processing.
- `auto` asks CAPE to choose the package. `generic` runs an executable, `bash` and `python` select interpreters. Use simple space-separated argument presets up to 160 characters. Do not enter secrets. Presets are visible to operators, including in exported settings. No raw shell syntax or arbitrary CAPE options are accepted.
- `enforce_timeout` requests the entire analysis period. Turning it off lets CAPE finish earlier. `procdump` controls Linux child-process dumps. It defaults to false to reduce scratch usage and avoid races with short-lived processes. The normalized export excludes memory contents.
- `network` can narrow a web profile to offline. Offline profiles cannot be expanded. The web policy is shared with Interactive Linux. Web access can transmit data to public sites.
- The browser sends the original bytes as the POST body with the catalog revision and selected JSON values in `X-C4-Environment` and `X-C4-CAPE-Settings`. The broker and worker both validate the selection. The original name stays in C4. CAPE receives a generic basename with a safe extension. Its private endpoint, machine label and credentials stay outside the browser.

### Isolation and lifetime

Each worker runs one job. A managed submission uses the pinned CAPEv2 Python environment, a fresh SQLite database, the upstream scheduler, result server, Linux agent and report processor. The [C4 machinery plugin](../cape_host/c4.py) boots one diskless QEMU/KVM guest with the selected kernel, memory, CPUs and display. The live bridge follows the same task over a private Unix socket. No REST service, shared database, libvirt service or separate permanent CAPE host is required.

The worker needs `/dev/kvm` and `/dev/net/tun`. Its bootstrap configures a private control tap and nftables, drops capabilities and switches to UID 10001 before accepting work. The tap only carries agent and result traffic. Forwarding is blocked. Web runs use a second QEMU network adapter subject to the configured deny ranges and web/DNS policy. QEMU captures that adapter for analysis. Offline runs omit it. The Linux agent runs as root inside the guest. Use a dedicated host, review the isolation boundary and evaluate only with benign files.

`cape.managed` pins a full upstream Git revision and sets a private non-overlapping /30 control link, result server port, live polling interval, worker CPUs, memory and scratch limits. The [image](../Dockerfile) uses CAPE's locked dependencies and applies the two reviewed patches in [cape_host](../cape_host). The guest package list must include Python 3, sudo, strace and the desktop tools. Rebuild and retest both guest and worker when changing the catalog.

On completion, cancellation, timeout or loss of the broker, the worker exits. Docker removes the private tmpfs containing the sample, database, temporary packet capture, logs and raw report; managed local web runs retain a copy of the task PCAP in the host `pcaps` directory first. When local Windows is configured, `compose.cape-windows.yml` replaces `/work` with the host directory `/var/lib/c4-sandbox/cape-work` mounted at `/work` and mounts the snapshot cache at `/vms`; the worker verifies staged image manifests, clears stale `/work` and orphan snapshot staging on startup, and removes all Windows job state after each Windows job while keeping committed `/vms` snapshots. The broker retains the bounded report under the operator's C4 identity. CAPE task numbers are local to a worker and can repeat. Use the C4 session ID to identify a run. Increase `cape.workers` only after budgeting CPU, RAM and scratch space for each additional guest; local Windows requires exactly one CAPE worker. Imports and submissions share those slots.

### External configuration

For a private endpoint, replace the `cape` object in the catalog. This example uses illustrative machine labels. Replace them with labels from your server. Only expose guests you have validated and are licensed to operate.

```json
{
  "cape": {
    "workers": 1,
    "api_url": "https://192.168.50.10/apiv2",
    "environments": [
      {"id": "review", "label": "Review desktop", "machine": "review-01", "platform": "windows", "analysis_seconds": 120},
      {"id": "lab", "label": "Ubuntu desktop", "machine": "capelinux", "platform": "linux", "analysis_seconds": 120, "live": true}
    ],
    "deadline_seconds": 900,
    "poll_seconds": 5,
    "report_mib": 16
  }
}
```

| Setting | Behaviour |
| --- | --- |
| `workers` | 0–8 connector processes on the C4 controller. Each handles one import or tracks one remote submission. The private server controls its own guest capacity and queue. |
| `api_url` | Empty for imports. For submissions use HTTPS, a private RFC 1918 IPv4 address, optional port and exactly `/apiv2`. The certificate must contain that IP in its subject alternative names. Redirects are refused. |
| `environments` | Up to 64 ordered choices with unique IDs. The browser selects an ID. Each `machine` is one server label and `platform` can be `windows` or `linux`. Blank values delegate that selection to the server. Avoid unspecified machines on mixed-trust servers. |
| `environments[].live` | Optional boolean, default false. Requires a private endpoint, a specific machine and `platform: linux`. Install the [host integration](../cape_host/README.md) first. Leave this off for Windows and standard report-only servers. |
| `analysis_seconds` | Requested CAPEv2 task timeout from 30 to 3,600 seconds. Leave at least 30 seconds before the tracking deadline and budget extra time for the server queue and report processing. |
| `deadline_seconds` | 60–7,200 seconds after dispatch for C4 to track the job. The separate `limits.queue_timeout` applies while waiting for a C4 worker. |
| `poll_seconds` | 2–60 seconds between status requests. Check server rate limits when increasing concurrency. |
| `report_mib` | 1–32 MiB for the response from the private report endpoint. Increasing it does not increase the browser upload limit. |

External environments can also define `run` lists for duration, package, argument presets, timeout enforcement, `priority` (1–10), `memory` (boolean) and `route` (approved identifiers). The external server owns its VM hardware, guest images, networking, collectors and retention. Only enable choices supported by that server.

### Connect a private service

1. Review your CAPEv2 version against the [API implementation](https://github.com/kevoreilly/CAPEv2/blob/master/web/apiv2/views.py), [API configuration](https://github.com/kevoreilly/CAPEv2/blob/master/conf/default/api.conf.default) and [JSON reporter](https://github.com/kevoreilly/CAPEv2/blob/master/modules/reporting/jsondump.py). Require token authentication for file creation, status and report access. Use a dedicated service account with permission to download reports. Enable uncompressed JSON reporting. Keep external uploads and sharing disabled unless separately authorised.
2. Limit the private TLS listener to the connector and these routes. Limit connector egress at the host or network firewall. The submission overlay enables Docker bridge networking. The application validates the endpoint and server certificate, but the bridge itself does not restrict outbound destinations.

   | Request | Expected response |
   | --- | --- |
   | `POST /apiv2/tasks/create/file/` | Exactly one ID in `data.task_ids`. C4 sends one multipart file using a generic filename with a safe extension, plus configured machine, platform and selected task options. |
   | `GET /apiv2/tasks/status/{id}/` | The state in `data`. C4 waits for `reported` after guest execution and processing. |
   | `GET /apiv2/tasks/get/report/{id}/json/` | A plain file report whose task ID and target SHA-256 match the submission. C4 discards mismatches. |
   | `GET /apiv2/c4/live/{id}/` | Optional C4 WebSocket upgrade for live machines. Only the connector may use this route. It sends a one-task bearer proof instead of the CAPE service token. |

3. Provision `cape-private/token` with the raw service token and `cape-private/ca.pem` with the trusted CA certificate bundle under the Compose project directory. On a standard Linux Docker host, use UID and GID 10001, mode 0500 for the directory and 0400 for both files. Keep the parent directory private. Never put a token in the catalog, image, shell command, Git or browser. Only the CAPEv2 worker mounts this directory, read-only. Recreate workers after credential rotation.
4. Validate and [restart the configured stack](../README.md#network-and-startup). Select **CAPEv2 → Run a file**, pick an environment, then upload an authorised harmless test file. The submission action sends a copy to your server. Verify the task number, selected guest, status changes and sample digest against the server. Check the configured network policy independently.
5. To disable submissions, drain the connector queue, reconcile accepted tasks on the server, clear `api_url`, regenerate settings and recreate the services with `--remove-orphans`. Verify that only import is offered and revoke the service token when retiring the integration.

**Stop tracking** ends C4's wait. An accepted remote task can still run and retain its data. A timeout or a lost submission response can also leave a remote task behind. Check CAPEv2 before repeating the submission. The connector does not automatically retry an upload, cancel remote work or delete server evidence.

## Reading the report

- **Overview** shows the available target and task metadata, score, families and target YARA rule names. Activity counters filter the event table. **Signatures** shows supplied descriptions, numeric severities and technique IDs. **Artifacts** shows dropped-file and payload metadata. C4 does not download extracted binaries.
- **Processes** uses the reported process list or tree. **Debug** includes process, registry, system and selected API activity. **Network** can include DNS answers, HTTP(S) hosts and paths, TCP and UDP destinations and domains. **Files** includes reported operations and artifact names. Coverage depends on the server's reporting modules and guest collectors.
- For a Linux guest, CAPEv2's optional strace processor can provide process times and file calls. **Read** and **Write** require transferred bytes and a file descriptor annotated with a path. **Delete** covers successful removals. **API calls** includes renames and opens for writing. Time-of-day values assume the guest clock matches the report clock and appear only within a known task interval. Short-lived files can be missing or empty in **Artifacts** even when a write is visible.
- C4 matches basic and extended HTTP entries by capture time, method and destination, keeping the response status when present. An HTTP status describes the response. The process responsible for packet-level activity can still be unknown.
- A dash indicates unavailable attribution or time. Timeline review omits untimed events until **Latest**. Selecting an overview counter restores the full timeline. **Observed** records evidence without asserting that an operation succeeded. A missing observation cannot establish that a file is safe.
- The dashboard uses a bounded subset of fields. It omits captured command-line arguments, extracted configuration values, HTTP headers and URL query strings. Names, paths and descriptive text can still be sensitive. Keep reports private. C4 limits the event count, normalized report size, signatures (64) and artifacts (96) and flags truncated results. The original server report may contain additional details.
- [C4 retention](../README.md#capacity-and-retention) applies to the in-memory C4 copy. The operator's OIDC identity limits report access in C4. An external CAPEv2 server stores its own copy under the service account and requires separate access and deletion policies.

## Verification status

The automated tests cover the catalog, broker, worker options, report verification, local API fixtures, a simulated display and incremental evidence. The signed-in [browser test](../tests/browser_smoke.py) with `--cape-only` uses a synthetic import.

With the example catalog, `--cape-live cape-debian` submits a harmless Bash script offline. The test expects a 60-second duration, the `--version` argument preset, 2 vCPUs, 2 GiB RAM and a 1024 × 768 display. It checks the argument, CPU count, display and absence of a default route inside the guest. It types a message into the analyst terminal and checks that the submitted script sees it, then exercises timeline review, reconnect, report settings and JSON export. Custom catalogs must allow these choices for this test.

An isolated deployment with [CAPEv2 at dadfb441](https://github.com/kevoreilly/CAPEv2/tree/dadfb44166a7e0b5019dc5df0172a3a517996907) used an Ubuntu 24.04 guest for a harmless compiled ELF and a Debian 13 guest for offline scripts. The Ubuntu run checked public DNS, HTTP and HTTPS to `example.com`, the HTTP response in the report, keyboard input and file evidence from the same guest. The test used synthetic operator identities. Verify your own sign-in, isolation and retention policies before enabling submissions.

Managed Windows support is covered by offline tests for catalog validation, image verification and manifest rejection, QEMU/OVMF/swtpm command construction, seed and licensing parsing, per-job cleanup and free-space admission, snapshot build/restore and preparing flow, live BSON/pcap projection (including `test_cape_host`, which needs `requirements-dev.txt` for dpkt), and report normalization. A live acceptance run on a disposable deployment on 2027-01-01 rebuilt both staged base images from the offline media bundle on the sandbox host and passed the two-run Windows smoke test: Windows Server 2025 web runs built a snapshot once (`preparing` phase), restored it for the second run without rebuilding, produced live desktop/events and verified reports (631 and 636 report events, 88 and 92 live events) with retained/downloadable PCAPs (218,532 and 219,014 bytes), and confirmed the second run saw the clean guest marker. Windows 11 offline runs passed with the documented cold-boot fallback because `TPM_SNAPSHOTS_ENABLED` remains `False` pending the TPM snapshot restore validation gate (308 and 313 report events, clean marker reset, no retained PCAP). The disposable deployment and temporary media were removed afterward. TPM snapshot restore validation, worker-restart/killed-worker cleanup, cancellation/timeout, interactive input/reload and Linux/EC2 regression checks remain to be exercised before production reliance; see the Backbone live acceptance checklist.
