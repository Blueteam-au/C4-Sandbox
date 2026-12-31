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

On completion, cancellation, timeout or loss of the broker, the worker exits. Docker removes the private tmpfs containing the sample, database, packet capture, logs and raw report. The broker retains the bounded report under the operator's C4 identity. CAPE task numbers are local to a worker and can repeat. Use the C4 session ID to identify a run. Increase `cape.workers` only after budgeting CPU, RAM and scratch space for each additional guest. Imports and submissions share those slots.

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
