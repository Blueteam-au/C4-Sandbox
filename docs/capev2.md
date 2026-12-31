# CAPEv2 in C4 Sandbox

**CAPEv2** offers three ways to work. Import an existing report, submit a file for a report, or interact with a live Linux guest during a submission. The first two use the existing JSON format and [upstream CAPEv2 API](https://github.com/kevoreilly/CAPEv2/blob/master/web/apiv2/urls.py). Live mode requires an additional [C4 component on the CAPE host](../cape_host/README.md). The C4 controller never installs CAPEv2 or boots a second VM for a CAPE task.

![Synthetic CAPEv2 report with findings, process tree and event table](cape.png)

## Open a report

1. Sign in and choose **New task → CAPEv2 → Open example** to view [synthetic data](../src/static/cape-example.json). This runs no sample.
2. For your own report, select **Open an existing report** if the action picker is visible, choose an uncompressed UTF-8 `report.json` and select **Open report**. The file must contain `info.id` and `target.file.sha256` for a file analysis. Imports accept the same upload limit as interactive sessions, 8 MiB in the example.
3. Choose **Overview**, **Signatures** or **Artifacts**. To investigate a registry event, select **Registry** on the overview, expand the event, then follow its PID when available. **History** reopens retained reports. **Download JSON** exports the selected evidence in C4's format.

The import worker reads the JSON locally. It never runs the file or fetches URLs or attachments mentioned in it. An imported task ID and hash are claims from the report. Keep the original separately if you need a complete evidence record. The example uses an isolated worker with networking disabled.

## Live Linux sessions

![The C4 desktop and CAPEv2 telemetry from one Ubuntu guest. A harmless test form confirmed keyboard input, then fetched a local text file.](cape-live.png)

1. Choose **New task → CAPEv2 → Submit to private CAPEv2** and select an environment marked **Live desktop**. Check the server's network and retention policy before uploading a file.
2. Choose **Start live analysis**. CAPE can report a task as running while the VM is still restoring. The desktop opens after C4 checks the task number, machine and SHA-256. One viewer can interact at a time. Click inside the desktop to type or use **Send text**. The text button leaves Enter to you.
3. Watch the process tree, **Files** and **Network** panels. The preview uses selected Linux system calls, collected file metadata and packet headers. DNS queries, TCP connection attempts and plain HTTP can appear during the run. Packet evidence without a PID stays unattributed. Counters show events and artifacts. This integration does not supply CPU or RAM meters.
4. Use the timeline to inspect earlier activity with input disabled. **Latest** restores input. Reload to reconnect to a running task. Browser snapshots stay in the current tab and disappear on reload or when the desktop closes.
5. After execution, C4 closes the viewer and checks the final report against the task ID and file hash. The report replaces all provisional events. Preview times describe when the host observed evidence. The report can add, consolidate or omit records and use different timestamps. A gap indicator means some live evidence may be missing.

If live mode is unavailable, C4 keeps waiting for the report. It never sends the file a second time. **Stop tracking** disconnects C4 and ends local collection. CAPE can still finish the task and retain its findings.

## Configuration

The [environment file](../README.md#configuring-the-runtime) controls which actions appear. Keep at least one interactive profile enabled. Omit `cape` or set `cape.workers` to zero to hide the CAPEv2 option. The shipped catalog has one worker and an empty `api_url`, which enables import only.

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

The interactive hardware, guest image and web settings apply to C4's own VMs. CAPEv2 owns its guest images, VM resources, networking, collectors and retention. Selecting an environment in C4 requests a preconfigured machine. It does not create or reconfigure one.

### Connect a private service

1. Review your CAPEv2 version against the [API implementation](https://github.com/kevoreilly/CAPEv2/blob/master/web/apiv2/views.py), [API configuration](https://github.com/kevoreilly/CAPEv2/blob/master/conf/default/api.conf.default) and [JSON reporter](https://github.com/kevoreilly/CAPEv2/blob/master/modules/reporting/jsondump.py). Require token authentication for file creation, status and report access. Use a dedicated service account with permission to download reports. Enable uncompressed JSON reporting. Keep external uploads and sharing disabled unless separately authorised.
2. Limit the private TLS listener to the connector and these routes. Limit connector egress at the host or network firewall. The submission overlay enables Docker bridge networking. The application validates the endpoint and server certificate, but the bridge itself does not restrict outbound destinations.

   | Request | Expected response |
   | --- | --- |
   | `POST /apiv2/tasks/create/file/` | Exactly one ID in `data.task_ids`. C4 sends one multipart file using a generic filename with a safe extension, plus timeout and any configured machine and platform. |
   | `GET /apiv2/tasks/status/{id}/` | The state in `data`. C4 waits for `reported` after guest execution and processing. |
   | `GET /apiv2/tasks/get/report/{id}/json/` | A plain file report whose task ID and target SHA-256 match the submission. C4 discards mismatches. |
   | `GET /apiv2/c4/live/{id}/` | Optional C4 WebSocket upgrade for live machines. Only the connector may use this route. It sends a one-task bearer proof instead of the CAPE service token. |

3. Provision `cape-private/token` with the raw service token and `cape-private/ca.pem` with the trusted CA certificate bundle under the Compose project directory. On a standard Linux Docker host, use UID and GID 10001, mode 0500 for the directory and 0400 for both files. Keep the parent directory private. Never put a token in the catalog, image, shell command, Git or browser. Only the CAPEv2 worker mounts this directory, read-only. Recreate workers after credential rotation.
4. Validate and [restart the configured stack](../README.md#network-and-startup). Select **CAPEv2 → Submit to private CAPEv2**, pick an environment, then upload an authorised harmless test file. The submission action sends a copy to your server. Verify the task number, selected guest, status changes and sample digest against the server. Check the configured network policy independently.
5. To disable submissions, drain the connector queue, reconcile accepted tasks on the server, clear `api_url`, regenerate settings and recreate the services with `--remove-orphans`. Verify that only import is offered and revoke the service token when retiring the integration.

**Stop tracking** ends C4's wait. An accepted remote task can still run and retain its data. A timeout or a lost submission response can also leave a remote task behind. Check CAPEv2 before repeating the submission. The connector does not automatically retry an upload, cancel remote work or delete server evidence.

## Reading the report

- **Overview** shows the available target and task metadata, score, families and target YARA rule names. Activity counters filter the event table. **Signatures** shows supplied descriptions, numeric severities and technique IDs. **Artifacts** shows dropped-file and payload metadata. C4 does not download extracted binaries.
- **Processes** uses the reported process list or tree. **Debug** includes process, registry, system and selected API activity. **Network** can include DNS answers, HTTP(S) hosts and paths, TCP and UDP destinations and domains. **Files** includes reported operations and artifact names. Coverage depends on the server's reporting modules and guest collectors.
- For a Linux guest, CAPEv2's optional strace processor can provide process times and file calls. **Read** and **Write** require transferred bytes and a file descriptor annotated with a path. **Delete** covers successful removals. **API calls** includes renames and opens for writing. Time-of-day values assume the guest clock matches the report clock and appear only within a known task interval. Short-lived files can be missing or empty in **Artifacts** even when a write is visible.
- C4 matches basic and extended HTTP entries by capture time, method and destination, keeping the response status when present. An HTTP status describes the response. The process responsible for packet-level activity can still be unknown.
- A dash indicates unavailable attribution or time. Timeline review omits untimed events until **Latest**. Selecting an overview counter restores the full timeline. **Observed** records evidence without asserting that an operation succeeded. A missing observation cannot establish that a file is safe.
- The dashboard uses a bounded subset of fields. It omits raw arguments, extracted configuration values, HTTP headers and URL query strings. Names, paths and descriptive text can still be sensitive. Keep reports private. C4 limits the event count, normalized report size, signatures (64) and artifacts (96) and flags truncated results. The original server report may contain additional details.
- [C4 retention](../README.md#capacity-and-retention) applies to the in-memory C4 copy. The operator's OIDC identity limits report access in C4. CAPEv2 stores its own copy under the service account and requires separate access and deletion policies.

## Verification status

The repository tests cover local API fixtures, the actual Unix socket broker, a simulated display, incremental evidence and the task lifecycle. The signed-in browser check with `--cape-only` uses a synthetic import. Use `--cape-live lab` with the desired live environment ID to submit one harmless Bash script, inspect live events, exercise reconnect and verify the export.

An isolated Ubuntu 24.04 test with [CAPEv2 at dadfb441](https://github.com/kevoreilly/CAPEv2/tree/dadfb44166a7e0b5019dc5df0172a3a517996907) also verified actual mouse and keyboard input, a local DNS and HTTP request, matching captured files and report replacement. It used synthetic operator identities. Test your own guest, sign-in, isolation and retention policies before enabling submissions.
