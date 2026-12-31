# CAPEv2 worker components

**C4-managed deployments** build these components automatically from the [environment catalog](../docs/capev2.md#configuration). Each worker uses the pinned upstream code, the `c4` machinery plugin, a local task database, the live auxiliary and a Unix socket in the worker. The managed-only patch passes argument presets to generic executables and lets CAPE recognise that the optional routing daemon is absent. C4 configures the control link and firewall before registering a worker. The instructions below apply only to a separate private API.

## External CAPEv2 hosts

Install this optional component on a **private, dedicated CAPE analysis host**. A single CAPE task owns the VM. Its scheduler starts and stops a small companion that reads the task's own files and connects to its local VNC socket. The C4 worker carries both display traffic and selected events over one private TLS connection. The browser uses the existing authenticated C4 session. No second file execution or second guest agent is required.

This is an experimental integration for [CAPEv2 revision dadfb441](https://github.com/kevoreilly/CAPEv2/tree/dadfb44166a7e0b5019dc5df0172a3a517996907), tested with a single Linux KVM guest. Standard CAPE installations continue to work with [report-only submissions](../docs/capev2.md#connect-a-private-service). Live mode requires the auxiliary and the C4 WebSocket route below. A small, opt-in result server change makes Linux process and file events available before the trace upload ends. Review it again whenever CAPE changes.

## 1. Prepare the guest and the private API

First verify a normal CAPE file task through C4. Require token authentication for all three REST routes. Give the connector its own service identity and note its numeric user ID. Check that the server records the owner, honours a specific machine, retains the task's `custom` field, and accepts `enforce_timeout=1`. Keep CAPE's API, guest agent, database, result server and VNC off the public network. Apply your site's firewall policy on the guest network independently of the C4 controller.

Create a clean graphical Linux snapshot with the CAPE agent and working `strace`. Confirm that applications launched by the analyser can reach the guest desktop. Give each machine its own VNC Unix socket. A libvirt example follows.

```xml
<graphics type='vnc'>
  <listen type='socket' socket='/run/c4-displays/capelinux.sock'/>
</graphics>
```

Only QEMU and the analysis service should have access to the display. On the test host QEMU ran as `libvirt-qemu` and CAPE as `cape`. The example uses a default ACL so CAPE can reconnect after snapshot restore. Change the identities for your system. Check the actual socket permissions after every restore and confirm no TCP display listener exists.

```sh
install -d -o libvirt-qemu -g cape -m 2750 /run/c4-displays
setfacl -m d:u:cape:rw,d:m:rwx /run/c4-displays
install -d -o cape -g www-data -m 2750 /run/c4-cape
```

Recreate these directories and permissions at boot, before the services start. Only the companion and the private proxy need the second directory. Its setgid bit lets the proxy group reach each new task socket. Keep all other users out of both directories.

## 2. Install and check the host component

The commands use an existing CAPE checkout and a reviewed C4 Sandbox checkout. Install a copy of the `cape_host` directory, including `__init__.py`, in a separate location. Use Python 3.11 or later. Keep the installed code and configuration read-only for the service. Substitute your local paths throughout.

```sh
sandbox=/opt/C4-Sandbox
cape=/opt/CAPEv2
live=/opt/c4-live
install -d -m 0755 "$live"
cp -R "$sandbox/cape_host" "$live/"
python3 -m venv "$live/venv"
"$live/venv/bin/python" -m pip install -r "$live/cape_host/requirements.txt"
install -m 0644 "$live/cape_host/c4live.py" "$cape/modules/auxiliary/c4live.py"
install -d -o root -g cape -m 0750 /etc/c4-live
install -o root -g cape -m 0640 "$live/cape_host/bridge.example.json" /etc/c4-live/bridge.json
```

Edit [bridge.json](bridge.example.json) before enabling the service. Set `owner_id` to the connector's numeric CAPE user ID. Map each allowed CAPE machine label to its exact guest IPv4 address, unique display socket and the destination ports that carry plain HTTP. The same label must appear in the C4 environment. `poll_ms` accepts 50–2,000 ms. `max_events` accepts 1–100,000. Keep it at or below the controller's `limits.events`. Credentials stay out of this file.

Drain the server before modifying its checkout. As the checkout owner, confirm a clean copy of the tested version. Check and apply [resultserver.patch](resultserver.patch). Use CAPE's own interpreter for the handler test.

```sh
cd "$cape"
test "$(git rev-parse HEAD)" = dadfb44166a7e0b5019dc5df0172a3a517996907 &&
  git apply --check "$live/cape_host/resultserver.patch" &&
  git apply "$live/cape_host/resultserver.patch" &&
  PYTHONPATH=. .venv/bin/python "$live/cape_host/check_resultserver.py"
```

The check exercises the real upload handler in a temporary directory with the option on and off. When enabled, only `logs/strace.log` uploads use unbuffered writes and the temporary prefix `.c4_trace_`. The upload limit, digest and final rename remain in CAPE. This switch affects Linux trace uploads on the host. It does not grant a live viewer to every task.

## 3. Merge the CAPE settings

Add the following keys to the named configuration files, preserving your other settings. Use your actual paths. Restart the affected CAPE services after checking the configuration.

```ini
# conf/auxiliary.conf
[c4live]
enabled = yes
interpreter = /opt/c4-live/venv/bin/python
root = /opt/c4-live
config = /etc/c4-live/bridge.json

[sniffer]
enabled = yes
resolve_tap = yes

# conf/cuckoo.conf
[resultserver]
c4_live_strace = yes

# conf/processing.conf
[strace]
enabled = yes
platform = linux
processtree = yes
update_file_descriptors = yes

[network]
enabled = yes

# conf/reporting.conf
[jsondump]
enabled = yes
store_compressed = no
```

Enable the Linux guest and file collector on CAPE. Select the correct guest bridge for packet capture. On the test revision an offline guest also needed `enable_pcap = yes` under `[routing]` in `conf/routing.conf`. This controls capture independently of outbound access. Verify the capture service can write a classic Ethernet `dump.pcap` for the active VM.

## 4. Connect the private proxy and C4

Include [nginx-location.conf](nginx-location.conf) inside the **same private HTTPS server** as the three permitted CAPE routes. Match the socket directory in the JSON file and the NGINX location. Restrict the listener to C4 connector traffic, preserve the Authorization header and keep request bodies and credentials out of logs. Use the same trusted certificate as the private API. Do not add the live route to the public C4 edge. Test the NGINX configuration before reload.

The C4 connector generates a new random proof for each submission and puts only its digest in CAPE's `custom` field. The companion checks the operator ID, guest label and IP, then verifies the proof. C4 checks the returned task ID, machine label and actual input SHA-256 before forwarding any display or events. The private endpoint allows one connector per task. Browser reconnects reuse that connection. CAPE stops the companion before releasing the VM. The helper also exits on parent pipe closure or after the task timeout plus a two-minute allowance.

On C4, follow the [private service instructions](../docs/capev2.md#connect-a-private-service). Set `live` on just the desired environment in the chosen catalog.

```json
{"id": "lab", "label": "Ubuntu desktop", "platform": "linux", "machine": "capelinux", "analysis_seconds": 120, "live": true}
```

Use the standard [C4 validation and restart procedure](../README.md#network-and-startup). Run this operator test from the C4 Sandbox checkout against a dedicated, idle test account. It submits one harmless file that creates two text files in the disposable guest. Keep the original sample and the complete CAPE report on your own system if required.

```sh
python tests/browser_smoke.py --origin https://sandbox.example.org --cape-live lab
```

Before opening the environment to analysts, verify test identities cannot see each other's jobs, input reaches the selected VM, and the original task can no longer attach after stopping or switching guests. Confirm packet evidence against a local fixture and check that restore removes previous files. Check guest logs as well as the final JSON. The upstream Linux guest can log collection errors that are absent from the JSON error list.

## What the operators see

| Observation | Interpretation |
| --- | --- |
| Private WebSocket returns 503 during restore | CAPE has allocated the task but the auxiliary has no socket yet. The worker retries while the task runs. Persistent 503 responses warrant checking the CAPE auxiliary and directory permissions. |
| The viewer is unavailable | Check the private route, `owner_id`, matching guest configuration and display permissions. A missing route or rejected session leaves report retrieval active. Never submit a second copy to reconnect. |
| Network evidence appears before file calls | The sources are independent. Check the result server setting and patch, the Linux trace upload and the available packet capture. |
| Some live rows have no process or time | Packet capture does not establish a PID. Preview times are relative to the companion start. Only the report supplies final attribution. |
| A gap appears | The preview encountered malformed input, an unsupported capture or an event limit. Inspect the full report on CAPE. |

The reader follows the active trace file, `files.json` and `dump.pcap` in one task directory. It recognises selected Linux process, file descriptor, file operation and IPv4 connect records. It reads Ethernet/IPv4 TCP starts, UDP DNS questions and single-packet cleartext HTTP/1.x request or response metadata. No stream reassembly, TLS decryption, payloads, headers, command-line arguments or URL query strings are included in this preview. Files, domains and paths can still contain sensitive data. Keep access restricted.

## Rollback

Remove `live` from the relevant C4 environments and reconfigure. Drain running tasks and verify that the task directories in `socket_dir` have disappeared. Disable `[c4live]`, remove the private WebSocket location and turn off `c4_live_strace`. Revert the patch with `git apply --reverse --check` and then `git apply --reverse` against the same patch file if the checkout is unchanged. Restart affected services and confirm report-only submissions. Remove the auxiliary and its installed files when no longer needed.

## Source and licence

The [CAPEv2 result server](https://github.com/kevoreilly/CAPEv2/blob/dadfb44166a7e0b5019dc5df0172a3a517996907/lib/cuckoo/core/resultserver.py) includes code copyright 2010–2015 Cuckoo Foundation. The changes to that file in `resultserver.patch`, the C4 machinery and live auxiliary, the submission helper, `managed.patch` and the handler check are provided under [GPL version 3](COPYING). The other C4 components retain the [project licence](../LICENSE).

The managed patch adjusts the [generic Linux package](https://github.com/kevoreilly/CAPEv2/blob/dadfb44166a7e0b5019dc5df0172a3a517996907/analyzer/linux/modules/packages/generic.py) by phdphuc (2018, MIT) and [routing client](https://github.com/kevoreilly/CAPEv2/blob/dadfb44166a7e0b5019dc5df0172a3a517996907/lib/cuckoo/core/rooter.py) by Claudio Guarnieri (2010–2013) and the Cuckoo Foundation (2014–2016). Upstream notices remain in place.
