"""Import a report, dispatch one managed analysis or submit to a private CAPEv2 API."""

import asyncio
from hashlib import sha256
import json
from pathlib import Path
import re
import ssl

import aiohttp

import cape_snapshots
import cape_windows
from catalog import unique_fields, uses_local_windows
from cape_live import LiveRelay, deny_redirect
from cape_report import ReportError, integer, load_report, obj
from environments import CAPE, CONFIG, LIMITS, MAX_FILE, PROFILES, REVISION, cape_environment, cape_task_fields


def decode_request(data):
    end = data.find(b"\n", 0, 2049)
    if end < 1 or not 0 < len(data) - end - 1 <= MAX_FILE:
        raise ValueError("Invalid job length.")
    header = json.loads(data[:end], object_pairs_hook=unique_fields)
    if (not isinstance(header, dict) or set(header) - {"settings"} != {"mode", "name", "profile", "revision", "version"}
            or ("settings" in header and not isinstance(header["settings"], dict))
            or type(header["version"]) is not int or header["version"] != 1 or header["revision"] != REVISION
            or not isinstance(header["name"], str) or not header["name"].isprintable()
            or not re.fullmatch(r"[^/\\]{1,160}", header["name"])):
        raise ValueError("Invalid CAPEv2 job.")
    environment = cape_environment(header["mode"], header["profile"], header.get("settings"))
    if environment and header.get("settings") != environment.get("settings"):
        raise ValueError("Incomplete CAPEv2 settings.")
    return header["name"], environment, data[end + 1:]


def credentials(directory=Path("/run/cape")):
    token = (directory / "token").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[A-Za-z0-9._~-]{16,256}", token):
        raise ValueError("A CAPEv2 service token is required.")
    context = ssl.create_default_context(cafile=str(directory / "ca.pem"))
    return token, context


async def request(client, path, *, data=None, limit=65536):
    method = "GET" if data is None else "POST"
    async with client.request(method, CAPE["api_url"] + "/tasks/" + path, data=data,
                              allow_redirects=False) as response:
        if response.status not in (200, 201, 202):
            raise ReportError(f"CAPEv2 returned HTTP {response.status}. Check the private service.")
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise ReportError("Enable uncompressed JSON responses on the CAPEv2 API.")
        output = bytearray()
        async for block in response.content.iter_chunked(65536):
            if len(output) + len(block) > limit:
                raise ReportError("CAPEv2 response exceeded the configured limit.")
            output.extend(block)
        return output


async def api(client, path, data=None):
    result = json.loads(await request(client, path, data=data), object_pairs_hook=unique_fields)
    if not isinstance(result, dict) or result.get("error") or result.get("errors") or "data" not in result:
        raise ReportError("CAPEv2 rejected the request or returned an incomplete response.")
    return result


def sample_name(name):
    extension = Path(name).suffix
    suffix = extension if re.fullmatch(r"\.[a-zA-Z0-9]{1,12}", extension) else ".bin"
    return "sample" + suffix


async def analyse(client, name, sample, environment, progress, live=None):
    # Submit once. A connection failure does not establish whether CAPE accepted the task.
    form = aiohttp.FormData()
    form.add_field("file", sample, filename=sample_name(name), content_type="application/octet-stream")
    for key, value in cape_task_fields(environment, live.verifier if live else None).items():
        form.add_field(key, str(int(value)) if isinstance(value, bool) else str(value))
    submitted = await api(client, "create/file/", form)
    ids = obj(submitted["data"]).get("task_ids")
    if not isinstance(ids, list) or len(ids) != 1 or not (task := integer(ids[0])):
        raise ReportError("Expected a single CAPEv2 task ID. Check the server before resubmitting.")
    previous = "pending"
    await progress(task, previous)
    while True:
        await asyncio.sleep(CAPE["poll_seconds"])
        response = await api(client, f"status/{task}/")
        status = response["data"]
        if status not in ("pending", "running", "distributed", "distributed_completed", "completed", "reported"):
            raise ReportError("CAPEv2 could not finish this task. Review it on the private server.")
        if status != previous:
            if live and previous == "running":
                await live.stop()
            await progress(task, status)
            if live and status == "running":
                live.start(client, CAPE["api_url"], task, environment["machine"], sha256(sample).hexdigest())
            previous = status
        if status == "reported":
            break
    limit = CAPE["report_mib"] * 1024 * 1024
    raw = await request(client, f"get/report/{task}/json/", limit=limit)
    result = load_report(raw, max_bytes=limit, max_events=LIMITS["events"], task_id=task,
                         sha256=sha256(sample).hexdigest())
    result["has_errors"] |= bool(response.get("has_errors"))
    return result


def managed_timeout(environment):
    deadline = CAPE["deadline_seconds"]
    if environment.get("platform") != "windows":
        return deadline
    profile_id = environment.get("profile")
    boot_timeout = None
    try:
        boot_timeout = CAPE["managed"]["windows"]["profiles"][profile_id]["boot_timeout"]
    except (KeyError, TypeError):
        profile = PROFILES.get(profile_id) if hasattr(PROFILES, "get") else None
        boot_timeout = getattr(profile, "boot_timeout", None)
    if (not isinstance(boot_timeout, (int, float)) or isinstance(boot_timeout, bool)
            or boot_timeout <= 0):
        return deadline
    return deadline + boot_timeout


async def process(channel, data, auth, live=None):
    async def progress(task, phase):
        if task is None:
            await channel.send_json({"phase": phase})
        else:
            await channel.send_json(dict(task_id=task, phase=phase))

    try:
        name, environment, sample = decode_request(data)
        if environment is None:
            report = load_report(sample, max_bytes=MAX_FILE, max_events=LIMITS["events"])
        elif "managed" in CAPE:
            from cape_managed import analyse_managed

            async with asyncio.timeout(managed_timeout(environment)):
                report = await analyse_managed(sample_name(name), sample, environment, progress, live)
        else:
            token, context = auth
            trace = aiohttp.TraceConfig()
            trace.on_request_redirect.append(deny_redirect)
            async with (asyncio.timeout(CAPE["deadline_seconds"]),
                        aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=context), trust_env=False,
                                              trace_configs=[trace],
                                              cookie_jar=aiohttp.DummyCookieJar(), auto_decompress=False,
                                              timeout=aiohttp.ClientTimeout(total=60, connect=10),
                                              headers={"Authorization": "Token " + token,
                                                       "Accept-Encoding": "identity"}) as client):
                try:
                    report = await analyse(client, name, sample, environment, progress,
                                           live if environment.get("live") else None)
                finally:
                    if live:
                        await live.stop()
        await channel.send_str(json.dumps({"report": report}, ensure_ascii=False, separators=(",", ":")))
    except (ReportError, cape_snapshots.SnapshotError) as error:
        await channel.send_json(dict(error=str(error)))
    except (TimeoutError, aiohttp.ClientError, OSError):
        message = ("C4 could not complete the managed CAPEv2 run within the worker limits." if "managed" in CAPE
                   else "Private CAPEv2 connection failed or timed out. Check the remote task.")
        await channel.send_json(dict(error=message))
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        await channel.send_json(dict(error="Invalid CAPEv2 job or report structure."))


async def run(channel, auth):
    data = await channel.receive_bytes()
    live = LiveRelay(channel)
    job = asyncio.create_task(process(channel, data, auth, live))
    closed = asyncio.create_task(live.controls())
    try:
        await asyncio.wait((job, closed), return_when=asyncio.FIRST_COMPLETED)
        if job.done():
            job.result()
    finally:
        for task in (job, closed):
            task.cancel()
        await asyncio.gather(job, closed, return_exceptions=True)


async def main():
    if uses_local_windows(CONFIG):
        cape_windows.cleanup_work()
        cape_snapshots.cleanup_staging()
        cape_windows.verify_guest_images()
    auth = credentials() if CAPE["api_url"] else None
    async with aiohttp.ClientSession(connector=aiohttp.UnixConnector(path="/cape-broker/worker.sock")) as client:
        async with client.ws_connect("http://broker/v1?revision=" + REVISION, heartbeat=15,
                                     max_msg_size=MAX_FILE + 2048) as channel:
            await run(channel, auth)


if __name__ == "__main__":
    asyncio.run(main())
