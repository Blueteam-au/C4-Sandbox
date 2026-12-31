"""Operator-invoked smoke test. Use a fresh, idle account and the built-in example."""

import argparse
from hashlib import sha256
import json
import re

from playwright.sync_api import expect, sync_playwright


def verify_web(page):
    """Make a public request only when the operator explicitly selected the web check."""
    find = page.locator
    find("#display canvas").click()
    for scheme in ("http", "https"):
        marker = scheme + "-verified.txt"
        command = f"curl -fsS --max-time 15 -o /dev/null {scheme}://example.com/ && touch {marker}"
        find("#paste").click()
        find("#text").fill(command)
        find("#text-panel button").click()
        expect(find("#paste")).to_be_enabled(timeout=12000)
        page.keyboard.press("Enter")
        expect(find("#events")).to_contain_text(marker, timeout=25000)


def exercise_ubuntu(page, capture=lambda name: None, *, check_web=False):
    """Use a fresh browser context. Only the harmless built-in example is submitted."""
    find = page.locator
    expect(find("#profile")).to_be_enabled(timeout=120000)
    find("#profile").select_option("ubuntu-24.04")
    expect(find("#guest-name")).to_contain_text("Ubuntu")
    expect(find("#vm-policy")).to_have_text("Public web access")
    find("#advanced").click()
    settings = dict(vcpus=2, memory_mib=2048, resolution="1600x900", duration=120)
    for key, value in settings.items():
        find(f'#vm-panel select[name="{key}"]').select_option(str(value))
    find("#remember-vm").check()
    capture("advanced")
    find('#vm-panel [type="submit"]').click()
    expect(find("#timer")).to_have_text("02:00")
    find("#advanced").click()
    find("#defaults").click()
    find("#vm-cancel").click()
    expect(find("#timer")).to_have_text("02:00")
    page.reload()
    expect(find("#profile")).to_be_enabled()
    expect(find("#profile")).to_have_value("debian-13")
    expect(find("#timer")).to_have_text("05:00")
    find("#profile").select_option("ubuntu-24.04")
    expect(find("#timer")).to_have_text("02:00")
    expect(find("#hash")).to_contain_text("2 vCPUs")
    with page.expect_response(lambda r: r.request.method == "POST" and "/api/sessions?" in r.url) as response:
        find("#demo").click()
    job = response.value.json()
    try:
        assert job["profile"] == "ubuntu-24.04" and job["settings"] == settings
        expect(find("#hint")).to_contain_text("Click inside", timeout=100000)
        expect(find("#events")).to_contain_text("ECONNREFUSED", timeout=30000)
        expect(find("#display canvas")).to_have_attribute("width", "1600")
        expect(find("#display canvas")).to_have_attribute("height", "900")
        find("#display canvas").click()
        page.keyboard.type("touch ubuntu-check.txt", delay=75)
        page.keyboard.press("Enter")
        expect(find("#events")).to_contain_text("ubuntu-check.txt", timeout=12000)
        expect(find("#tree")).to_contain_text("touch")
        capture("ubuntu")
        find("#details").click()
        expect(find("#file-info")).to_contain_text("Ubuntu 24.04")
        expect(find("#file-info")).to_contain_text("1600 × 900")
        find("#close").click()
        if check_web:
            verify_web(page)
    finally:
        page.keyboard.press("Escape")
        if find("#stop").is_visible():
            find("#stop").click()
            expect(find("#stop")).to_be_hidden()
    with page.expect_download() as saved:
        find("#report").click()
    report = json.loads(saved.value.path().read_text())
    assert report["settings"] == settings and report["profile"] == "ubuntu-24.04"
    assert report["status"] == "stopped" and report["events"]
    if check_web:
        assert any("https-verified.txt" in event["detail"] for event in report["events"])
    find("#new").click()
    find("#advanced").click()
    find("#defaults").click()
    find('#vm-panel [type="submit"]').click()
    expect(find("#timer")).to_have_text("05:00")
    find("#profile").select_option("debian-13")
    find("#past").click()
    find("#history-search").fill("ubuntu")
    find("#history button").first.click()
    expect(find("#guest-name")).to_contain_text("Ubuntu")
    expect(find("#events")).to_contain_text("ubuntu-check.txt")
    find("#new").click()
    print(f"Ubuntu desktop, saved VM choices, history and {report['count']} events verified")


def exercise(page, capture=lambda name: None, *, check_web=False):
    find = page.locator
    expect(find("#capacity")).to_contain_text(re.compile(r"workers? free"), timeout=120000)
    expect(find("#demo")).to_be_visible()
    expect(find('input[name="mode"]:checked')).to_have_value("inspect")
    expect(find("#start")).to_be_disabled()
    capture("home")
    with page.expect_response(lambda r: r.request.method == "POST" and "/api/sessions?" in r.url) as response:
        find("#demo").click()
    if response.value.status != 201:
        raise RuntimeError(f"Example submission failed (HTTP {response.value.status})")
    job = response.value.json()
    report_path = f"/api/sessions/{job['id']}/report"
    report_link = find("#report")
    events = find("#events")
    stopped = False
    try:
        expect(report_link).to_have_attribute("href", report_path)
        expect(find("#hint")).to_contain_text("Click inside", timeout=100000)
        expect(events).to_contain_text("ECONNREFUSED", timeout=25000)
        expect(find("#cpu strong")).to_have_text(re.compile(r"\d+%"), timeout=10000)
        expect(find("#ram strong")).to_have_text(re.compile(r"\d+%"))
        expect(find("#tree")).to_contain_text("example.txt")
        find("#new").click()
        expect(find("#active-panel")).to_be_visible()
        find("#resume").click()
        find("#name").click()
        expect(find("#file-info")).to_contain_text(job["sha256"])
        find("#close").click()

        find('#sources [data-source="network"]').click()
        expect(events).to_contain_text("127.0.0.1:9")
        find('#filters [data-kind="connect"]').click()
        events.locator("summary").first.click()
        expect(events.locator("details[open] p")).to_contain_text("ECONNREFUSED")
        capture("network")
        find('#sources [data-source="debug"]').click()
        events.locator("details[open] summary").first.click()
        find("#expand-log").click()
        expect(find("#screen")).to_have_attribute("inert", "")
        find("#expand-log").click()

        find("#display canvas").click()
        page.keyboard.type("touch keyboard.txt", delay=70)
        page.keyboard.press("Enter")
        find('#sources [data-source="file"]').click()
        find("#search").fill("keyboard.txt")
        expect(events).to_contain_text("keyboard.txt", timeout=12000)
        events.locator("button").first.click()
        expect(find("#clear")).to_contain_text("PID")
        find("#clear").click()
        find("#search").clear()
        find('#sources [data-source="debug"]').click()
        capture("live")

        branch = find("#tree .twist[aria-expanded]").first
        branch.click()
        expect(find("#tree .pick-proc")).to_have_count(1)
        branch.click()
        find("#important").check()
        find("#process-search").fill("touch")
        process = find("#tree .proc").filter(has_text="touch")
        process.locator(".pick-proc").click()
        expect(find("#command")).to_contain_text("keyboard.txt")
        find("#process-search").clear()
        find("#important").uncheck()
        capture("tree")
        find("#more").click()
        expect(find("#process-info")).to_contain_text("keyboard.txt")
        find("#deep").click()
        expect(find("#process-total")).not_to_contain_text("group")
        find("#group").click()
        expect(find("#process-total")).to_contain_text("group")
        find("#process-categories button").filter(has_text="Files").click()
        expect(find("#process-events")).to_contain_text("keyboard.txt")
        find("#process-timeline").press("Home")
        expect(find("#process-events")).not_to_contain_text("keyboard.txt")
        find("#process-timeline").press("End")
        capture("more")
        find("#close").click()
        process.locator('button[data-kind="file"]').click()
        expect(find('#sources [data-source="file"]')).to_have_attribute("aria-pressed", "true")
        expect(find("#clear")).to_be_visible()
        expect(events).to_contain_text("keyboard.txt")
        expect(events).not_to_contain_text("execve")
        find("#clear").click()
        find("#dismiss-pid").click()
        find('[data-view="sockets"]').click()
        find("#tree .resource-row").filter(has_text="127.0.0.1:9").click()
        expect(events).to_contain_text("ECONNREFUSED")
        find("#clear").click()
        find('[data-view="tree"]').click()
        find('[data-source="debug"]').click()
        find("#timeline").press("Home")
        expect(find("#display")).to_have_attribute("inert", "")
        expect(events).not_to_contain_text("keyboard.txt")
        find("#latest").click()
        expect(events).to_contain_text("keyboard.txt")
        with page.expect_download() as image:
            find("#capture").click()
        assert image.value.path().read_bytes().startswith(b"\x89PNG")

        with page.expect_popup() as opened:
            find("#pop").click()
        desktop = opened.value
        desktop.locator("canvas").click()
        desktop.keyboard.type("touch window.txt", delay=70)
        desktop.keyboard.press("Enter")
        expect(events).to_contain_text("window.txt", timeout=12000)
        desktop.close()
        find("#display canvas").click()

        page.reload()
        expect(report_link).to_have_attribute("href", report_path)
        expect(events).to_contain_text("keyboard.txt", timeout=12000)
        expect(find("#hint")).to_contain_text("Click inside", timeout=15000)
        find("#display canvas").click()
        find("#paste").click()
        find("#text").fill("touch Reload_Check.txt")
        find("#text-panel button").click()
        expect(find("#paste")).to_be_enabled()
        expect(events).not_to_contain_text("Reload_Check.txt")
        page.keyboard.press("Enter")
        expect(events).to_contain_text("Reload_Check.txt", timeout=12000)
        if check_web:
            verify_web(page)
        find("#stop").click()
        expect(find("#state")).to_have_text("Stopped")
        stopped = True
        expect(find("#still")).to_be_visible()
        expect(find("#paste")).to_be_disabled()
        with page.expect_download() as download:
            report_link.click()
        report = json.loads(download.value.path().read_text())
        assert report["id"] == job["id"] and report["status"] == "stopped"
        assert report["sha256"] == job["sha256"]
        assert report["elapsed_ms"] >= report["events"][-1]["ms"]
        assert any(e.get("child") for e in report["events"])
        for marker in ("keyboard.txt", "window.txt", "Reload_Check.txt", "ECONNREFUSED"):
            assert any(marker in event["detail"] for event in report["events"])

        page.set_viewport_size({"width": 390, "height": 844})
        find('#mobile-tabs [data-pane="processes"]').click()
        expect(find("#tree")).to_be_visible()
        find('#mobile-tabs [data-pane="activity"]').click()
        expect(events).to_be_visible()
        find("#new").click()
        expect(find("#demo")).to_be_visible()
        expect(find("#vm-policy")).to_be_visible()
        expect(find("#still")).not_to_have_attribute("src", re.compile(".+"))
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        capture("mobile")
        find("#past").click()
        find("#history-search").fill(job["sha256"])
        find("#history button").first.click()
        expect(events).to_contain_text("Reload_Check.txt")
        expect(find("#still")).to_be_hidden()
        page.get_by_role("link", name="Sign out").click()
        expect(find("body")).to_contain_text("Signed out of C4 Sandbox")
        assert page.request.get(page.url.removesuffix("/signed-out") + "/api/sessions").status == 401
        print(f"Desktop, trace, timeline, reload, report, mobile and logout verified with {report['count']} events")
    finally:
        if not stopped and report_link.get_attribute("href", timeout=3000) == report_path:
            page.keyboard.press("Escape")
            stop = find("#stop")
            if stop.is_visible():
                stop.click()
                expect(stop).to_be_hidden()


def exercise_cape(page, capture=lambda name: None):
    """Import the labelled example through the isolated worker without submitting a file for analysis."""
    find = page.locator
    expect(find("#cape-engine")).to_be_enabled(timeout=120000)
    find("#cape-engine").click()
    if find("#cape-mode").is_visible():
        find("#cape-action").select_option("cape-import")
    expect(find("#cape-action")).to_have_value("cape-import")
    expect(find("#advanced")).to_be_hidden()
    capture("cape-launch")
    with page.expect_response(lambda r: r.request.method == "POST" and "/api/sessions?" in r.url) as response:
        find("#demo").click()
    job = response.value.json()
    assert job["mode"] == "cape-import"
    expect(find("#cape-board")).to_contain_text("Synthetic example", timeout=30000)
    expect(find("#tree")).to_contain_text("notepad.exe")
    expect(find("#events")).to_contain_text("example.org")
    expect(find("#pop")).to_be_disabled()
    expect(find("#cape-signatures")).to_have_text("2")
    expect(find("#cape-artifacts")).to_have_text("1")
    capture("cape-overview")
    find("#timeline").evaluate("bar => { bar.value = 2000; bar.dispatchEvent(new Event('input')) }")
    expect(find("#latest")).to_be_visible()
    expect(find("#tree")).not_to_contain_text("notepad.exe")
    find('.cape-overview button[title="Show registry in the event log"]').click()
    expect(find("#latest")).to_be_hidden()
    expect(find("#events")).to_contain_text("RegOpenKeyExW")
    expect(find("#events")).not_to_contain_text("example.org")
    find('[data-source="network"]').click()
    find('#filters [data-kind="dns"]').click()
    expect(find("#events")).to_contain_text("example.org")
    expect(find("#events")).not_to_contain_text("index.html")
    find('[data-tab="Artifacts"]').click()
    expect(find(".cape-body")).to_contain_text("output.txt")
    find('[data-tab="Signatures"]').click()
    expect(find(".cape-body")).to_contain_text("example_file_activity")
    find('[data-source="debug"]').click()
    find('.proc[data-pid="320"] .pick-proc').click()
    find("#more").click()
    expect(find("#process-events")).to_contain_text("RegOpenKeyExW")
    find("#process-categories button").filter(has_text="Files").click()
    expect(find("#process-events")).to_contain_text("example.txt")
    expect(find("#process-events")).not_to_contain_text("RegOpenKeyExW")
    page.keyboard.press("Escape")
    with page.expect_download() as download:
        find("#report").click()
    report = json.loads(download.value.path().read_bytes())
    assert report["findings"]["task_id"] == 42 and report["pool"] == "cape"
    assert report["count"] == len(report["events"]) > 0
    page.reload()
    find("#past").click()
    find("#history-search").fill(report["sha256"])
    find("#history button").first.click()
    expect(find("#cape-board")).to_contain_text("Synthetic example")
    page.set_viewport_size({"width": 390, "height": 844})
    expect(find("#cape-board")).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    capture("cape-mobile")
    find("#mobile-tabs [data-pane=processes]").click()
    expect(find("#tree")).to_contain_text("notepad.exe")
    find("#new").click()
    find("#interactive-engine").click()
    expect(find("#advanced")).to_be_enabled()
    expect(find("#file")).to_have_value("")
    print("Verified CAPEv2 import, evidence filters, processes, export, history and mobile layout")
    return job["id"]


def exercise_cape_live(page, environment, capture=lambda name: None):
    """One explicit opt-in submission to a controlled Linux pilot. No external network activity."""
    find = page.locator
    expect(find("#cape-engine")).to_be_enabled(timeout=120000)
    find("#cape-engine").click()
    expect(find("#cape-action")).to_have_value("cape-submit")
    find("#cape-profile").select_option(environment)
    expect(find("#cape-policy")).to_contain_text("live desktop")
    find("#cape-advanced").click()
    panel = find("#cape-settings-panel")
    expect(panel).to_be_visible()
    managed = panel.locator('[name="vcpus"]').count()
    requested = dict(package="bash", network="offline", duration=60, arguments="--version",
                     resolution="1024x768", memory_mib=2048, vcpus=2)
    if managed:
        for name, value in requested.items():
            panel.locator(f'[name="{name}"]').select_option(str(value))
    capture("live-settings")
    panel.locator('[type="submit"]').click()
    body = b"#!/bin/bash\nset -eu\numask 077\nsleep 1\n"
    if managed:
        # Check the actual guest, independently of the values in the report.
        body += (b'test "$1" = --version\ntest "$(nproc)" = 2\n'
                 b"if ip route | grep -q default; then exit 1; fi\n"
                 b"xrandr | grep -q 'current 1024 x 768'\n")
    body += (b"printf 'C4 sample\\n' > /tmp/c4-live-example.txt\n"
             b"cat /tmp/c4-live-example.txt\ncp /tmp/c4-live-example.txt /tmp/c4-live-copy.txt\n")
    if managed:
        body += (b"for n in {1..30}; do test -f /tmp/c4-input.txt && break; sleep 1; done\n"
                 b"grep -qx 'C4 keyboard' /tmp/c4-input.txt && touch /tmp/c4-same-guest.txt\n")
    body += b"sleep 12\n"
    find("#file").set_input_files({"name": "example.sh", "mimeType": "application/octet-stream", "buffer": body})
    expect(find("#filename")).to_have_text("example.sh")
    capture("live-launch")
    find("#start").click()
    expect(find("#paste")).to_be_enabled(timeout=120000)
    expect(find("#events")).to_contain_text("c4-live-example.txt", timeout=30000)
    expect(find("#tree")).to_contain_text("cat")
    expect(find("#report")).to_be_hidden()
    expect(find("#capture")).to_be_enabled()
    capture("live-session")
    find('[data-source="file"]').click()
    expect(find("#events")).to_contain_text("c4-live-copy.txt")
    if managed:
        find("#display canvas").click(position={"x": 155, "y": 118})
        find("#paste").click()
        find("#text").fill("echo 'C4 keyboard' > /tmp/c4-input.txt")
        find("#text-panel button").click()
        expect(find("#paste")).to_be_enabled(timeout=10000)
        page.keyboard.press("Enter")
        expect(find("#events")).to_contain_text("c4-same-guest.txt", timeout=25000)
    find("#timeline").evaluate("bar => { bar.value = 1; bar.dispatchEvent(new Event('input')) }")
    expect(find("#paste")).to_be_disabled()
    find("#latest").click()
    expect(find("#paste")).to_be_enabled()
    page.reload()
    expect(find("#paste")).to_be_enabled(timeout=15000)
    expect(find("#cape-board")).to_contain_text("Verified task and SHA-256", timeout=240000)
    expect(find("#paste")).to_be_disabled()
    expect(find("#events")).to_contain_text("c4-live-example.txt")
    with page.expect_download() as export:
        find("#report").click()
    report = json.loads(export.value.path().read_bytes())
    assert report["sha256"] == sha256(body).hexdigest()
    assert report["count"] == len(report["events"]) > 0
    assert report["findings"]["task_id"] == report["cape"]["task_id"]
    if managed:
        assert "c4-same-guest.txt" in json.dumps(report["events"])
        for name, value in requested.items():
            assert report["settings"][name] == value
        find('[data-tab="Run settings"]').click()
        expect(find(".cape-body")).to_contain_text("Offline")
        expect(find(".cape-body")).to_contain_text("--version")
        expect(find(".cape-body")).to_contain_text("1024 × 768")
        find('[data-tab="Overview"]').click()
    assert report["status"] == "completed"
    capture("live-report")
    print("Verified CAPEv2 desktop, live file events, timeline, reconnect and final export")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-web", action="store_true", help="Request example.com over HTTP and HTTPS in both guests.")
    cape = parser.add_mutually_exclusive_group()
    cape.add_argument("--cape-only", action="store_true", help="Only open the synthetic CAPEv2 report.")
    cape.add_argument("--cape-live", metavar="PROFILE", help="Submit one harmless script to a live Linux profile.")
    parser.add_argument("--origin", required=True, help="HTTPS origin of the sandbox, e.g. https://sandbox.example.org")
    options = parser.parse_args()
    if not re.fullmatch(r"https://[a-zA-Z0-9][a-zA-Z0-9.-]*/?", options.origin):
        parser.error("--origin must be an HTTPS hostname.")
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=False)
        page = browser.new_page(viewport={"width": 1440, "height": 920})
        print("Sign in through your identity provider in the new window within two minutes.")
        page.goto(options.origin)
        if options.cape_only or options.cape_live:
            if options.cape_live:
                exercise_cape_live(page, options.cape_live)
            else:
                exercise_cape(page)
            page.locator("#logout").click()
            expect(page.locator("body")).to_contain_text("Signed out of C4 Sandbox")
        else:
            exercise_ubuntu(page, check_web=options.check_web)
            exercise(page, check_web=options.check_web)
        browser.close()
