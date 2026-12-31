import json
import unittest
from unittest.mock import patch

from jobs import Pool, Rejected


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.pool = Pool()

    def submit(self, owner="alice", now=1):
        return self.pool.submit(owner, "example", "inspect", b"abc", now)

    def test_isolation_queue_and_purge(self):
        first = self.submit()
        second = self.submit("bob")
        self.assertIsNone(self.pool.find("bob", first.id))
        self.assertIsNone(self.pool.find("alice", second.id))
        with self.assertRaises(Rejected):
            self.submit("alice")
        self.assertIs(self.pool.claim(2), first)
        self.assertEqual(first.status, "booting")
        first.ready(5)
        self.assertEqual(first.remaining(10), 295)
        first.finish("stopped", 20)
        self.assertEqual(first.sample, b"")
        self.assertIs(self.pool.claim(25), second)
        self.pool.expire(2000)
        self.assertIsNone(self.pool.find("alice", first.id))
        self.assertEqual(second.status, "failed")

    def test_queue_never_starts_an_expired_or_cancelled_job(self):
        first = self.submit()
        first.finish("cancelled", 2)
        second = self.submit("bob")
        self.assertIsNone(self.pool.claim(1000))
        self.assertEqual(second.status, "expired")
        self.assertFalse(second.sample)

    def test_flood_is_bounded_and_fifo(self):
        admitted = []
        for n in range(100):
            try:
                admitted.append(self.submit(str(n)))
            except Rejected as error:
                self.assertEqual(error.status, 429)
        self.assertEqual(len(admitted), 32)
        self.assertEqual([self.pool.claim(2) for _ in range(32)], admitted)

    @patch("jobs.MAX_PENDING_BYTES", 6)
    def test_byte_limit_and_cancellation_release(self):
        first = self.submit()
        self.submit("bob")
        with self.assertRaises(Rejected) as busy:
            self.submit("carol")
        self.assertEqual(busy.exception.status, 429)
        first.finish("cancelled", 2)
        self.assertEqual(self.submit("carol", 3).status, "queued")

    def test_report_retention_and_running_timeout(self):
        first = self.submit()
        first.ready(2)
        self.pool.expire(301)
        self.assertEqual(first.status, "running")
        self.pool.expire(302)
        self.assertEqual(first.status, "expired")
        for now in range(303, 367):
            self.submit(now=now).finish("cancelled", now)
        self.pool.expire(367)
        self.assertEqual(len(self.pool.jobs), 64)
        self.assertIsNone(self.pool.find("alice", first.id))
        self.pool.expire(2166)
        self.assertFalse(self.pool.jobs)
        self.assertIsNone(self.pool.claim(2))

    def test_no_host_filename_or_binary_in_report(self):
        job = self.submit()
        report = job.summary(2)
        self.assertEqual(report["sha256"], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertNotIn("owner", report)
        self.assertNotIn("sample", report)
        for name, mode, sample in [("../sample", "run", b"x"), ("x", "exec", b"x"), ("x", "run", b"")]:
            with self.assertRaises(Rejected):
                self.pool.submit("bob", name, mode, sample, 1)

    def test_process_relationships_require_successful_return(self):
        job = self.submit()
        job.ready(3)
        job.observe("102   clone(child_stack=NULL, flags=SIGCHLD) = 103", 4)
        job.observe("103   clone3({}, 88) = -1 ENOSYS", 4)
        job.observe("103   <... clone resumed>) = 104", 5)
        self.assertEqual([e.get("child") for e in job.events], [103, None, 104])

    def test_rejoin_interleaved_linux_calls_and_report_unfinished_work(self):
        job = self.submit()
        job.ready(3)
        job.observe('102  openat(AT_FDCWD, "notes.txt", O_WRONLY|O_CREAT, 0666 <unfinished ...>', 4)
        job.observe('103  clone(child_stack=NULL <unfinished ...>', 4)
        self.assertFalse(job.events)
        self.assertEqual(job.summary(4)["telemetry"]["unfinished"], 2)
        job.observe('102  <... openat resumed>) = 3', 5)
        job.observe('103  <... clone resumed>, flags=SIGCHLD) = 104', 6)
        self.assertEqual(job.events[0]["detail"], 'openat(AT_FDCWD, "notes.txt", O_WRONLY|O_CREAT, 0666) = 3')
        self.assertEqual(job.events[1]["child"], 104)
        self.assertFalse(job.summary(6)["telemetry"]["unfinished"])

    def test_gaps_persist_after_the_meter_recovers_and_stop_at_session_end(self):
        job = self.submit()
        job.ready(3)
        self.assertFalse(job.summary(13)["telemetry"]["gap"])
        self.assertTrue(job.summary(14)["telemetry"]["gap"])
        job.observe("C4_LOAD 15 60", 15)
        job.finish("stopped", 16)
        self.assertTrue(job.summary(50)["telemetry"]["gap"])
        other = self.submit("bob")
        other.ready(3)
        other.observe("C4_LOAD 15 60", 5)
        other.finish("stopped", 6)
        self.assertFalse(other.summary(50)["telemetry"]["gap"])

    @patch("jobs.MAX_EVENTS", 4)
    def test_windows_security_events_and_platform_separation(self):
        job = self.pool.submit("alice", "notes", "inspect", b"abc", 1, "windows-server-2025")
        linux = self.submit("bob")
        job.ready(2)
        linux.ready(2)
        for record in [
            dict(id=4688, parent=4, target=r"C:\Windows\notepad.exe"),
            dict(id=4663, mask="0x2", target=r"C:\Sandbox\notes.txt"),
            dict(id=5156, target="192.0.2.1:443"),
            dict(id=5157, target="192.0.2.1:8080"),
        ]:
            line = "C4_EVENT " + json.dumps(record | dict(pid=20))
            job.observe(line, 3)
            linux.observe(line, 3)
        self.assertEqual([e["kind"] for e in job.events], ["process", "file", "network", "network"])
        self.assertEqual(job.events[0]["parent"], 4)
        self.assertEqual(job.events[1]["mask"], "0x2")
        self.assertEqual(job.events[3]["ms"], 1000)
        self.assertIn("Blocked", job.events[3]["detail"])
        self.assertEqual(job.summary(4)["telemetry"]["source"], "Windows Security")
        self.assertFalse(job.summary(4)["telemetry"]["gap"] or job.truncated or linux.events)
        job.observe(line, 4)
        self.assertTrue(job.truncated)
        self.assertEqual(len(job.events), 4)

    def test_windows_rejects_foreign_corrupt_and_incomplete_events(self):
        job = self.pool.submit("alice", "notes", "inspect", b"abc", 1, "windows-server-2025")
        job.ready(2)
        job.observe('102   mkdir("dir", 0755) = 0', 3)
        job.observe("C4_EVENT {", 3)
        row = dict(id=4688, pid=5, parent=4, target="notes")
        for changes in [dict(parent=5), dict(pid=True), dict(parent=-2), dict(target="a\nb"),
                        dict(target="a" * 385), dict(id=4663), dict(id=4663, mask="bogus"), dict(id=100)]:
            job.observe("C4_EVENT " + json.dumps(row | changes), 3)
        self.assertFalse(job.events)
        self.assertTrue(job.summary(4)["telemetry"]["gap"])

    def test_guest_resource_samples_are_bounded_and_separate_from_events(self):
        job = self.submit()
        job.observe("C4_LOAD 0 50", 2)
        self.assertIsNone(job.summary(2)["resources"])
        job.ready(3)
        job.observe("C4_LOAD 100 24", 4)
        for invalid in ("C4_LOAD 88 101", "C4_LOAD -1 78", "C4_LOAD 1 2 3", "C4_LOAD 2"):
            job.observe(invalid, 5)
        self.assertEqual(job.summary(5)["resources"], {"cpu": 100, "ram": 24})
        self.assertFalse(job.events)
        job.observe("C4_LOAD 0 0", 6)
        job.finish("stopped", 7)
        job.observe("C4_LOAD 9 2", 8)
        self.assertEqual(job.summary(8)["resources"], {"cpu": 0, "ram": 0})
        self.assertEqual(job.summary(8)["elapsed_ms"], 4000)

    def test_process_files_and_failed_network_attempts(self):
        job = self.submit()
        job.ready(5)
        for line in [
            '102   execve("/usr/bin/touch", ["touch", "demo"], 0x1) = 0',
            '102   openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3',
            '102   openat(AT_FDCWD, "demo", O_WRONLY|O_CREAT, 0666) = 3',
            '103   connect(3, {sa_family=AF_INET, sin_port=htons(9)}, 16) = -1 ECONNREFUSED',
            '103   connect(3, {sa_family=AF_UNIX}, 16) = 0',
            '103   unlink("demo") = 0',
        ]:
            job.observe(line, 6)
        self.assertEqual([e["kind"] for e in job.events], ["process", "file", "network", "file"])
        self.assertEqual(job.events[1]["pid"], 102)
        self.assertIn("ECONNREFUSED", job.events[2]["detail"])
        for _ in range(5000):
            job.observe('102   mkdir("dir", 0755) = 0', 8)
        self.assertTrue(job.truncated)
        self.assertEqual(len(job.events), 2048)
