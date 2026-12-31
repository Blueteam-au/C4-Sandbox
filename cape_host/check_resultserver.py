# SPDX-License-Identifier: GPL-3.0-only
"""Run with CAPE's interpreter, from the CAPE checkout with PYTHONPATH=.

Exercise the real FileUpload handler against a temporary directory. No VM or
network connection is needed. The other settings and analysis data stay intact.
"""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from unittest.mock import Mock, patch

from lib.cuckoo.core import resultserver


class ResultServerCheck(TestCase):
    def upload(self, name, enabled, live):
        with TemporaryDirectory() as directory, patch.dict(
                resultserver.cfg.resultserver, c4_live_strace=enabled):
            path = Path(directory, name)
            data = b'42 14:00:01.002004 execve("/bin/true", [], []) = 0\n'
            handler = Mock(storagepath=directory)
            handler.read_newline.return_value = name.encode()
            seen = []

            def write(stream, limit, hasher):
                stream.write(data)
                hasher.update(data)
                seen.append((limit, path.exists(),
                             [item.read_bytes() for item in path.parent.glob(".c4_trace_*")]))

            handler.copy_to_fd.side_effect = write
            task = 123
            try:
                upload = resultserver.FileUpload(task, handler)
                with upload:
                    upload.handle()
                self.assertEqual(seen, [(upload.upload_max_size, False, [data] if live else [])])
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(list(path.parent.iterdir()), [path])
            finally:
                resultserver._cleanup_task_file_state(task)

    def test_only_enabled_strace_is_readable_before_commit(self):
        self.upload("logs/strace.log", True, True)

    def test_default_and_unrelated_uploads_stay_private(self):
        self.upload("logs/strace.log", False, False)
        self.upload("logs/another.log", True, False)


if __name__ == "__main__":
    main()
