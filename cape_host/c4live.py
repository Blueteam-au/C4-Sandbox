# SPDX-License-Identifier: GPL-3.0-only
"""Optional CAPEv2 auxiliary. Install this file only in modules/auxiliary/."""

import json
from pathlib import Path
import re
import subprocess

from lib.cuckoo.common.abstracts import Auxiliary
from lib.cuckoo.common.constants import CUCKOO_ROOT


class C4Live(Auxiliary):
    process = None

    def start(self):
        task = self.task
        if (task.category != "file" or self.machine.platform not in ("linux", "windows")
                or not re.fullmatch(r"c4live-[a-f0-9]{64}", task.custom or "")):
            return
        binding = dict(task_id=task.id, machine=self.machine.label, ip=self.machine.ip, owner_id=task.user_id,
                       custom=task.custom, timeout=task.timeout,
                       directory=str(Path(CUCKOO_ROOT, "storage", "analyses", str(task.id))))
        # Each task gets a distinct process. CAPE closes this pipe before it releases the machine.
        self.process = subprocess.Popen(
            [self.options.interpreter, "-m", "cape_host.server", self.options.config],
            cwd=self.options.root, stdin=subprocess.PIPE, close_fds=True)
        try:
            self.process.stdin.write(json.dumps(binding).encode() + b"\n")
            self.process.stdin.flush()
        except OSError:
            self.stop()
            raise

    def stop(self):
        if self.process is None:
            return
        process, self.process = self.process, None
        try:
            process.stdin.close()
        finally:
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
