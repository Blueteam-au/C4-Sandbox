# SPDX-License-Identifier: GPL-3.0-only
"""CAPEv2 machinery for one C4 diskless Linux guest. No shared VM pool or libvirt."""

import json
from pathlib import Path
import subprocess

from lib.cuckoo.common.abstracts import Machinery
from lib.cuckoo.common.exceptions import CuckooMachineError


class C4(Machinery):
    module_name = "c4"
    POWEROFF = "poweroff"
    ABORTED = "aborted"
    RUNNING = "running"
    process = None

    def _list(self):
        return self.options.c4.machines

    def _status(self, label):
        if label not in self._list():
            raise CuckooMachineError("Unconfigured C4 machine")
        return self.RUNNING if self.process and self.process.poll() is None else self.POWEROFF

    def start(self, label):
        if self._status(label) != self.POWEROFF:
            raise CuckooMachineError("C4 machine already running")
        # The local supervisor builds this argument vector from the validated profile.
        args = json.loads(Path("/work/vm.json").read_bytes())
        try:
            with Path("/work/guest.log").open("wb") as log:
                self.process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log,
                                                stderr=subprocess.STDOUT, close_fds=True)
            try:
                self.process.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                return
            raise CuckooMachineError("C4 guest exited at boot")
        except OSError as error:
            raise CuckooMachineError("Unable to start the C4 guest") from error

    def stop(self, label):
        if self._status(label) == self.RUNNING:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.process = None
