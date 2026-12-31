# SPDX-License-Identifier: GPL-3.0-only
"""Run with the pinned CAPEv2 interpreter inside one fresh private worker."""

import json
from pathlib import Path
import sys

from lib.cuckoo.core.database import init_database
from lib.cuckoo.core.data.task import TASK_COMPLETED


def main():
    db = init_database()
    with db.session.begin():
        if len(sys.argv) == 2:
            task = db.view_task(int(sys.argv[1]))
            if not task or task.status != TASK_COMPLETED:
                raise RuntimeError("CAPEv2 did not finish the guest analysis.")
            return
        options = json.loads(Path("/work/submission.json").read_bytes())
        task_id = db.add_path(**options)
        if type(task_id) is not int or task_id < 1:
            raise RuntimeError("CAPEv2 did not accept the file.")
    Path("/work/task").write_text(str(task_id))


if __name__ == "__main__":
    main()
