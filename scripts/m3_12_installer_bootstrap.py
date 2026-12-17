"""Fixed stdin launcher for a disposable host with no installed agent.

Run under isolated system Python. Only the reviewed public agent is unpacked
here. The lease owner outlives the action and removes its bootstrap on EOF.
"""

from __future__ import annotations

import io
import os
import re
import signal
import sys
import tarfile
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

MAX_AGENT = 96 * 1024 * 1024


def main() -> int:
    os.umask(0o077)
    artifact, size = sys.argv[1:]
    if os.geteuid() or not 0 < int(size) <= MAX_AGENT or not re.fullmatch("[a-f0-9]{64}", artifact):
        return 2
    signal.alarm(300)
    data = sys.stdin.buffer.read(int(size))
    if len(data) != int(size) or sha256(data).hexdigest() != artifact:
        return 2
    with TemporaryDirectory(prefix="ldp-installer-", dir="/var/lib") as root:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for member in archive:
                if not member.isdir() and not member.isreg():
                    return 2
                archive.extract(member, root, filter="data")
        del data
        sys.path.insert(0, str(Path(root) / "artifact/site-packages"))
        from scripts.m3_12_source_local import cold_owner  # noqa: PLC0415

        signal.alarm(0)
        cold_owner(artifact, Path(root))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
