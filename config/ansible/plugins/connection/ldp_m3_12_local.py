"""Run each local Source operation under the native disposable action lock."""

from __future__ import annotations

import os

from ansible.plugins.connection import local  # type: ignore[import-untyped]

from scripts.m3_12_source_local import CREDENTIALS, WORK, guarded

DOCUMENTATION = local.DOCUMENTATION.replace("name: local\n", "name: ldp_m3_12_local\n", 1)


class Connection(local.Connection):  # type: ignore[misc]
    transport = "ldp_m3_12_local"

    def exec_command(
        self, cmd: str, in_data: bytes | None = None, sudoable: bool = True
    ) -> tuple[int, bytes, bytes]:
        with guarded(
            os.environ["LDP_M3_12_SOURCE_ARTIFACT"],
            (WORK / "token").read_text(),
            os.environ["LDP_M3_12_INSTALL_PHASE"],
        ):
            # Podman re-enters the caller's cwd when joining its rootless namespace.
            # The private installer directory must remain inaccessible to that user.
            self.cwd = "/"
            # Lookups run in Ansible. Never give the module shell the controller environment.
            private = {key: os.environ.pop(key) for key in CREDENTIALS if key in os.environ}
            try:
                rc, out, err = super().exec_command(cmd, in_data, sudoable)
                return rc, out, err
            finally:
                os.environ.update(private)

    def put_file(self, in_path: str, out_path: str) -> None:
        # The pinned local connection implements fetch_file via self.put_file.
        with guarded(
            os.environ["LDP_M3_12_SOURCE_ARTIFACT"],
            (WORK / "token").read_text(),
            os.environ["LDP_M3_12_INSTALL_PHASE"],
        ):
            super().put_file(in_path, out_path)
