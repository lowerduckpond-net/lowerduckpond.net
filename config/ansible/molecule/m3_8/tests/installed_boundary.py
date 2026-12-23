"""Exercise the installed systemd boundary from the local recovery fixture."""

from __future__ import annotations

import json

import pytest
from testinfra.host import Host


def run_installed_boundary_probe(
    host: Host,
    template: str,
    probe: str,
    *,
    replacements: dict[str, str] | None = None,
    check_admission: bool = True,
) -> None:
    """Keep the unit and drop-in policy while replacing its entry point and test I/O."""
    probe_unit = "lowerduckpond-installed-boundary-probe.service"
    probe_path = f"/run/systemd/system/{probe_unit}"
    edits = {
        "Type=exec": "Type=oneshot",
        "StandardInput=socket": "StandardInput=null",
        "StandardError=null": "StandardError=journal",
        **(replacements or {}),
    }
    # Exercise the admission command's privilege prefix, not only ExecStart's
    # sandbox. Even kernels without PSI expose the missing cgroup mount when a
    # full-privilege pre-start command keeps TemporaryFileSystem=/:ro.
    admission_probe = (
        "import os;"
        "assert os.geteuid()==0;"
        "assert os.statvfs('/').f_flag & os.ST_RDONLY;"
        "assert os.path.isdir('/sys/fs/cgroup');"
        "assert os.stat('/var/lib/lowerduckpond/recovery').st_mode & 0o777 == 0o700"
    )
    install_probe = (
        "from pathlib import Path;import subprocess;"
        f"source=subprocess.run(['systemctl','cat','--',{template!r}],"
        "check=True,capture_output=True,text=True).stdout;"
        f"edits={edits!r};"
        "source='\\n'.join(edits.get(line,line) for line in source.splitlines());"
        "gates=[line for line in source.splitlines() "
        "if line.startswith('ExecStartPre=') and '/host-restore-gate ' in line];"
        f"assert len(gates)==int({check_admission!r});gate=next(iter(gates),'');"
        "prefix=gate.split('=',1)[-1].split('/',1)[0];"
        f"preflight='ExecStartPre='+prefix+"
        f"{('/usr/bin/python3 -I -B -c ' + json.dumps(admission_probe))!r};"
        "source=source.replace(gate,gate+'\\n'+preflight) if gate else source;"
        f"command={('ExecStart=/usr/bin/python3 -I -B -c ' + json.dumps(probe))!r};"
        "source='\\n'.join(command if line.startswith('ExecStart=') else line "
        "for line in source.splitlines())+'\\n';"
        f"Path({probe_path!r}).write_text(source)"
    )
    try:
        host.run_expect([0], "/usr/bin/python3 -I -c %s", install_probe)
        host.run_expect([0], "systemctl daemon-reload")
        outcome = host.run("systemctl start %s", probe_unit)
        if outcome.rc != 0:
            journal = host.run("journalctl --unit=%s --output=cat --no-pager -n 60", probe_unit)
            pytest.fail(f"installed sandbox probe failed: {journal.stdout}{journal.stderr}")
    finally:
        host.run("systemctl stop %s", probe_unit)
        host.run("systemctl reset-failed %s", probe_unit)
        host.run("rm -f -- %s", probe_path)
        host.run("systemctl daemon-reload")
