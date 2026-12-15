"""One fresh native fixture combines backup contention, rotations, restore and reboot."""

from pathlib import Path

import combined_reconstruction as combined
from independent_fixture import require_owned_fixture
from testinfra.host import Host


def test_installed_combined_reconstruction(host: Host, tmp_path: Path) -> None:
    require_owned_fixture()
    prior_path = tmp_path / "prior-source"
    prior_path.mkdir()
    prior = combined.populate_source(host, prior_path)
    combined.run(host, tmp_path, existing_namespace=True, prior=prior)
