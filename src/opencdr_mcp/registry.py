"""Open one owner-controlled ocdr registry for an explicit local selection."""

import os
from pathlib import Path

from opencdr_deploy import installation_inventory


def load(registry: str | None = None) -> tuple[Path, dict]:
    path = Path(
        os.getenv("OPENCDR_DEPLOY_REGISTRY", registry or "~/.config/opencdr/deployments.json")
    ).expanduser()
    saved, _ = installation_inventory._read(path, registry=True)
    if (
        type(saved.get("version")) is not int
        or saved["version"] != 1
        or not isinstance(saved.get("deployments"), dict)
        or not isinstance(saved.get("fleet_managers", {}), dict)
    ):
        raise ValueError("Invalid ocdr registry.")
    return path, saved
