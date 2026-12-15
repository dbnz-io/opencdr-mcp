"""Read the same signed, time-limited local catalogue as ocdr."""

from typing import Any

from opencdr_deploy import catalogue_client, signed_catalogue
from opencdr_deploy.guided_release_index import _local_directory
from opencdr_deploy.guided_releases import home_directory


def current_catalogue() -> dict | None:
    """No refresh, lock creation, trust override or fallback on verification failure."""
    root = home_directory()
    if not catalogue_client.configured(root):
        return None
    try:
        root.lstat()
    except FileNotFoundError:
        return None
    # Match the CLI's ownership checks. Its rollback reader accepts expired
    # baselines for comparison, so enforce freshness separately before use.
    _local_directory(root)
    catalogue = catalogue_client._previous(root / catalogue_client.CACHE)
    if catalogue is not None:
        signed_catalogue.require_current(catalogue)
    return catalogue


def opencdr_releases_list() -> dict[str, Any]:
    """List verified Core and Fleet Manager versions in the local ocdr catalogue.

    Reads the last synchronized official catalogue. This does not contact GitHub,
    download packages or report installed versions.
    """
    try:
        catalogue = current_catalogue()
        if catalogue is None:
            if not signed_catalogue.TRUST.is_file():
                return {
                    "state": "unconfigured",
                    "next_step": "Use an ocdr build with the official release signer.",
                }
            return {"state": "missing", "next_step": "Run ocdr release sync --official."}
        releases = {
            part: [
                {
                    "version": ".".join(map(str, signed_catalogue.version_key(part, entry))),
                    "manifest_sha256": entry["manifest_sha256"],
                }
                for entry in entries
            ]
            for part, entries in catalogue["releases"].items()
        }
    except Exception:
        # Never echo filesystem paths, subprocess diagnostics or unverified entries.
        return {
            "state": "unverified",
            "next_step": "Check catalogue trust and run ocdr release sync --official.",
        }
    return {
        "state": "verified",
        "source": "local_official_catalogue",
        "sequence": catalogue["sequence"],
        "issued_at": catalogue["issued_at"],
        "expires_at": catalogue["expires_at"],
        "releases": releases,
    }
