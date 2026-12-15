"""Read-only package comparisons and Core evidence using ocdr's verified reports."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from opencdr_deploy import artifacts, guided_release_index, guided_releases, rule_status

from . import client
from .fleet import agent_identifier

_CONFIGURE = (
    "Ask the MCP operator to set OPENCDR_CORE_RELEASE_DIR and OPENCDR_CORE_RELEASE_SHA256 "
    "to the Core release directory and its independently trusted release.json digest. "
    "Run ocdr rules packages in the terminal to inspect a saved installation."
)
_EVIDENCE = (
    "Package matches compare stored rules with the reference release. An observed evaluator "
    "loaded the rules. Event samples are historical. None of these confirms alert delivery."
)


def _cached_release():
    """Use only local, authenticated CLI selections. Never refresh or download a release."""
    root = guided_releases.home_directory()
    if not root.exists():
        return None
    guided_release_index._local_directory(root)
    active = guided_release_index.cached_releases(root, {"core": "opencdr"})
    if active:
        directory, pin, version = active["core"]
        return Path(directory), pin, version, "active_release_set"

    from opencdr_deploy import catalogue_publish, signed_catalogue

    from .release_tools import current_catalogue

    signed = current_catalogue()
    if signed is None:
        return None
    entry = signed["releases"]["core"][0]
    version = ".".join(map(str, signed_catalogue.version_key("core", entry)))
    pin = entry["manifest_sha256"]
    cache = guided_release_index._local_directory(root / "official-releases")
    directory = cache / f"core-{pin}"
    catalogue_publish.verify_component(directory, "core", pin, version)
    return directory, pin, version, "official_cache"


def _reference() -> tuple[dict | None, dict]:
    """An explicit, even partial, operator override rules out fallback to another release."""
    location = os.getenv("OPENCDR_CORE_RELEASE_DIR")
    pin = os.getenv("OPENCDR_CORE_RELEASE_SHA256")
    try:
        if location is None and pin is None:
            cached = _cached_release()
            if cached is None:
                return None, {"state": "unavailable", "next_step": _CONFIGURE}
            directory, pin, expected, source = cached
        else:
            if not location or not re.fullmatch("[a-f0-9]{64}", pin or ""):
                raise ValueError
            directory, expected, source = Path(location).expanduser(), None, "operator"
        release, _ = artifacts.load_release(directory, pin)
        if release["product"] != "opencdr" or (expected and release["version"] != expected):
            raise ValueError
        catalog = rule_status.load_catalog(directory, release["files"]["runtime.zip"])
        return catalog, {
            "state": "verified",
            "source": source,
            "version": release["version"],
            "manifest_sha256": pin,
        }
    except Exception:
        # File paths, provider diagnostics and raw artifact content must stay out of MCP.
        return None, {"state": "unverified", "next_step": _CONFIGURE}


def opencdr_detection_packages_catalog(package_id: str | None = None) -> dict[str, Any]:
    """Compare package defaults in the local verified Core release, without contacting AWS.

    Omit package_id for the comparison. Supply one listed ID to see its rules and required
    sources. These are release defaults, independent of what a particular Core has installed.
    """
    catalog, reference = _reference()
    if catalog is None:
        return {"reference": reference}
    report = rule_status.catalog_report(catalog)
    packages = report["packages"]
    if package_id is not None:
        packages = [p for p in packages if p["id"] == package_id]
        if not packages:
            raise ValueError("Unknown package. Omit package_id to list the available IDs.")
    result = {"reference": reference, "packages": packages}
    for package in packages:
        rows = [row for row in report["rules"] if package["id"] in row["packages"]]
        package["sources"] = sorted({src for row in rows for src in row["sources"]})
        package["rules_to_check"] = sum(row["known_ingestion_issue"] for row in rows)
        if package_id is not None:
            result["rules"] = rows
    return result


def _inspect(agent_id: str | None) -> tuple[dict, dict]:
    from .management import core_connection

    try:
        mode = client.connection_mode()
    except Exception:
        raise ValueError("Check the configured MCP connection mode.") from None
    if mode == "fleet":
        if agent_id is None:
            raise ValueError("Fleet mode requires agent_id. Use opencdr_fleet_agents_list.")
        agent_identifier(agent_id)
    elif agent_id is not None:
        raise ValueError("Omit agent_id for standalone Core.")
    try:
        target, api = core_connection(agent_id)
        expected = {
            "account_id": target.account,
            "home_region": target.region,
            "stage": target.stage,
        }
        if target.mode != mode or api.config["deployment"] != expected:
            raise ValueError
        catalog, reference = _reference()
        report = rule_status.inspect_core(api, catalog)
    except Exception:
        raise RuntimeError(
            "Could not verify the selected Core and its configuration revision. "
            "Check IAM access, registration and AWS sign-in, then refresh the same target."
        ) from None

    rows = report["rules"]
    counts = None
    if report["inventory_state"] == "read":
        counts = {
            "stored": len(rows),
            "enabled": sum(row["enabled"] is True for row in rows),
            "observed": sum(row["evaluator"] == "observed" for row in rows),
        }
    scope = "--mode core" if mode == "core" else f"--mode fleet --agent {agent_id}"
    summary = {
        "mode": mode,
        "deployment": report["deployment"],
        "reference": reference,
        "generation": report["generation"],
        "inventory_state": report["inventory_state"],
        "counts": counts,
        "packages": report["packages"],
        "runtime": report["runtime"],
        "core_notifications": report["notifications"],
        "warnings": report["warnings"],
        "interpretation": _EVIDENCE,
        "next_step": (
            f"Check the same installation with ocdr rules status {scope}."
            if counts is None or report["generation"] is None
            else (
                "To review a package change, confirm the same target in the terminal and run "
                f"ocdr rules install {scope} --dry-run. An authorized owner must review changes."
            )
        ),
    }
    if mode == "fleet":
        # Central routing requires separate access to Fleet Manager's notification policy.
        summary.update(agent_id=agent_id, fleet_routing="not_checked")
    return summary, report


def opencdr_detection_packages_status(agent_id: str | None = None) -> dict[str, Any]:
    """Check stored package matches, evaluator evidence and Core notification settings.

    A missing reference leaves package matches unknown. Unavailable inventory has null counts.
    Use opencdr_detection_packages_coverage for per-rule observations. No changes are submitted.
    """
    return _inspect(agent_id)[0]


def opencdr_detection_packages_coverage(
    agent_id: str | None = None, offset: int = 0, limit: int = 50
) -> dict[str, Any]:
    """Inspect rule flags, evaluator loads, sampled sources and Core notification eligibility.

    Read up to 50 rows. Use next_offset to continue and restart if generation changes.
    Fleet's central notification policy is separate. This tool never tests or changes delivery.
    """
    if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 50:
        raise ValueError("Use a nonnegative offset and a limit from 1 to 50.")
    summary, report = _inspect(agent_id)
    rows = report["rules"]
    end = offset + limit
    # The CLI sorts newest first. Keep only the latest historical evidence per source.
    samples = {}
    for sample in report["sources"]:
        samples.setdefault(sample["source"], sample)
    return {
        **summary,
        "rules": rows[offset:end] if summary["counts"] is not None else None,
        "latest_samples": list(samples.values()),
        "next_offset": end if end < len(rows) else None,
    }
