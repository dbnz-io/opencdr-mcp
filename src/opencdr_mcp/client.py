"""Small HTTP/configuration layer used by the OpenCDR MCP adapter."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import requests

from . import registry
from .core import CoreTarget
from .fleet import FleetTarget


def _config_file() -> Path:
    configured = os.getenv("OPENCDR_CONFIG_FILE")
    if configured is not None:
        if not configured.strip():
            raise ValueError("Set OPENCDR_CONFIG_FILE to a connection file or unset it.")
        return Path(configured).expanduser()
    return Path.home() / ".config" / "opencdr" / "mcp.json"


def _named_core(name: str) -> dict[str, Any]:
    """Open only the operator-selected adopted IAM Core. Never discover an admin."""
    from opencdr_deploy import cli, installation_inventory

    from .delegation import delegated_request

    if (
        "OPENCDR_CONFIG_FILE" in os.environ
        or os.getenv("OPENCDR_FLEET_NAME")
        or os.getenv("OPENCDR_CONNECTION_MODE", "core") != "core"
    ):
        raise ValueError(
            "Use OPENCDR_CORE_NAME only in Core mode, without OPENCDR_CONFIG_FILE "
            "or OPENCDR_FLEET_NAME."
        )
    try:
        cli.require_name(name)
        path, saved = registry.load()
        # Reject source-only records before validation could inspect a local checkout.
        row = saved["deployments"][name]
        if not isinstance(row, dict) or "prebuilt" not in row:
            raise ValueError
        installation_inventory._named(path, "core", name, row)
        deployment = cli.require_deployment(saved, name)
        config = cli.prebuilt_core_connection(deployment)
        if "identity" in deployment:
            identity = deployment["identity"]
            if not isinstance(identity, dict):
                raise ValueError
            delegated_request("GET", "/status", None, identity, config["deployment"])
            config["identity"] = identity
        return {"mode": "core", "auth_mode": "iam", **config}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError):
        raise ValueError(
            "Cannot verify the named Core. Set OPENCDR_CORE_NAME to an adopted IAM "
            "Core in the ocdr registry or use an explicit IAM connection file instead."
        ) from None


def _load_config() -> dict[str, Any]:
    if "OPENCDR_CORE_NAME" in os.environ:
        return _named_core(os.environ["OPENCDR_CORE_NAME"])
    from opencdr_deploy.stackset_deploy import unique_fields

    path = _config_file()
    try:
        value = json.loads(path.read_text(), object_pairs_hook=unique_fields)
    except FileNotFoundError:
        if os.getenv("OPENCDR_CONFIG_FILE") or path.is_symlink():
            raise ValueError("Cannot find the configured OpenCDR connection file.") from None
        return {}
    except (OSError, ValueError, RuntimeError):
        raise ValueError("Cannot read the OpenCDR connection file.") from None
    if not isinstance(value, dict):
        raise ValueError("OpenCDR configuration must be a JSON object")
    # A receipt or misspelled IAM setting must never authorize using an ambient API key.
    if "auth_mode" in value and value["auth_mode"] not in ("iam", "legacy-api-key", "api_key"):
        raise ValueError("Unknown OpenCDR auth_mode. Use iam or legacy-api-key.")
    if value.get("auth_mode") != "iam" and {"aws_profile", "identity", "access"} & value.keys():
        raise ValueError("IAM connection fields require auth_mode=iam.")
    if {"schema", "roleArn", "deployments", "plan_sha256"} & value.keys():
        raise ValueError("Use a connection file instead of a deployment receipt or registry.")
    if value.get("mode") != "fleet" and connection_mode(value) == "core":
        if not any(isinstance(value.get(k), str) and value[k].strip() for k in ("url", "key")):
            raise ValueError("Expected an OpenCDR Core connection file.")
        if value.get("auth_mode") == "iam" and not value.get("url"):
            raise ValueError("The IAM Core connection requires a URL.")
    return value


def _request(
    method: str, path: str, url: str, key: str | FleetTarget, **kwargs: Any
) -> tuple[int, Any]:
    if isinstance(key, (FleetTarget, CoreTarget)):
        return key.request(method, path, **kwargs)
    url = normalize_url(url)
    headers = {"x-api-key": key, "Content-Type": "application/json"}
    response = requests.request(
        method, f"{url}{path}", headers=headers, timeout=15, allow_redirects=False, **kwargs
    )
    try:
        return response.status_code, response.json()
    except ValueError:
        return response.status_code, response.text


def _merge_channels(existing: dict, new_channels: dict) -> dict:
    """Merge channel configuration without clobbering untouched channels."""
    merged = dict(existing)
    for channel, new_config in new_channels.items():
        if channel == "webhook" and "webhook" in existing:
            existing_targets = existing["webhook"].get("targets") or []
            new_targets = new_config.get("targets") or []
            new_names = {target.get("name") for target in new_targets}
            kept = [target for target in existing_targets if target.get("name") not in new_names]
            merged["webhook"] = {
                **existing["webhook"],
                **new_config,
                "targets": kept + new_targets,
            }
        else:
            merged[channel] = {**existing.get(channel, {}), **new_config}
    return merged


def _merge_guardduty_notify(existing: dict, new: dict) -> dict:
    """Merge GuardDuty notification routing fields key by key."""
    merged = dict(existing)
    if "default" in new:
        merged["default"] = new["default"]
    for sub_key in ("by_severity", "by_service", "by_severity_and_service"):
        if sub_key in new:
            merged[sub_key] = {**(existing.get(sub_key) or {}), **new[sub_key]}
    return merged


def _fetch_existing_settings(url: str, key: str, setting_id: str) -> tuple[dict, dict]:
    """Return the current base settings payload and configured channels."""
    status, body = _request("GET", f"/settings/{quote(setting_id, safe='')}", url, key)
    if status == 404:
        return {"notifications_enabled": True}, {}
    if status < 200 or status >= 300 or not isinstance(body, dict):
        raise RuntimeError(f"settings read failed: HTTP {status}; no settings write attempted")
    existing_channels = body.get("channels") or {}
    base_payload = {name: value for name, value in body.items() if name != "channels"}
    base_payload.setdefault("notifications_enabled", True)
    return base_payload, existing_channels


def connection_mode(config: dict[str, Any] | None = None) -> str:
    # Tool discovery may select an explicit mode before a connection is available.
    # Operations resolve the full configuration separately before sending anything.
    mode = os.getenv("OPENCDR_CONNECTION_MODE")
    if not mode:
        config = _load_config() if config is None else config
        mode = config.get("mode", "core")
    if mode == "core" and "OPENCDR_FLEET_NAME" in os.environ:
        raise ValueError("Use OPENCDR_CONNECTION_MODE=fleet with OPENCDR_FLEET_NAME.")
    if mode not in ("core", "fleet"):
        raise ValueError("OPENCDR_CONNECTION_MODE/mode must be core or fleet")
    return mode


def normalize_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.port not in {None, 443}
        ):
            raise ValueError("Core URL must use HTTPS without credentials, query or fragment")
    except (TypeError, ValueError) as error:
        raise ValueError(
            "Core URL must use HTTPS without credentials, query or fragment"
        ) from error
    return value.rstrip("/")


def verify_identity(url: str, key: str, expected: dict) -> None:
    if (
        not isinstance(expected, dict)
        or not expected
        or set(expected) - {"account_id", "home_region", "stage"}
        or any(not isinstance(value, str) or not value for value in expected.values())
    ):
        raise ValueError("deployment must contain account_id, home_region and/or stage")
    status, report = _request("GET", "/status", url, key)
    identity = report.get("deployment", {}) if isinstance(report, dict) else {}
    if (
        status != 200
        or not isinstance(identity, dict)
        or any(identity.get(name) != value for name, value in expected.items())
    ):
        raise ValueError("Core deployment identity mismatch; no operation sent")
