"""Request-scoped MCP routing through the Deploy IAM clients."""

from __future__ import annotations

import os
import re
from contextlib import contextmanager
from dataclasses import dataclass
from http.client import HTTPException
from typing import Any
from urllib.parse import quote, urlencode

from botocore.exceptions import BotoCoreError, ClientError
from opencdr_deploy import fleet_api, fleet_manager
from opencdr_deploy.fleet_api import FleetManagerError as FleetError
from opencdr_deploy.fleet_api import agent_id as agent_identifier

from . import registry
from .delegation import delegated_request


def relative_path(path: str, prefix: str = "/v1/") -> str:
    if not isinstance(path, str) or path.startswith("//"):
        raise FleetError("Use a relative path")
    try:
        return fleet_api.relative_path(path, prefix)
    except ValueError as error:
        raise FleetError("Invalid relative path") from error


def request_path(path: str, params, prefix: str) -> str:
    """Combine params before Deploy signs or delegates the complete operation."""
    relative_path(path, prefix)
    if params:
        pairs = params.items() if isinstance(params, dict) else params
        query = urlencode([(key, value) for key, value in pairs if value is not None], doseq=True)
        if query:
            path += ("&" if "?" in path else "?") + query
    return quote(path, safe="/%:@!$&'()*+,;=?~[]")


@contextmanager
def iam_errors(method="GET"):
    """Keep AWS diagnostics private and never replay interrupted MCP writes."""
    try:
        yield
    except (BotoCoreError, ClientError) as error:
        raise FleetError("AWS authentication failed. Check your profile and SSO login.") from error
    except (HTTPException, OSError) as error:
        message = "IAM request interrupted."
        if method != "GET":
            message += " Write outcome is unknown. Check the original operation before retrying."
        raise FleetError(message) from error


@dataclass(frozen=True)
class FleetConnection:
    url: str
    aws_profile: str
    security_account_id: str
    region: str
    stage: str
    access: str = ""
    identity: dict | None = None

    @classmethod
    def from_config(cls, config: dict[str, Any]):
        values = config.get("fleet", {})
        if not isinstance(values, dict):
            raise FleetError("fleet must be a JSON object")
        name = os.getenv("OPENCDR_FLEET_NAME", values.get("name"))
        entry = None
        if "OPENCDR_FLEET_NAME" in os.environ or "name" in values:
            try:
                if not isinstance(name, str) or not name or values.get("name", name) != name:
                    raise ValueError
                _, saved = registry.load(values.get("registry"))
                entry = fleet_manager.selected(saved, name)
                if not entry.get("api_url") or (
                    "identity" in entry
                    and values.get("identity", entry["identity"]) != entry["identity"]
                ):
                    raise ValueError
            except (OSError, RuntimeError, ValueError, KeyError, TypeError, AttributeError):
                raise FleetError(
                    "Cannot read the named fleet connection. Run ocdr fleet connect."
                ) from None
            values = {**entry, **values}

        def value(env, *fields):
            return os.getenv(env) or next((values[key] for key in fields if values.get(key)), "")

        connection = cls(
            url=value("OPENCDR_FLEET_URL", "url", "api_url"),
            aws_profile=value("OPENCDR_FLEET_AWS_PROFILE", "aws_profile"),
            security_account_id=value("OPENCDR_FLEET_ACCOUNT_ID", "security_account_id"),
            region=value("OPENCDR_FLEET_REGION", "region"),
            stage=value("OPENCDR_FLEET_STAGE", "stage"),
            access=value("OPENCDR_FLEET_ACCESS", "access"),
            identity=values.get("identity"),
        )
        connection.validate()
        if entry and (
            connection.url.rstrip("/") != entry["api_url"].rstrip("/")
            or connection.security_account_id != entry["security_account_id"]
            or connection.region != entry["region"]
            or connection.stage != entry["stage"]
        ):
            raise FleetError("Fleet overrides conflict with the saved manager identity.")
        return connection

    def validate(self):
        if not all(
            isinstance(value, str) for key, value in vars(self).items() if key != "identity"
        ):
            raise FleetError("Fleet URL, profile, account, region and stage must be strings")
        if self.access not in {"", "observer", "triage", "operator", "responder", "administrator"}:
            raise FleetError("Invalid Fleet management access")
        try:
            delegated_request("GET", "/v1/status", None, self.identity, {}, prefix="/v1")
        except ValueError as error:
            raise FleetError(str(error)) from error
        if not re.fullmatch(r"[0-9]{12}", self.security_account_id):
            raise FleetError("Set the expected fleet security_account_id (12 digits)")
        if not self.aws_profile.strip():
            raise FleetError("Set a named AWS profile. MCP does not store AWS keys.")
        if not fleet_manager.REGION.fullmatch(self.region):
            raise FleetError("Set the fleet AWS region")
        if not fleet_manager.STAGE.fullmatch(self.stage):
            raise FleetError("Set the fleet stage")
        fleet_api.endpoint(self.url, self.region, self.stage)


class FleetClient(fleet_api.FleetAPI):
    """Keep the selected Fleet and verification state within one MCP tool call."""

    def __init__(self, connection: FleetConnection):
        connection.validate()
        self.connection = connection
        self._verified = False
        config = {
            "api_url": connection.url,
            "aws_profile": connection.aws_profile,
            "security_account_id": connection.security_account_id,
            "region": connection.region,
            "stage": connection.stage,
            "access": connection.access,
            "identity": dict(connection.identity) if connection.identity else None,
        }
        with iam_errors():
            super().__init__(config)

    def request(self, method: str, path: str, body=None, *, json_body=None, params=None):
        # Deploy passes body positionally. Existing MCP callers use json_body.
        if body is not None and json_body is not None:
            raise FleetError("Provide a single request body")
        path = request_path(path, params, "/v1/")
        with iam_errors(method):
            return super().request(method, path, body if body is not None else json_body)

    def verify(self):
        self._verified = False
        report = super().verify()
        self._verified = True
        return report

    def verified_request(self, method: str, path: str, *, json_body=None, params=None):
        if not self._verified:
            self.verify()
        return self.request(method, path, json_body=json_body, params=params)


class FleetTarget:
    """A single tool call's route. Never stored as a global selected agent."""

    def __init__(self, connection: FleetConnection, agent_id: str):
        self.agent_id = agent_identifier(agent_id)
        self.client = FleetClient(connection)

    def request(self, method: str, path: str, **kwargs):
        relative_path(path, "/")
        if set(kwargs) - {"json", "params"}:
            raise FleetError("Unsupported fleet request options")
        status, result = self.client.verified_request(
            method,
            f"/v1/agents/{self.agent_id}/api{path}",
            json_body=kwargs.get("json"),
            params=kwargs.get("params"),
        )
        if (
            not isinstance(result, dict)
            or result.get("agent_id") != self.agent_id
            or result.get("status_code") != status
            or not isinstance(result.get("attempted"), bool)
        ):
            raise FleetError("Fleet Manager returned an invalid agent response")
        if not result["attempted"] or any(
            result.get(key) for key in ("outcome", "error_code", "body_omitted")
        ):
            message = "Fleet forwarding failed"
            if method != "GET" and result["attempted"]:
                message += ". Write outcome is unknown. Check the agent before retrying."
            raise FleetError(message)
        return status, result.get("body")
