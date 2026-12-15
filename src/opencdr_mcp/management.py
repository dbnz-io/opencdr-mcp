"""Request-scoped, read-only adapters for ocdr management queries."""

from dataclasses import dataclass, field

from opencdr_deploy import rule_targets

from . import client
from .core import CoreTarget
from .fleet import FleetClient, FleetConnection, FleetError, agent_identifier


@dataclass(frozen=True)
class Target:
    mode: str
    account: str
    region: str
    stage: str
    access: str
    identity: dict | None = field(repr=False)


class _Reader:
    """Adapt the MCP transport to CLI reads. Never cache a status across tool calls."""

    def __init__(self, api):
        self._api = api
        self.config = api.config
        self.session = api.session
        self._verified = False

    def verify(self):
        # The rules workflow requests fresh generation checks on both sides of its reads.
        self._verified = False
        report = self._api.verify()
        self._verified = True
        return report

    def request(self, method, path, body=None):
        if method != "GET" or body is not None:
            raise FleetError("This operation only supports reads.")
        if not self._verified:
            self.verify()
        return self._api.request(method, path)


class _MemberReader(_Reader):
    """Supply just the requested registration to ocdr's Fleet member validator."""

    def __init__(self, api, agent):
        super().__init__(api)
        self._agent = agent

    def connect(self):
        return self

    def agents(self):
        code, view = self.request("GET", f"/v1/agents/{self._agent}")
        if code != 200 or not isinstance(view, dict):
            raise FleetError("Could not read the selected Fleet registration.")
        return {"items": [view]}


def _standalone(config):
    if config.get("auth_mode") != "iam":
        raise FleetError("Set OPENCDR_CONFIG_FILE to a saved ocdr IAM Core connection.")
    core = CoreTarget(config)
    saved = core.connection
    return Target(
        "core",
        saved.security_account_id,
        saved.region,
        saved.stage,
        core.client.access,
        saved.identity,
    ), _Reader(core.client)


def connection():
    """Use the server's configured direct Core or central Fleet for notification reads."""
    config = client._load_config()
    if client.connection_mode(config) == "core":
        return _standalone(config)
    saved = FleetConnection.from_config(config)
    return Target(
        "fleet",
        saved.security_account_id,
        saved.region,
        saved.stage,
        saved.access,
        saved.identity,
    ), _Reader(FleetClient(saved))


def core_connection(agent_id: str | None = None):
    """Select one Core. A Fleet read must stay on its verified observer proxy."""
    config = client._load_config()
    if client.connection_mode(config) == "core":
        if agent_id is not None:
            raise FleetError("Omit agent_id for standalone Core.")
        return _standalone(config)
    agent = agent_identifier(agent_id)
    saved = FleetConnection.from_config(config)
    source = _MemberReader(FleetClient(saved), agent)
    # No local Core routes are offered, even if an administrator alias exists.
    members = rule_targets.Fleet(source, ()).members()
    if len(members) != 1 or members[0].name != agent:
        raise FleetError("Select an enabled IAM agent registered with this Fleet.")
    member = members[0]
    return Target(
        "fleet",
        member.account,
        member.region,
        member.stage,
        "observer",
        saved.identity,
    ), _Reader(member.connect())
