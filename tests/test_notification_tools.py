"""Exercise the deployed CLI notification contract through a read-only fake API."""

import argparse
import io
import json
import os
import shlex
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.credentials import Credentials
from opencdr_deploy import core_api, fleet_api, notifications

from opencdr_mcp import notification_tools as tools

SECRET = "https://private.example/secret"


class Api:
    def __init__(self):
        self.calls = []
        self.capabilities = {"notifications": "1.0.0"}
        self.status = 200
        self.data = {
            "version": 1,
            "revision": 3,
            "deployment": {
                "account_id": "012345678901",
                "home_region": "us-east-1",
                "stage": "prod",
            },
            "supported": ["slack", "discord", "webhook"],
            "collection_enabled": True,
            "owner_review_required": True,
            "review_setup": "configured",
            "notifications_enabled": True,
            "channels": [
                {
                    "channel": "slack",
                    "enabled": True,
                    "severities": ["HIGH", "CRITICAL"],
                    "agents": ["*"],
                    "config": {"webhook": SECRET},
                    "last_test": {"state": "accepted", "request_id": "a" * 32, "message": SECRET},
                    "last_delivery": {"state": "unknown", "request_id": SECRET},
                },
            ],
            "last_change": {"channel": "slack", "action": "setup", "request_id": SECRET},
            "details": SECRET,
        }

    def verify(self):
        self.calls.append("verify")
        return {"capabilities": self.capabilities, "details": SECRET}

    def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        if self.status is None:
            raise RuntimeError(SECRET)
        return self.status, self.data


@pytest.fixture
def target_api(monkeypatch):
    target = SimpleNamespace(
        mode="core",
        account="012345678901",
        region="us-east-1",
        stage="prod",
        access="administrator",
        identity=None,
    )
    api = Api()
    monkeypatch.setattr(tools.management, "connection", lambda: (target, api))
    return target, api


@pytest.mark.parametrize("mode,path", [("fleet", "/v1/notifications"), ("core", "/notifications")])
def test_listing_is_redacted_and_scoped(target_api, mode, path):
    target, api = target_api
    target.mode = mode
    result = tools.opencdr_notifications_list()
    assert api.calls == ["verify", ("GET", path, None)]
    assert result["mode"] == mode
    assert result["deployment"] == api.data["deployment"]
    assert result["revision"] == 3
    assert SECRET not in json.dumps(result)
    assert "last_change" not in result
    row = result["channels"]["slack"]
    assert row["last_test"] == {"state": "accepted", "request_id": "a" * 32}
    assert row["last_delivery"] == {"state": "unknown"}
    assert row["severities"] == ["CRITICAL", "HIGH"]
    assert "provider acceptance" in result["receipt_note"]
    if mode == "fleet":
        assert row["agents"] == ["*"]
        assert result["owner_review_required"]
    else:
        assert row["enabled"]
        assert "agents" not in row


@pytest.mark.parametrize("mode", ["fleet", "core"])
@pytest.mark.parametrize(
    "action,channel",
    [
        ("setup", None),
        ("setup", "discord"),
        ("test", "slack"),
        ("remove", "slack"),
        ("resume", "webhook"),
    ],
)
def test_guide_only_returns_command_accepted_by_cli(target_api, mode, action, channel):
    target, api = target_api
    target.mode = mode
    result = tools.opencdr_notifications_guide(action, channel)
    assert result["status"] == "requires_terminal"
    assert SECRET not in json.dumps(result)
    args = shlex.split(result["command"])
    assert args == ["ocdr", "notifications", action, "--mode", mode] + (
        ["--channel", channel] if channel else []
    )
    parser = argparse.ArgumentParser()
    notifications.configure(parser.add_subparsers())
    cli = parser.parse_args(args[1:])
    assert (cli.task, cli.channel, cli.mode, cli.name) == (action, channel, mode, None)
    assert api.calls == [
        "verify",
        ("GET", "/v1/notifications" if mode == "fleet" else "/notifications", None),
    ]
    if action == "resume":
        assert "cannot check" in result["instructions"]
    if action == "test":
        assert "real message" in result["instructions"]


@pytest.mark.parametrize(
    "mode,change,action,channel",
    [
        ("fleet", {"collection_enabled": False}, "setup", None),
        ("fleet", {"collection_enabled": False}, "test", None),
        ("core", {"review_setup": "blocked"}, "setup", None),
        ("core", {"legacy_channels": ["discord"]}, "setup", "discord"),
        ("core", {"legacy_webhook_migration_required": True}, "remove", "slack"),
        ("core", {"channels": []}, "test", None),
        ("core", {"notifications_enabled": False}, "setup", None),
        ("fleet", {}, "remove", "discord"),
        ("core", {}, "setup", "jira"),
    ],
)
def test_guide_blocks_unavailable_actions(target_api, mode, change, action, channel):
    target, api = target_api
    target.mode = mode
    api.data.update(change)
    result = tools.opencdr_notifications_guide(action, channel)
    assert result["status"] == "blocked" and result["reason"]
    assert "command" not in result
    assert SECRET not in json.dumps(result)


def test_disabled_channel_allows_removal_only(target_api):
    _, api = target_api
    api.data["channels"][0]["enabled"] = False
    assert tools.opencdr_notifications_guide("test", "slack")["status"] == "blocked"
    assert tools.opencdr_notifications_guide("remove", "slack")["status"] == "requires_terminal"


@pytest.mark.parametrize(
    "field,value",
    [
        ("access", "observer"),
        ("access", "operator"),
        ("identity", {}),
        ("mode", "legacy"),
    ],
)
def test_direct_admin_enforced_before_read(target_api, field, value):
    target, api = target_api
    setattr(target, field, value)
    with pytest.raises(RuntimeError, match="direct IAM administrator"):
        tools.opencdr_notifications_list()
    assert not api.calls


@pytest.mark.parametrize(
    "action,channel",
    [("setup", SECRET), ("test", "slack --name x"), ("remove", ""), ("send", None), ("resume", [])],
)
def test_guide_rejects_free_text_before_connect(monkeypatch, action, channel):
    monkeypatch.setattr(tools.management, "connection", lambda: pytest.fail("connected"))
    with pytest.raises(ValueError, match="supported notification"):
        tools.opencdr_notifications_guide(action, channel)


def test_upgrade_required_before_unsupported_get(target_api):
    _, api = target_api
    api.capabilities.clear()
    with pytest.raises(RuntimeError, match="Upgrade Core"):
        tools.opencdr_notifications_list()
    assert api.calls == ["verify"]


@pytest.mark.parametrize("status", [None, 403, 503, 200])
def test_rejects_failed_and_cross_deployment_reads_without_echo(target_api, status):
    _, api = target_api
    api.status = status
    api.data["deployment"]["stage"] = "other"
    with pytest.raises(RuntimeError) as failure:
        tools.opencdr_notifications_guide("setup")
    assert SECRET not in str(failure.value)
    assert failure.value.__suppress_context__


@pytest.fixture(params=["core", "fleet"])
def iam_service(request, monkeypatch):
    """Keep the real connection adapter, SDK verification and signing code."""
    for name in tuple(os.environ):
        if name.startswith("OPENCDR_FLEET_") or name == "OPENCDR_CONNECTION_MODE":
            monkeypatch.delenv(name)
    mode = request.param
    inventory = Api().data
    deployment = inventory["deployment"]
    url = "https://example.execute-api.us-east-1.amazonaws.com/prod"
    values = {"url": url, "aws_profile": "saved-profile", "access": "administrator"}
    if mode == "fleet":
        values.update(
            security_account_id=deployment["account_id"], region="us-east-1", stage="prod"
        )
        config = {"mode": "fleet", "fleet": values}
        status = {"product": "OpenCDR Fleet Manager", "fleet_contract_version": "1.0.0"}
        prefix = "/v1"
    else:
        values.update(deployment=deployment, auth_mode="iam", key=SECRET)
        config = values
        status = {"product": "OpenCDR Core", "management_contract_version": "2.0.0"}
        prefix = ""
    status.update(
        deployment=deployment, capabilities={"iam_management": True, "notifications": "1.0.0"}
    )
    monkeypatch.setattr(tools.management.client, "_load_config", lambda: config)

    def respond(req, *, timeout):
        data = status if req.full_url.endswith("/status") else inventory
        response = io.BytesIO(json.dumps(data).encode())
        response.code = 200
        return response

    session = Mock()
    session.get_credentials.return_value = Credentials("id", "secret", "session")
    transport = Mock(side_effect=respond)
    for module, factory in ((core_api, "open_session"), (fleet_api, "aws_session")):
        monkeypatch.setattr(module, factory, Mock(return_value=session))
        monkeypatch.setattr(module, "open_request", transport)
    return SimpleNamespace(
        mode=mode,
        config=values,
        transport=transport,
        status=status,
        base=url + "/management/administrator" + prefix,
    )


def test_real_adapters_verify_identity_and_sign_only_direct_reads(iam_service):
    result = tools.opencdr_notifications_list()
    guide = tools.opencdr_notifications_guide("test", "slack")
    assert result["mode"] == guide["mode"] == iam_service.mode
    assert SECRET not in json.dumps([result, guide])
    calls = [entry.args[0] for entry in iam_service.transport.call_args_list]
    assert [req.full_url for req in calls] == [
        iam_service.base + path for path in ["/status", "/notifications"] * 2
    ]
    for req in calls:
        assert req.method == "GET" and req.data is None
        assert req.headers["Authorization"].startswith("AWS4-HMAC-SHA256")
        assert "x-api-key" not in {name.lower() for name in req.headers}


def test_status_scope_mismatch_stops_before_inventory(iam_service):
    iam_service.status["deployment"] = {**iam_service.status["deployment"], "stage": "other"}
    with pytest.raises(RuntimeError, match="verify notification support"):
        tools.opencdr_notifications_list()
    iam_service.transport.assert_called_once()
    assert iam_service.transport.call_args.args[0].full_url == iam_service.base + "/status"


@pytest.mark.parametrize(
    "change",
    [
        {"access": "observer"},
        {"identity": {"issuer": "fixture", "tenant": "demo", "subject": "admin"}},
    ],
)
def test_real_adapters_refuse_delegation_or_elevation(iam_service, change):
    iam_service.config.update(change)
    with pytest.raises(RuntimeError, match="direct IAM administrator"):
        tools.opencdr_notifications_guide("setup")
    iam_service.transport.assert_not_called()


def test_standalone_api_key_refused_before_session(monkeypatch):
    monkeypatch.setenv("OPENCDR_CONNECTION_MODE", "core")
    monkeypatch.setattr(tools.management.client, "_load_config", lambda: {"key": SECRET})
    session = Mock()
    monkeypatch.setattr(core_api, "open_session", session)
    with pytest.raises(RuntimeError, match="IAM account") as error:
        tools.opencdr_notifications_list()
    assert SECRET not in str(error.value)
    session.assert_not_called()
