from __future__ import annotations

import inspect
import io
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from http.client import IncompleteRead
from threading import Barrier
from unittest.mock import Mock

import pytest
import requests
from botocore.credentials import Credentials
from opencdr_deploy import fleet_api

from opencdr_mcp import client, fleet, server

CONFIG = {
    "mode": "fleet",
    "fleet": {
        "url": "https://abcdefghij.execute-api.us-east-1.amazonaws.com/prod",
        "aws_profile": "fleet-reader",
        "security_account_id": "111111111111",
        "region": "us-east-1",
        "stage": "prod",
    },
}
STATUS = {
    "product": "OpenCDR Fleet Manager",
    "fleet_contract_version": "1.0.0",
    "version": "0.1.1",
    "deployment": {"account_id": "111111111111", "home_region": "us-east-1", "stage": "prod"},
}
AGENT = {
    "agent_id": "member-prod",
    "name": "Member",
    "account_id": "222222222222",
    "region": "us-east-1",
    "stage": "prod",
    "api_url": "https://core.example/prod",
    "enabled": True,
    "allow_writes": False,
    "settings_ids": ["global"],
    "integration_ids": [],
}


@pytest.fixture(autouse=True)
def offline_profile(monkeypatch):
    session = Mock()
    session.get_credentials.return_value = Credentials("test-id", "secret", "session-token")
    monkeypatch.setattr(fleet_api.boto3, "Session", Mock(return_value=session))


@pytest.fixture
def fleet_config(tmp_path, monkeypatch):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps(CONFIG))
    monkeypatch.setenv("OPENCDR_CONFIG_FILE", str(path))
    monkeypatch.setenv("OPENCDR_CONNECTION_MODE", "fleet")
    monkeypatch.setenv("OPENCDR_API_URL", "https://must-not-use-core.example")
    monkeypatch.setenv("OPENCDR_API_KEY", "must-not-send-core-key")
    for key in (
        "OPENCDR_FLEET_NAME",
        "OPENCDR_FLEET_URL",
        "OPENCDR_FLEET_AWS_PROFILE",
        "OPENCDR_FLEET_ACCOUNT_ID",
        "OPENCDR_FLEET_REGION",
        "OPENCDR_FLEET_STAGE",
    ):
        monkeypatch.delenv(key, raising=False)
    return path


@pytest.fixture
def connection():
    return fleet.FleetConnection.from_config(CONFIG)


def envelope(agent, body, status=200, **fields):
    return status, {
        "agent_id": agent,
        "status_code": status,
        "attempted": True,
        "body": body,
        **fields,
    }


def test_core_tools_declare_single_agent_or_central_query_scope():
    assert len(server._TOOL_CAPS) == 83
    for name in server._TOOL_CAPS:
        function = getattr(server, name)
        if name in {"opencdr_detection_packages_catalog", "opencdr_releases_list"}:
            assert "Local files only" in function.__doc__
            assert "agent_id" not in inspect.signature(function).parameters
            continue
        if name in {
            "opencdr_notifications_list",
            "opencdr_notifications_guide",
            "opencdr_case_extensions",
            "opencdr_case_extension_save",
            "opencdr_library_read",
            "opencdr_library_evidence",
            "opencdr_library_runtime_source",
            "opencdr_library_quality",
            "opencdr_library_write",
            "opencdr_case_read",
            "opencdr_case_mutate",
            "opencdr_cases_list",
            "opencdr_case_active",
            "opencdr_case_integration",
        }:
            assert "Fleet authority directly" in function.__doc__
            continue
        if name in {
            "opencdr_configuration_flags",
            "opencdr_routing_drain",
            "opencdr_case_tuning_draft",
            "opencdr_reviews_read",
            "opencdr_review_decide",
            "opencdr_review_propose",
            "opencdr_case_routing_preview",
            "opencdr_routing_activate",
            "opencdr_routing_activation",
        }:
            assert "Fleet authority directly" in function.__doc__
            continue
        if name in {"opencdr_review_execute", "opencdr_review_execution", "opencdr_review_cancel"}:
            assert "Standalone Core only" in function.__doc__
            assert name not in server.allowed_tools("administrator", mode="fleet")
            continue
        selector = "agent_ids" if name == "opencdr_detections_query" else "agent_id"
        assert selector in inspect.signature(function).parameters, name
        assert "fleet mode" in function.__doc__.lower()


def test_fleet_requires_an_agent_and_never_falls_back_to_core(fleet_config, monkeypatch):
    send = Mock(side_effect=AssertionError("Unexpected network request"))
    monkeypatch.setattr(requests, "request", send)
    with pytest.raises(server.OpenCDRConfigError, match="requires agent_id"):
        server.opencdr_rules_list()
    send.assert_not_called()


def test_incomplete_fleet_config_does_not_use_ambient_core_secrets(fleet_config, monkeypatch):
    fleet_config.write_text(json.dumps({"mode": "fleet"}))
    monkeypatch.setattr(requests, "request", Mock(side_effect=AssertionError("network")))
    with pytest.raises(fleet.FleetError, match="security_account_id"):
        server.opencdr_status(agent_id="member-prod")


def test_saved_fleet_uses_deploy_registry_without_core_credentials(
    fleet_config,
    tmp_path,
    monkeypatch,
):
    registry = tmp_path / "registry.json"
    registry.write_text(
        json.dumps(
            {
                "version": 1,
                "deployments": {"legacy": {"key": "ignored"}},
                "fleet_managers": {
                    "security-prod": {
                        "api_url": CONFIG["fleet"]["url"],
                        **{k: v for k, v in CONFIG["fleet"].items() if k != "url"},
                    }
                },
            }
        )
    )
    fleet_config.write_text(json.dumps({"mode": "fleet", "fleet": {"name": "security-prod"}}))
    monkeypatch.setenv("OPENCDR_DEPLOY_REGISTRY", str(registry))
    connection = fleet.FleetConnection.from_config(client._load_config())
    assert connection.url == CONFIG["fleet"]["url"]
    assert connection.aws_profile == "fleet-reader"
    assert "ignored" not in repr(connection)
    monkeypatch.setenv("OPENCDR_FLEET_AWS_PROFILE", "more-restricted-reader")
    assert (
        fleet.FleetConnection.from_config(client._load_config()).aws_profile
        == "more-restricted-reader"
    )


def test_unknown_named_fleet_does_not_use_inline_or_core_fallback(
    fleet_config, tmp_path, monkeypatch
):
    monkeypatch.setenv("OPENCDR_DEPLOY_REGISTRY", str(tmp_path / "missing.json"))
    monkeypatch.setenv("OPENCDR_FLEET_NAME", "not-configured")
    with pytest.raises(fleet.FleetError, match="named fleet connection"):
        server.opencdr_status(agent_id="member-prod")


def test_named_fleet_registry_must_pass_deploy_validation(tmp_path, monkeypatch):
    path = tmp_path / "registry.json"
    saved = {**CONFIG["fleet"], "api_url": CONFIG["fleet"]["url"], "security_profile": "invalid"}
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "deployments": {},
                "fleet_managers": {"security-prod": saved},
            }
        )
    )
    monkeypatch.setenv("OPENCDR_DEPLOY_REGISTRY", str(path))
    monkeypatch.setenv("OPENCDR_FLEET_NAME", "security-prod")
    with pytest.raises(fleet.FleetError, match="named fleet connection"):
        fleet.FleetConnection.from_config(CONFIG)


def test_existing_core_methods_forward_parameters_body_and_revision(fleet_config, monkeypatch):
    calls = []

    def send(self, method, path, **kwargs):
        calls.append((method, path, kwargs))
        if path == "/v1/status":
            return 200, STATUS
        return envelope("member-prod", {"rule_id": "r1", "rev": 5})

    monkeypatch.setattr(fleet.FleetClient, "request", send)
    server.opencdr_rules_upsert(
        "r1", "signal", {"enabled": False}, expected_rev=4, agent_id="member-prod"
    )
    assert calls[0][:2] == ("GET", "/v1/status")
    assert calls[-1][1] == "/v1/agents/member-prod/api/rules/r1?rule_kind=signal"
    assert calls[-1][2]["json_body"]["expected_rev"] == 4
    assert calls[-1][2]["json_body"]["enabled"] is False


def test_concurrent_tools_keep_routes_request_scoped(fleet_config, monkeypatch):
    barrier = Barrier(2)

    def send(self, method, path, **kwargs):
        if path == "/v1/status":
            return 200, STATUS
        barrier.wait(timeout=5)
        agent = path.split("/")[3]
        return envelope(agent, {"agent": agent, "status": "ok"})

    monkeypatch.setattr(fleet.FleetClient, "request", send)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(lambda agent: server.opencdr_status(agent_id=agent), ["one", "two"])
        )
    assert results == [{"agent": "one", "status": "ok"}, {"agent": "two", "status": "ok"}]


@pytest.mark.parametrize(
    "operation,kwargs",
    [
        (server.opencdr_lists_add, {"list_id": "admins", "value": "bob"}),
        (server.opencdr_settings_set, {"notifications_enabled": False}),
    ],
)
def test_fleet_conflicts_are_not_silently_rebased(operation, kwargs, fleet_config, monkeypatch):
    writes = []

    def send(self, method, path, **values):
        if path == "/v1/status":
            return 200, STATUS
        if method == "GET":
            return envelope("member-prod", {"list_id": "admins", "values": ["alice"], "rev": 4})
        writes.append(values)
        return envelope("member-prod", {"message": "stale revision"}, 409)

    monkeypatch.setattr(fleet.FleetClient, "request", send)
    with pytest.raises(RuntimeError, match="stale revision"):
        operation(**kwargs, agent_id="member-prod")
    assert len(writes) == 1


def test_unknown_forwarded_write_is_not_retried(fleet_config, monkeypatch):
    send = Mock(side_effect=[(200, STATUS), envelope("member-prod", {}, 504, outcome="unknown")])
    monkeypatch.setattr(fleet.FleetClient, "request", send)
    with pytest.raises(fleet.FleetError, match="unknown"):
        server.opencdr_rules_delete("r1", "signal", agent_id="member-prod")
    assert send.call_count == 2


@pytest.mark.parametrize(
    "change",
    [
        {"agent_id": "another"},
        {"status_code": 403},
        {"attempted": False},
        {"body_omitted": True},
    ],
)
def test_invalid_or_unattempted_envelopes_fail_closed(connection, monkeypatch, change):
    result = envelope("member-prod", {})[1] | change
    monkeypatch.setattr(fleet.FleetClient, "verify", Mock())
    monkeypatch.setattr(fleet.FleetClient, "request", lambda *a, **k: (200, result))
    with pytest.raises(fleet.FleetError):
        fleet.FleetTarget(connection, "member-prod").request("GET", "/status")


def response(data, code=200):
    stream = io.BytesIO(data)
    stream.code = code
    return stream


def test_fleet_http_uses_sigv4_session_token_and_never_core_keys(connection, monkeypatch):
    session = Mock()
    session.get_credentials.return_value = Credentials("AKIATEST", "secret", "session-token")
    factory = Mock(return_value=session)
    monkeypatch.setattr(fleet_api.boto3, "Session", factory)
    assert any(
        isinstance(handler, fleet_api.NoRedirect)
        for handler in fleet_api.open_request.__self__.handlers
    )
    request = Mock(return_value=response(b'{"ok": true}'))
    monkeypatch.setattr(fleet_api, "open_request", request)
    client = fleet.FleetClient(connection)
    assert isinstance(client, fleet_api.FleetAPI)
    assert client.request(
        "PUT", "/v1/agents/member-prod/api/rules/r1?rule_kind=signal", json_body={"expected_rev": 4}
    ) == (200, {"ok": True})
    factory.assert_called_once_with(profile_name="fleet-reader", region_name="us-east-1")
    (sent,) = request.call_args.args
    assert sent.method == "PUT"
    assert sent.full_url == (
        CONFIG["fleet"]["url"] + "/v1/agents/member-prod/api/rules/r1?rule_kind=signal"
    )
    headers = {key.lower(): value for key, value in sent.headers.items()}
    assert "/us-east-1/execute-api/aws4_request" in headers["authorization"]
    assert headers["x-amz-security-token"] == "session-token"
    assert "x-api-key" not in headers
    assert json.loads(sent.data) == {"expected_rev": 4}


def test_shared_deploy_and_mcp_body_interfaces(connection, monkeypatch):
    send = Mock(side_effect=[response(b"{}"), response(b"{}")])
    monkeypatch.setattr(fleet_api, "open_request", send)
    api = fleet.FleetClient(connection)
    api.request("GET", "/v1/agents", None)
    api.request("PUT", "/v1/agents/member", {"expected_rev": 3})
    with pytest.raises(fleet.FleetError, match="single request body"):
        api.request("PUT", "/v1/agents/member", {}, json_body={})
    read, write = [call.args[0] for call in send.call_args_list]
    assert read.data is None and read.method == "GET"
    assert json.loads(write.data) == {"expected_rev": 3}


def test_fleet_delete_preserves_query_after_status_check(connection, monkeypatch):
    send = Mock(
        side_effect=[
            response(json.dumps(STATUS).encode()),
            response(json.dumps(envelope("member-prod", {"deleted": True})[1]).encode()),
        ]
    )
    monkeypatch.setattr(fleet_api, "open_request", send)
    target = fleet.FleetTarget(connection, "member-prod")
    assert target.request(
        "DELETE", "/rules/a%2Fb?rule_kind=signal", params={"expected_rev": 3}
    ) == (
        200,
        {"deleted": True},
    )
    probe, delete = [call.args[0] for call in send.call_args_list]
    assert probe.method == "GET" and probe.full_url == connection.url + "/v1/status"
    assert delete.method == "DELETE" and delete.data is None
    assert delete.full_url == (
        connection.url + "/v1/agents/member-prod/api/rules/a%2Fb?rule_kind=signal&expected_rev=3"
    )


@pytest.mark.parametrize("error", [TimeoutError("timeout"), IncompleteRead(b"partial")])
def test_http_write_timeout_has_unknown_outcome_without_retry(connection, monkeypatch, error):
    send = Mock(side_effect=error)
    monkeypatch.setattr(fleet_api, "open_request", send)
    with pytest.raises(fleet.FleetError, match="outcome is unknown"):
        fleet.FleetClient(connection).request("POST", "/v1/agents", json_body={})
    send.assert_called_once()


def test_fleet_http_bounds_and_invalid_responses(connection, monkeypatch):
    send = Mock(side_effect=[response(b"x" * 4_000_001), response(b"not json")])
    monkeypatch.setattr(fleet_api, "open_request", send)
    client = fleet.FleetClient(connection)
    with pytest.raises(fleet.FleetError, match="2 MB"):
        client.request("PUT", "/v1/agents", json_body={"too_big": "x" * 2_000_000})
    with pytest.raises(fleet.FleetError, match="GET"):
        client.request("GET", "/v1/agents", json_body={})
    send.assert_not_called()
    with pytest.raises(fleet.FleetError, match="4 MB"):
        client.request("GET", "/v1/agents")
    with pytest.raises(fleet.FleetError, match="invalid JSON"):
        client.request("GET", "/v1/agents")
    assert send.call_count == 2


@pytest.mark.parametrize(
    "url",
    [
        "http://bad.example/prod",
        "https://bad.example/prod",
        CONFIG["fleet"]["url"] + "?key=bad",
        CONFIG["fleet"]["url"] + "/nested",
        "https://abcdefghij.execute-api.us-west-2.amazonaws.com/prod",
    ],
)
def test_manager_url_is_bound_to_region_and_stage(url):
    with pytest.raises(fleet.FleetError):
        fleet.FleetConnection.from_config({"fleet": {**CONFIG["fleet"], "url": url}})


@pytest.mark.parametrize(
    "path",
    [
        "https://evil/v1/agents",
        "//evil/v1/agents",
        "/v1/../agents",
        "/v1/%2e%2e/agents",
        "/v1/%252e%252e/agents",
        "/v1/agents#fragment",
    ],
)
def test_fleet_paths_cannot_escape_endpoint(path):
    with pytest.raises(fleet.FleetError):
        fleet.relative_path(path)


@pytest.mark.parametrize(
    "identity", [None, {"account_id": "wrong"}, STATUS["deployment"] | {"stage": "dev"}]
)
def test_reported_identity_is_verified_before_any_forward(connection, monkeypatch, identity):
    send = Mock(return_value=(200, {**STATUS, "deployment": identity}))
    monkeypatch.setattr(fleet.FleetClient, "request", send)
    with pytest.raises(fleet.FleetError, match="identity"):
        fleet.FleetTarget(connection, "member-prod").request("GET", "/status")
    send.assert_called_once_with("GET", "/v1/status")


def test_registry_changes_keep_revision_and_reject_secret_fields(fleet_config, monkeypatch):
    send = Mock(side_effect=[(200, STATUS), (200, {"agent": AGENT})])
    monkeypatch.setattr(fleet.FleetClient, "request", send)
    server.opencdr_fleet_agent_update("member-prod", AGENT, expected_rev=3)
    assert send.call_args.kwargs["json_body"] == {**AGENT, "expected_rev": 3}
    send.reset_mock()
    with pytest.raises(ValueError, match="without credentials"):
        server.opencdr_fleet_agent_register({**AGENT, "api_key": "do-not-send"})
    send.assert_not_called()


def test_disable_changes_only_enablement_with_a_revision_guard(fleet_config, monkeypatch):
    calls = []

    def send(self, method, path, **kwargs):
        calls.append((method, path, kwargs))
        if path == "/v1/status":
            return 200, STATUS
        return 200, {"agent": {**AGENT, "rev": 4, "created_at": "metadata"}}

    monkeypatch.setattr(fleet.FleetClient, "request", send)
    server.opencdr_fleet_agent_disable("member-prod", expected_rev=4)
    writes = [call for call in calls if call[0] == "PUT"]
    assert len(writes) == 1
    assert writes[0][2]["json_body"] == {**AGENT, "enabled": False, "expected_rev": 4}


def test_stale_registry_revision_is_not_retried(fleet_config, monkeypatch):
    send = Mock(side_effect=[(200, STATUS), (200, {"agent": {**AGENT, "rev": 5}})])
    monkeypatch.setattr(fleet.FleetClient, "request", send)
    with pytest.raises(fleet.FleetError, match="revision changed"):
        server.opencdr_fleet_agent_disable("member-prod", expected_rev=4)
    assert send.call_count == 2


def test_enablement_keeps_the_same_fleet_connection_through_read_and_write(monkeypatch):
    active = Mock()
    active.verified_request.side_effect = [
        (200, {"agent": {**AGENT, "rev": 4}}),
        (200, {"agent": {**AGENT, "rev": 5, "enabled": False}}),
    ]
    factory = Mock(
        side_effect=[active, AssertionError("Fleet configuration reloaded mid-operation")]
    )
    monkeypatch.setattr(server, "_fleet_client", factory)
    server.opencdr_fleet_agent_disable("member-prod", expected_rev=4)
    factory.assert_called_once()
    assert active.verified_request.call_count == 2


def test_bulk_partial_results_are_preserved_without_claiming_success(fleet_config, monkeypatch):
    result = {
        "atomic": False,
        "results": [
            {"agent_id": "one", "status_code": 200, "attempted": True, "body": {"rev": 4}},
            {"agent_id": "two", "status_code": 504, "attempted": True, "outcome": "unknown"},
        ],
    }
    send = Mock(side_effect=[(200, STATUS), (207, result)])
    monkeypatch.setattr(fleet.FleetClient, "request", send)
    body = server.opencdr_fleet_invoke(["one", "two"], "PUT", "/rules/r1", {"expected_rev": 3})
    assert body["results"] == result["results"]
    assert body["all_requests_accepted"] is False and body["partial_failure"] is True
    assert send.call_count == 2


def test_fleet_profiles_are_reductions_and_registry_access_is_explicit():
    observer = server.allowed_tools("observer", "fleet")
    operator = server.allowed_tools("operator", "fleet")
    responder = server.allowed_tools("responder", "fleet")
    administrator = server.allowed_tools("administrator", "fleet")
    assert "opencdr_fleet_agents_list" in observer
    assert (
        "opencdr_fleet_agent_refresh" not in observer and "opencdr_fleet_agent_refresh" in operator
    )
    for name in (
        "opencdr_fleet_agent_register",
        "opencdr_fleet_agent_update",
        "opencdr_fleet_invoke",
        "opencdr_fleet_request",
    ):
        assert name not in responder and name in administrator
        assert getattr(server, name)._mcp_annotations.destructiveHint is True
    assert not set(server._FLEET_TOOL_CAPS) & server.allowed_tools("administrator", "core")


@pytest.mark.parametrize("profile", ["observer", "administrator"])
def test_registered_mcp_tools_match_fleet_policy_and_expose_agent_selector(profile, tmp_path):
    env = {
        **os.environ,
        "OPENCDR_CONNECTION_MODE": "fleet",
        "OPENCDR_MCP_PROFILE": profile,
        "OPENCDR_CONFIG_FILE": str(tmp_path / "empty.json"),
    }
    script = """import asyncio,json
from opencdr_mcp import server
async def main():
    tools=await server.mcp.list_tools()
    schema=next(t.inputSchema for t in tools if t.name=="opencdr_status")
    print(json.dumps({"names":[tool.name for tool in tools], "status_schema":schema}))
asyncio.run(main())"""
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, env=env, check=True
    )
    body = json.loads(result.stdout)
    assert set(body["names"]) == server.allowed_tools(profile, "fleet")
    assert "agent_id" in body["status_schema"]["properties"]


def test_direct_mode_remains_available_and_rejects_fleet_selectors(fleet_config, monkeypatch):
    monkeypatch.setenv("OPENCDR_CONNECTION_MODE", "core")
    monkeypatch.setattr(fleet_api.boto3, "Session", Mock(side_effect=AssertionError("AWS called")))
    with pytest.raises(server.OpenCDRConfigError, match="requires fleet mode"):
        server.opencdr_status(agent_id="member-prod")
    with pytest.raises(server.OpenCDRConfigError, match="requires fleet connection"):
        server.opencdr_fleet_status()


@pytest.mark.parametrize("case", ["duplicate", "unsafe", "misdirected", "ambiguous", "empty"])
def test_fleet_name_cannot_silently_change_target_or_use_ambient_core(
    fleet_config, tmp_path, monkeypatch, case
):
    path = tmp_path / "registry.json"
    saved = {**CONFIG["fleet"], "api_url": CONFIG["fleet"]["url"]}
    data = {"version": 1, "deployments": {}, "fleet_managers": {"one": saved}}
    raw = json.dumps(data)
    if case == "duplicate":
        raw = raw.replace('"version": 1', '"version": 1, "version": 1')
    path.write_text(raw)
    path.chmod(0o622 if case == "unsafe" else 0o600)
    monkeypatch.setenv("OPENCDR_DEPLOY_REGISTRY", str(path))
    monkeypatch.setenv("OPENCDR_FLEET_NAME", "" if case == "empty" else "one")
    if case == "misdirected":
        monkeypatch.setenv(
            "OPENCDR_FLEET_URL", "https://other.execute-api.us-east-1.amazonaws.com/prod"
        )
    if case == "ambiguous":
        monkeypatch.setenv("OPENCDR_CONNECTION_MODE", "core")
        with pytest.raises(ValueError, match="OPENCDR_CONNECTION_MODE"):
            server._resolve_api()
        return
    with pytest.raises(fleet.FleetError):
        fleet.FleetConnection.from_config(client._load_config())
